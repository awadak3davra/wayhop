package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Carrier makes a tunnel ride over another tunnel (underlay failover, the "cascade"): the tunnel's own
// handshake to its server leaves through the first working path in Paths instead of the ISP, and the
// daemon moves it to the next one when the path dies. The direct path (the ISP) is used last, and only
// when Direct allows it. nil on an Endpoint is no carrier at all, so a profile without one stays
// byte-identical. v1: WireGuard/AmneziaWG tunnels only, KeeneticOS native tunnels only, one level.
type Carrier struct {
	// Paths are endpoint ids in preference order: Paths[0] is where the tunnel goes back to.
	Paths []string `json:"paths"`
	// Direct allows the ISP as the last resort, after every path failed.
	Direct bool `json:"direct"`
	// Probe is an address inside the tunnel that answers ICMP (the server's tunnel address, 10.0.0.1).
	// "" = derived from the tunnel's own address (the first host of its prefix).
	Probe string `json:"probe,omitempty"`
	// Retry is how often, in seconds, the tunnel tries Paths[0] again while it rides elsewhere. 0 = 1800.
	Retry int `json:"retry,omitempty"`
	// Quarantine is how long, in seconds, a path that failed is not taken again. 0 = 900.
	Quarantine int `json:"quarantine,omitempty"`
}

// WANPathPrefix marks a carrier path that is a provider channel (an OpenWrt uplink such as "wan:wan"
// or "wan:wwan") rather than another tunnel: Multi-WAN. A carrier lists one kind or the other.
const WANPathPrefix = "wan:"

// IsWANPath reports whether a carrier path is a provider channel.
func IsWANPath(id string) bool { return strings.HasPrefix(id, WANPathPrefix) }

// IsWANCarrier reports whether the carrier moves its tunnel between provider channels.
func (c *Carrier) IsWANCarrier() bool {
	return c != nil && len(c.Paths) > 0 && IsWANPath(c.Paths[0])
}

var wanNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$`)

func validWANName(s string) bool { return wanNamePattern.MatchString(s) }

// Carrier defaults and bounds, in seconds.
const (
	CarrierRetryDefault      = 1800
	CarrierQuarantineDefault = 900
	carrierRetryMin          = 60
	carrierQuarantineMin     = 30
	carrierTimerMax          = 86400
)

// RetryS is the retry period with the default applied.
func (c *Carrier) RetryS() int {
	if c == nil || c.Retry <= 0 {
		return CarrierRetryDefault
	}
	return c.Retry
}

// QuarantineS is the quarantine period with the default applied.
func (c *Carrier) QuarantineS() int {
	if c == nil || c.Quarantine <= 0 {
		return CarrierQuarantineDefault
	}
	return c.Quarantine
}

// IsWGFamily reports whether e is a WireGuard or AmneziaWG tunnel: one WayHop runs (AmneziaWG engine,
// or sing-box WireGuard) or one the router runs and WayHop adopted (external, typed by discovery).
// Only these can be carried, or carry, in v1: the carrier is the peer's `connect via`.
func (e Endpoint) IsWGFamily() bool {
	switch e.Engine {
	case EngineAmneziaWG:
		return true
	case EngineSingBox:
		return e.Protocol == ProtoWireGuard
	case EngineExternal:
		// KeeneticOS discovery types every adopted `WireguardN` as amneziawg; an older record or a
		// hand-written one may have no protocol, so the native name decides then.
		if e.Protocol == ProtoWireGuard || e.Protocol == ProtoAmneziaWG {
			return true
		}
		if e.Protocol != "" {
			return false
		}
		ndm, _ := e.Params["ndm_name"].(string)
		iface, _ := e.Params["interface"].(string)
		return strings.HasPrefix(ndm, "Wireguard") || strings.HasPrefix(iface, "nwg")
	}
	return false
}

// CarrierServer is the address of the server a tunnel dials: its Server, or for an adopted tunnel the
// peer address discovery captured (params.endpoint_ip). "" when neither is known.
func (e Endpoint) CarrierServer() string {
	if s := strings.TrimSpace(e.ServerAddress()); s != "" {
		return s
	}
	s, _ := e.Params["endpoint_ip"].(string)
	return strings.TrimSpace(s)
}

// privateServer reports whether a server address is a private or otherwise non-public literal: a
// tunnel to such an address rides inside another tunnel already (the test router's tunnel that lives
// inside the CA tunnel), so it cannot carry anything without depending on what it carries.
func privateServer(s string) bool {
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		return false // a hostname says nothing; not refused
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// validateCarriers checks every Endpoint.Carrier: the tunnel is WG/AWG, every path is an existing,
// different, WG/AWG endpoint that is enabled while the tunnel is, no path rides inside another tunnel
// (a private server address or a carrier of its own: one level only), two tunnels do not carry each
// other, and the timers are sane.
func validateCarriers(p *Profile) error {
	byID := make(map[string]*Endpoint, len(p.Endpoints))
	for i := range p.Endpoints {
		byID[p.Endpoints[i].ID] = &p.Endpoints[i]
	}
	// A provider channel is chosen by one host route per server address, so two tunnels to one server
	// pinned to channels would share that route and each would move the other on every check.
	wanServer := map[string]string{}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		c := e.Carrier
		if c == nil {
			continue
		}
		if s := e.CarrierServer(); s != "" && c.IsWANCarrier() {
			if other, ok := wanServer[s]; ok {
				return fmt.Errorf("endpoint %q: %q also reaches server %s through provider channels; one route per server serves both, so only one of them can choose a channel", e.ID, other, s)
			}
			wanServer[s] = e.ID
		}
		if !e.IsWGFamily() {
			return fmt.Errorf("endpoint %q: a carrier applies only to a WireGuard or AmneziaWG tunnel", e.ID)
		}
		if len(c.Paths) == 0 {
			return fmt.Errorf("endpoint %q: carrier has no paths", e.ID)
		}
		// The host route takes an address, never a name. An adopted tunnel has none in the profile (the
		// router lists no peers); the daemon reads it from the router's configuration then.
		if s := e.CarrierServer(); s != "" {
			if a, err := netip.ParseAddr(s); err != nil || !a.Is4() {
				return fmt.Errorf("endpoint %q: a carried tunnel needs an IPv4 server address, not %q", e.ID, s)
			}
		}
		seen := map[string]bool{}
		wans := 0
		for _, id := range c.Paths {
			if IsWANPath(id) {
				wans++
				if !validWANName(strings.TrimPrefix(id, WANPathPrefix)) {
					return fmt.Errorf("endpoint %q: carrier path %q is not a provider channel name", e.ID, id)
				}
				if seen[id] {
					return fmt.Errorf("endpoint %q: carrier path %q is listed twice", e.ID, id)
				}
				seen[id] = true
				continue
			}
			if id == "" || id == OutboundDirect {
				return fmt.Errorf("endpoint %q: carrier path %q is not a tunnel (the direct path is the \"direct\" switch)", e.ID, id)
			}
			if seen[id] {
				return fmt.Errorf("endpoint %q: carrier path %q is listed twice", e.ID, id)
			}
			seen[id] = true
			if id == e.ID {
				return fmt.Errorf("endpoint %q: a tunnel cannot carry itself", e.ID)
			}
			path := byID[id]
			if path == nil {
				return unresolvedRef("endpoint", e.ID, id, "endpoint %q: carrier path %q does not resolve", e.ID, id)
			}
			if e.Enabled && !path.Enabled {
				return disabledRef("endpoint", e.ID, id, "endpoint %q: carrier path %q is disabled", e.ID, id)
			}
			if !path.IsWGFamily() {
				return fmt.Errorf("endpoint %q: carrier path %q is not a WireGuard or AmneziaWG tunnel", e.ID, id)
			}
			if pc := path.Carrier; pc != nil {
				for _, back := range pc.Paths {
					if back == e.ID {
						return fmt.Errorf("endpoint %q: carrier path %q is carried by %q in turn (a cycle)", e.ID, id, e.ID)
					}
				}
				return fmt.Errorf("endpoint %q: carrier path %q has a carrier of its own (one level only)", e.ID, id)
			}
			ps := path.CarrierServer()
			if privateServer(ps) {
				return fmt.Errorf("endpoint %q: carrier path %q dials a private address, so it rides inside another tunnel", e.ID, id)
			}
			// A name can resolve to anything, a tunnel address included, so it is refused; an unknown
			// address (an adopted tunnel) is checked by the daemon on the router before the path is used.
			if _, err := netip.ParseAddr(strings.Trim(ps, "[]")); ps != "" && err != nil {
				return fmt.Errorf("endpoint %q: carrier path %q dials a host name (%q); an IP address is needed to tell it does not ride inside another tunnel", e.ID, id, ps)
			}
		}
		if wans > 0 && wans != len(c.Paths) {
			return fmt.Errorf("endpoint %q: a carrier lists either other tunnels or provider channels, not both", e.ID)
		}
		if err := CarrierSettingsProblem(*e); err != nil {
			return err
		}
	}
	return nil
}

// CarrierSettingsProblem checks the part of an endpoint's carrier that needs no other endpoint: the
// probe address and the timers. The endpoint editor asks it when a carrier changes, so a value
// validateCarriers would refuse at every Apply is refused at Save instead.
func CarrierSettingsProblem(e Endpoint) error {
	c := e.Carrier
	if c == nil {
		return nil
	}
	if c.Probe != "" {
		if _, err := netip.ParseAddr(c.Probe); err != nil {
			return fmt.Errorf("endpoint %q: carrier probe %q is not an IP address", e.ID, c.Probe)
		}
	}
	if c.Retry != 0 && (c.Retry < carrierRetryMin || c.Retry > carrierTimerMax) {
		return fmt.Errorf("endpoint %q: carrier retry %d out of range (%d-%d s, 0 = %d)", e.ID, c.Retry, carrierRetryMin, carrierTimerMax, CarrierRetryDefault)
	}
	if c.Quarantine != 0 && (c.Quarantine < carrierQuarantineMin || c.Quarantine > carrierTimerMax) {
		return fmt.Errorf("endpoint %q: carrier quarantine %d out of range (%d-%d s, 0 = %d)", e.ID, c.Quarantine, carrierQuarantineMin, carrierTimerMax, CarrierQuarantineDefault)
	}
	// A retry before the quarantine ends would move the tunnel back onto a path just found broken.
	if c.RetryS() < c.QuarantineS() {
		return fmt.Errorf("endpoint %q: carrier retry (%d s) is shorter than the quarantine (%d s)", e.ID, c.RetryS(), c.QuarantineS())
	}
	return nil
}
