package keenetic

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Underlay failover (the carrier of a tunnel) on KeeneticOS. A native WireGuard tunnel rides over
// another one when two settings agree: the peer's `connect via <iface>` and a static host route to
// the peer's server through that same interface (`ip route <server> 255.255.255.255 <iface> auto`).
// Changing only the first leaves the route pointing at the old carrier, which is how the shell
// watchdog this replaces (rs-bridge v2) was never really direct while its old carrier was up. These
// renderers always move both. PURE: the caller sends the lines in order through the strict ndmc
// transport (one `ndmc -c` per line); the route lines come first because the transport flattens every
// line after an `interface …` line under it.

// CarrierTarget names the tunnel whose carrier is changed.
type CarrierTarget struct {
	Tunnel  string // NDM name of the carried tunnel, e.g. Wireguard20
	PeerKey string // its peer's public key (the server's)
	Server  string // the server's IPv4 address: the host route's destination
	// NoAuto writes the host route without `auto`: NDM then keeps it while the carrier is down instead
	// of letting the handshake fall back to the main table (the ISP). Set behind a kill switch.
	NoAuto bool
}

func (t CarrierTarget) checkServer() (netip.Addr, error) {
	if !validNDMName(t.Tunnel) {
		return netip.Addr{}, fmt.Errorf("keenetic: invalid tunnel name %q", t.Tunnel)
	}
	a, err := netip.ParseAddr(strings.TrimSpace(t.Server))
	if err != nil || !a.Is4() {
		// The route takes an address, never a name (NDM would resolve it once, at write time), and v1
		// carries IPv4 servers only.
		return netip.Addr{}, fmt.Errorf("keenetic: tunnel %s: server %q is not an IPv4 address", t.Tunnel, t.Server)
	}
	return a, nil
}

func (t CarrierTarget) check() (string, netip.Addr, error) {
	a, err := t.checkServer()
	if err != nil {
		return "", netip.Addr{}, err
	}
	key := wgKey(strings.TrimSpace(t.PeerKey))
	if key == "" || strings.ContainsAny(key, " \t\"!") {
		return "", netip.Addr{}, fmt.Errorf("keenetic: tunnel %s: missing or invalid peer key", t.Tunnel)
	}
	return key, a, nil
}

// carrierRoute is the host route to the server through via: `ip route <server> 255.255.255.255 <via>
// [auto]` (auto: NDM withdraws it while via is down, so the handshake falls back to the main table
// instead of a dead interface).
func carrierRoute(server netip.Addr, via string, auto bool) (string, error) {
	lines, err := RouteCommands([]Route{{CIDR: server.String() + "/32", Target: RouteTarget{Iface: via}, Auto: auto}})
	if err != nil {
		return "", err
	}
	return lines[0], nil
}

// carrierRouteRemoval removes the host route that names oldVia. It is matched by its identity, without
// `auto`, the way `no ip route` takes it.
func carrierRouteRemoval(server netip.Addr, oldVia string) (string, error) {
	line, err := carrierRoute(server, oldVia, false)
	if err != nil {
		return "", err
	}
	return "no " + RouteKey(line), nil
}

// CarrierRouteCommands renders only the host route's move from oldVia to via: the new route first,
// then the old one's removal, so a run cut short leaves a route to some carrier and never none. It is
// the realignment of a route that drifted from the peer's carrier (v3: "static route realigned").
func CarrierRouteCommands(t CarrierTarget, oldVia, via string) ([]string, error) {
	server, err := t.checkServer()
	if err != nil {
		return nil, err
	}
	if !validNDMName(via) || via == t.Tunnel {
		return nil, fmt.Errorf("keenetic: invalid carrier %q for %s", via, t.Tunnel)
	}
	if oldVia != "" && !validNDMName(oldVia) {
		return nil, fmt.Errorf("keenetic: invalid previous carrier %q", oldVia)
	}
	add, err := carrierRoute(server, via, !t.NoAuto)
	if err != nil {
		return nil, err
	}
	out := []string{add}
	if oldVia != "" && oldVia != via {
		rm, err := carrierRouteRemoval(server, oldVia)
		if err != nil {
			return nil, err
		}
		out = append(out, rm)
	}
	return out, nil
}

// CarryViaCommands renders the move of t onto the carrier via: the new host route, the old one's
// removal (when it names another interface), then the peer connects through via. oldVia is the
// interface the current host route names, "" for none.
func CarryViaCommands(t CarrierTarget, oldVia, via string) ([]string, error) {
	key, _, err := t.check()
	if err != nil {
		return nil, err
	}
	out, err := CarrierRouteCommands(t, oldVia, via)
	if err != nil {
		return nil, err
	}
	return append(out, ndmLine(fmt.Sprintf("interface %s wireguard peer %s connect via %s", t.Tunnel, key, via))), nil
}

// CarrierRouteRemoval renders the removal of the host route that names oldVia (the direct path has
// none).
func CarrierRouteRemoval(t CarrierTarget, oldVia string) (string, error) {
	server, err := t.checkServer()
	if err != nil {
		return "", err
	}
	if !validNDMName(oldVia) {
		return "", fmt.Errorf("keenetic: invalid previous carrier %q", oldVia)
	}
	return carrierRouteRemoval(server, oldVia)
}

// CarryDirectCommands renders the move of t onto the direct path (the ISP): no host route through a
// tunnel, and a peer that connects without via.
func CarryDirectCommands(t CarrierTarget, oldVia string) ([]string, error) {
	key, server, err := t.check()
	if err != nil {
		return nil, err
	}
	var out []string
	if oldVia != "" {
		if !validNDMName(oldVia) {
			return nil, fmt.Errorf("keenetic: invalid previous carrier %q", oldVia)
		}
		rm, err := carrierRouteRemoval(server, oldVia)
		if err != nil {
			return nil, err
		}
		out = append(out, rm)
	}
	out = append(out, ndmLine(fmt.Sprintf("interface %s wireguard peer %s connect", t.Tunnel, key)))
	return out, nil
}

// CarrierState is what the running config says about a tunnel's carrier.
type CarrierState struct {
	PeerKey  string // the first peer's key, "" when the block has none
	Endpoint string // the peer's endpoint host, without the port
	Port     string // the peer's endpoint port, "" when not printed
	Address  string // the interface's first IPv4 address as a prefix ("10.0.0.5/24"), "" when none
	MTU      int    // the interface's `ip mtu`, 0 when not printed
	// PeerHost is the peer's first single-host allowed address (`allow-ips 10.0.0.1 255.255.255.255`):
	// the server's own tunnel address, the default probe target.
	PeerHost string
	// Via and Known are the peer's `connect` line when the config prints one. KeeneticOS 5.x does not
	// print it (not even while a via is set), so the carrier is read from `show interface` instead
	// (ParseInterfaceVia); these stay for a firmware that does.
	Via      string
	Known    bool
	RouteVia string // the interface the host route to the server names, "" = none
	// RouteAuto is that route's `auto` flag: NDM withdraws such a route while its interface is down.
	RouteAuto bool
}

// ParseCarrierState reads tunnel's peer and the host route to server out of `show running-config`.
// Lenient on layout (indent width, a trailing !comment on the peer line), strict on names: only the
// block of exactly `interface <tunnel>` is read.
func ParseCarrierState(running, tunnel, server string) CarrierState {
	var st CarrierState
	in, peer := false, false
	for _, raw := range strings.Split(running, "\n") {
		line := strings.TrimRight(raw, "\r ")
		trimmed := strings.TrimSpace(line)
		indented := line != trimmed
		if !indented {
			in = trimmed == "interface "+tunnel
			peer = false
			if f := strings.Fields(trimmed); server != "" && len(f) >= 4 && f[0] == "ip" && f[1] == "route" {
				// Three forms: `<server> 255.255.255.255 <iface>`, `<server>/32 <iface>`, and the one
				// KeeneticOS 5.x prints for a host route, `<server> <iface> auto` with no mask.
				via, rest := "", []string(nil)
				switch {
				case f[2] == server && f[3] == "255.255.255.255" && len(f) >= 5:
					via, rest = f[4], f[5:]
				case f[2] == server+"/32":
					via, rest = f[3], f[4:]
				case f[2] == server && !isDottedMask(f[3]):
					via, rest = f[3], f[4:]
				}
				if via != "" {
					st.RouteVia, st.RouteAuto = via, false
					for _, w := range rest {
						if w == "auto" {
							st.RouteAuto = true
						}
					}
				}
			}
			continue
		}
		if !in {
			continue
		}
		f := strings.Fields(trimmed)
		switch {
		case !peer && st.Address == "" && len(f) >= 4 && f[0] == "ip" && f[1] == "address":
			if a, err := netip.ParseAddr(f[2]); err == nil && a.Is4() {
				if m, err := netip.ParseAddr(f[3]); err == nil && m.Is4() {
					b := m.As4()
					bits := 0
					for _, x := range b {
						for x&0x80 != 0 {
							bits++
							x <<= 1
						}
					}
					st.Address = netip.PrefixFrom(a, bits).String()
				}
			}
		case !peer && len(f) == 3 && f[0] == "ip" && f[1] == "mtu":
			st.MTU, _ = strconv.Atoi(f[2])
		case len(f) >= 3 && f[0] == "wireguard" && f[1] == "peer":
			// Only the first peer: a carried tunnel has one server.
			peer = st.PeerKey == ""
			if peer {
				st.PeerKey = f[2]
			}
		case peer && len(f) >= 2 && f[0] == "endpoint":
			host := f[1]
			if h, rest, ok := strings.Cut(strings.TrimPrefix(host, "["), "]"); ok && strings.HasPrefix(host, "[") {
				host, st.Port = h, strings.TrimPrefix(rest, ":")
			} else if i := strings.LastIndexByte(host, ':'); i > 0 && strings.Count(host, ":") == 1 {
				host, st.Port = host[:i], host[i+1:]
			}
			st.Endpoint = host
		case peer && st.PeerHost == "" && len(f) >= 3 && f[0] == "allow-ips" && f[2] == "255.255.255.255":
			if a, err := netip.ParseAddr(f[1]); err == nil && a.Is4() && !a.IsUnspecified() {
				st.PeerHost = a.String()
			}
		case peer && len(f) >= 1 && f[0] == "connect":
			st.Known = true
			if len(f) >= 3 && f[1] == "via" {
				st.Via = f[2]
			}
		}
	}
	return st
}

// HostRouteVias lists every interface a static host route to server names in `show running-config`,
// in the order printed (the same three forms ParseCarrierState reads).
func HostRouteVias(running, server string) []string {
	var out []string
	if server == "" {
		return nil
	}
	for _, raw := range strings.Split(running, "\n") {
		line := strings.TrimRight(raw, "\r ")
		if line != strings.TrimSpace(line) {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "ip" || f[1] != "route" {
			continue
		}
		switch {
		case f[2] == server && f[3] == "255.255.255.255" && len(f) >= 5:
			out = append(out, f[4])
		case f[2] == server+"/32":
			out = append(out, f[3])
		case f[2] == server && !isDottedMask(f[3]):
			out = append(out, f[3])
		}
	}
	return out
}

func isDottedMask(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

// InterfaceStatus is what `show interface <name>` says about a WireGuard tunnel.
type InterfaceStatus struct {
	// Underlay is the raw `via:` field: the interface the tunnel's own packets leave through. KeeneticOS
	// prints it for every tunnel, also an uncarried one, where it names the WAN port (GigabitEthernet1,
	// PPPoE0, UsbLte0, ...).
	Underlay string
	// Via is the carrier: Underlay when it is another tunnel (WireguardN), "" when the tunnel goes
	// directly over a WAN interface.
	Via            string
	Link, State    string // the interface's own `link:` and `state:` (the first ones, before any peer block)
	RemoteEndpoint string // `remote-endpoint-address:`, the server the tunnel dials
	// HandshakeAgo is the peer's `last-handshake:` in seconds ago; -1 when not printed or not a number
	// (v3 read the same field to tell a live peer).
	HandshakeAgo int
}

// IsTunnelInterface reports whether an NDM interface name is a WireGuard tunnel (WireguardN), the
// only kind `connect via` makes a carrier of.
func IsTunnelInterface(name string) bool {
	n := strings.TrimPrefix(name, "Wireguard")
	if n == name || n == "" {
		return false
	}
	for _, r := range n {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ParseInterfaceStatus reads `show interface <tunnel>`. Fields are matched by name whatever their
// indentation; for link/state/via the first occurrence wins (the interface's own, printed before the
// peer block, whose `link: running` and the like describe the peer). ok is false for output that is
// not an interface's status (empty, or an NDM error), so nothing is concluded from a failed read.
func ParseInterfaceStatus(out string) (st InterfaceStatus, ok bool) {
	trimmed := strings.TrimSpace(out)
	st.HandshakeAgo = -1
	if trimmed == "" || !strings.Contains(trimmed, "id:") && !strings.Contains(trimmed, "interface-name:") {
		return st, false
	}
	for _, line := range strings.Split(trimmed, "\n") {
		key, val, found := strings.Cut(strings.TrimSpace(line), ":")
		if !found {
			continue
		}
		val = strings.TrimSpace(val)
		if f := strings.Fields(val); len(f) > 0 {
			val = f[0]
		}
		switch key {
		case "via":
			if st.Underlay == "" && validNDMName(val) {
				st.Underlay = val
			}
		case "link":
			if st.Link == "" {
				st.Link = val
			}
		case "state":
			if st.State == "" {
				st.State = val
			}
		case "last-handshake":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 && st.HandshakeAgo < 0 {
				st.HandshakeAgo = n
			}
		case "remote-endpoint-address":
			if st.RemoteEndpoint == "" {
				st.RemoteEndpoint = val
			}
		}
	}
	if IsTunnelInterface(st.Underlay) {
		st.Via = st.Underlay
	}
	return st, true
}

// ParseInterfaceVia is the carrier of `show interface <tunnel>`: a WireguardN its `via:` names, ""
// for the direct path (no via:, or a WAN interface such as GigabitEthernet1).
func ParseInterfaceVia(out string) (via string, ok bool) {
	st, ok := ParseInterfaceStatus(out)
	return st.Via, ok
}

// ProbeAddress derives a carried tunnel's probe target from its own address when none is configured:
// the first host of its prefix (10.0.0.5/24 -> 10.0.0.1), which is where the server sits in the usual
// layout. "" when the prefix has no room for a peer (a /31 or /32) or the first host is the tunnel's own.
func ProbeAddress(prefix string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(prefix))
	if err != nil || !p.Addr().Is4() || p.Bits() > 30 {
		return ""
	}
	first := p.Masked().Addr().Next()
	if first == p.Addr() {
		return ""
	}
	return first.String()
}
