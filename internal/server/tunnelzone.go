package server

// tunnelzone.go is the choice of who runs WireGuard and AmneziaWG connections on OpenWrt. Named a firewall
// zone (config.Config.NativeFirewallZone), WayHop makes them interfaces of the router's own, which need no
// sing-box; without one it runs them itself. Which zone fits is read from the router and offered in Settings,
// so that nobody has to write a zone's name into config.json.

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// tunnelZone is one firewall zone of the router. Fits: the router's own tunnels may join it.
type tunnelZone struct {
	Name string `json:"name"`
	Fits bool   `json:"fits"`
	// open: it takes connections in, so the other side of a tunnel in it reaches the panel, SSH and DNS.
	open bool
}

// tunnelZones reads `uci show firewall`. A zone fits when it takes nothing in, hides what goes out
// behind its own address (a VPN server answers the tunnel's address only), and another zone may go out
// through it.
func tunnelZones(firewall string) []tunnelZone {
	sections := uciSections("firewall", firewall)
	on := func(v string) bool {
		switch strings.ToLower(v) {
		case "1", "yes", "on", "true", "enabled":
			return true
		}
		return false
	}
	off := func(s *uciSection) bool { return s.first("enabled") != "" && !on(s.first("enabled")) }
	defaultInput := ""
	for _, s := range sections {
		if s.typ == "defaults" {
			defaultInput = s.first("input")
		}
	}
	var out []tunnelZone
	masq := map[string]bool{}
	for _, s := range sections {
		name := s.first("name")
		if s.typ != "zone" || name == "" || off(s) {
			continue
		}
		input := s.first("input")
		if input == "" {
			input = defaultInput
		}
		z := tunnelZone{Name: name, open: strings.EqualFold(input, "ACCEPT")}
		masq[name] = on(s.first("masq"))
		out = append(out, z)
	}
	leads := map[string]bool{}
	for _, s := range sections {
		if dest := s.first("dest"); s.typ == "forwarding" && !off(s) && s.first("src") != dest {
			leads[dest] = true
		}
	}
	for i := range out {
		z := &out[i]
		z.Fits = !z.open && masq[z.Name] && (leads[z.Name] || leads["*"])
	}
	return out
}

// tunnelZoneRead keeps the router's zones for a moment: one review asks several times.
type tunnelZoneRead struct {
	mu    sync.Mutex
	at    time.Time
	zones []tunnelZone
}

const tunnelZoneTTL = 5 * time.Second

// routerZones is the router's firewall zones, nil when they cannot be read.
func (s *Server) routerZones() []tunnelZone {
	c := &s.tunnelZoneRead
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < tunnelZoneTTL {
		return c.zones
	}
	read := s.uciReader
	if read == nil {
		read = readUCI
	}
	c.zones, c.at = nil, time.Now()
	if _, firewall, err := read(); err == nil {
		c.zones = tunnelZones(firewall)
	}
	return c.zones
}

// tunnelZoneGone reports whether name is known not to be a zone of this router: one renamed or deleted
// after it was chosen. The planner then has no place for the tunnels and leaves them to WayHop.
func (s *Server) tunnelZoneGone(name string) bool {
	zones := s.routerZones()
	return len(zones) > 0 && !slices.ContainsFunc(zones, func(z tunnelZone) bool { return z.Name == name })
}

// routerCouldRun reports whether the router can make a tunnel of protocol p itself.
func routerCouldRun(set platform.CapabilitySet, p model.Protocol) bool {
	return set.Usable(platform.NativeOperationCapabilityID(string(p), platform.NativeCreate)) &&
		set.Usable(platform.NativeOperationCapabilityID(string(p), platform.NativeRemove))
}

// tunnelSetting is the setting's name in the panel, for the sentences that send the reader there.
const tunnelSetting = "Settings, Who runs WireGuard and AmneziaWG"

// letRouterRun ends the refusal of a WireGuard connection for want of sing-box, where the router could run
// it, or could after one step the panel takes (nativewg.go), and was not asked to: on a router with no room
// for sing-box it is the only way.
func (s *Server) letRouterRun(set platform.CapabilitySet) string {
	if !routerCouldRun(set, model.ProtoWireGuard) && s.wgNeed(set) == "" ||
		!slices.ContainsFunc(s.routerZones(), func(z tunnelZone) bool { return z.Fits }) {
		return ""
	}
	return " Or let the router run it: " + tunnelSetting + "."
}

// runsWithoutCore says whether this router would run e itself where sing-box is missing: exactly when a save
// of it switched on would be accepted (gateCapabilities).
func (s *Server) runsWithoutCore(e model.Endpoint) bool {
	if !e.Enabled || e.Engine != model.EngineSingBox || e.Protocol != model.ProtoWireGuard {
		return false
	}
	requirements, err := endpointCapabilityRequirements(e)
	if err != nil {
		return false
	}
	s.caps.mu.Lock()
	set := s.caps.set // the health tick asks every few seconds: a stale answer will do
	s.caps.mu.Unlock()
	if set.ProbedAt.IsZero() {
		set = s.capabilitySet(context.Background(), false)
	}
	code, _ := s.gateCapabilities(e, requirements, set)
	return code == 0 && !set.Usable(platform.CapEngineSingbox)
}

// handleTunnelZones (GET /api/native/zones) is what Settings offers. supported is false where there is
// nothing to choose: KeeneticOS runs its own tunnels anyway.
func (s *Server) handleTunnelZones(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.detectedPlatform() != platform.OpenWrt || s.config().Demo {
		writeJSON(w, http.StatusOK, map[string]any{"supported": false})
		return
	}
	set := s.capabilitySet(r.Context(), false)
	zones := s.routerZones()
	if zones == nil {
		zones = []tunnelZone{}
	}
	busy, failed := s.nativeWG.state()
	writeJSON(w, http.StatusOK, map[string]any{"supported": true, "zones": zones,
		"wireguard_need": s.wgNeed(set), "wireguard_busy": busy, "wireguard_failed": failed,
		"wireguard": routerCouldRun(set, model.ProtoWireGuard), "amneziawg": routerCouldRun(set, model.ProtoAmneziaWG)})
}

const (
	findingTunnelZoneGone = "tunnel_zone.gone"
	findingTunnelZoneOpen = "tunnel_zone.open"
	findingTunnelNoWG     = "tunnel_zone.wireguard_missing"
)

// tunnelZoneFindings is what the review says of the chosen zone, when a connection it is for is switched on.
func (s *Server) tunnelZoneFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	if s == nil || prof == nil || cfg.Demo || cfg.NativeFirewallZone == "" || s.detectedPlatform() != platform.OpenWrt ||
		!slices.ContainsFunc(prof.Endpoints, func(e model.Endpoint) bool {
			return e.Enabled && !e.IsExternal() && (e.Protocol == model.ProtoWireGuard || e.Protocol == model.ProtoAmneziaWG)
		}) {
		return nil
	}
	f := PlanFinding{Setting: "native_firewall_zone", Item: cfg.NativeFirewallZone, Requested: cfg.NativeFirewallZone,
		Severity: platform.SeverityDegraded, Reason: platform.ReasonOperatorChoice, Blocks: platform.BlocksNothing,
		Remedy: "Choose another zone in " + tunnelSetting + "."}
	zones := s.routerZones()
	i := slices.IndexFunc(zones, func(z tunnelZone) bool { return z.Name == cfg.NativeFirewallZone })
	switch {
	case len(zones) == 0:
		return nil
	case i < 0:
		f.ID, f.Effective = findingTunnelZoneGone, "not made by the router"
		f.Detail = "The firewall zone chosen for the router's own tunnels is not on this router any more, so WayHop runs WireGuard and AmneziaWG itself."
	case zones[i].open:
		f.ID, f.Effective = findingTunnelZoneOpen, "open to the other side of the tunnel"
		f.Detail = "The firewall zone chosen for the router's own tunnels takes connections in: whoever runs the VPN server can open this panel and SSH. That is fine only if the server is your own."
	case s.wgNeed(s.capabilitySet(context.Background(), false)) != "" && slices.ContainsFunc(prof.Endpoints, func(e model.Endpoint) bool {
		return e.Enabled && !e.IsExternal() && e.Protocol == model.ProtoWireGuard
	}):
		f.ID, f.Effective = findingTunnelNoWG, "not made by the router"
		f.Detail = "The router was to run WireGuard itself and cannot now: its packages are missing. A firmware update removes them."
		f.Remedy = "Bring it back with the button in " + tunnelSetting + ". Without it these connections need sing-box."
	default:
		return nil
	}
	return []PlanFinding{f}
}
