package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/pm"
)

// zoneUCI writes `uci show firewall` with the zones of a fresh OpenWrt and more of the caller's.
func zoneUCI(more ...string) string {
	return strings.Join(append([]string{
		"firewall.@defaults[0]=defaults", "firewall.@defaults[0].input='REJECT'",
		"firewall.@zone[0]=zone", "firewall.@zone[0].name='lan'", "firewall.@zone[0].network='lan'", "firewall.@zone[0].input='ACCEPT'",
		"firewall.@zone[1]=zone", "firewall.@zone[1].name='wan'", "firewall.@zone[1].network='wan' 'wan6'",
		"firewall.@zone[1].input='REJECT'", "firewall.@zone[1].masq='1'",
		"firewall.@forwarding[0]=forwarding", "firewall.@forwarding[0].src='lan'", "firewall.@forwarding[0].dest='wan'",
	}, more...), "\n")
}

// The panel offers only a zone where a tunnel works and stays closed: in "lan" whoever runs the VPN server
// could open the router's panel, and without masquerading no answer finds its way back.
func TestTunnelZonesThatFit(t *testing.T) {
	vpn := func(opts ...string) []string {
		out := []string{"firewall.vpn=zone", "firewall.vpn.name='vpn'"}
		for _, o := range opts {
			out = append(out, "firewall.vpn."+o)
		}
		return append(out, "firewall.f1=forwarding", "firewall.f1.src='lan'", "firewall.f1.dest='vpn'")
	}
	for _, c := range []struct {
		name string
		uci  string
		want string
	}{
		{"a fresh OpenWrt", zoneUCI(), "lan- wan+"},
		{"a zone of its own", zoneUCI(vpn("input='REJECT'", "masq='1'")...), "lan- wan+ vpn+"},
		{"masquerading in another word", zoneUCI(vpn("input='DROP'", "masq='true'")...), "lan- wan+ vpn+"},
		{"nothing said of incoming: the defaults do", zoneUCI(vpn("masq='1'")...), "lan- wan+ vpn+"},
		{"open by default", strings.Replace(zoneUCI(vpn("masq='1'")...), "defaults[0].input='REJECT'", "defaults[0].input='ACCEPT'", 1), "lan- wan+ vpn-"},
		{"open", zoneUCI(vpn("input='accept'", "masq='1'")...), "lan- wan+ vpn-"},
		{"no masquerading", zoneUCI(vpn("input='REJECT'", "masq='0'")...), "lan- wan+ vpn-"},
		{"nothing leads there", zoneUCI(vpn("input='REJECT'", "masq='1'")[:4]...), "lan- wan+ vpn-"},
		{"the way there is switched off", zoneUCI(append(vpn("input='REJECT'", "masq='1'"), "firewall.f1.enabled='0'")...), "lan- wan+ vpn-"},
		{"only itself leads there", strings.Replace(zoneUCI(vpn("input='REJECT'", "masq='1'")...), "f1.src='lan'", "f1.src='vpn'", 1), "lan- wan+ vpn-"},
		{"a way to every zone", strings.Replace(zoneUCI(vpn("input='REJECT'", "masq='1'")...), "f1.dest='vpn'", "f1.dest='*'", 1), "lan- wan+ vpn+"},
		{"switched off", zoneUCI(vpn("input='REJECT'", "masq='1'", "enabled='0'")...), "lan- wan+"},
		{"a home network that takes nothing in", strings.Replace(zoneUCI(), "zone[0].input='ACCEPT'", "zone[0].input='DROP'", 1), "lan- wan+"},
		{"nothing", "", ""},
	} {
		var got []string
		for _, z := range tunnelZones(c.uci) {
			got = append(got, z.Name+map[bool]string{true: "+", false: "-"}[z.Fits])
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %q, want %q", c.name, s, c.want)
		}
	}
}

// zoneServer is an OpenWrt router without sing-box whose network service can (or cannot) make WireGuard.
func zoneServer(t *testing.T, chosen string, makes bool, firewall string) *Server {
	t.Helper()
	state := platform.CapSupported
	if !makes {
		state = platform.CapUnsupportedPlatform
	}
	core := gateCapability(platform.CapEngineSingbox, platform.CapAvailableAfterInstall)
	core.Detail = "sing-box is not installed"
	s := gateSeed(t, core, gateCapability(platform.CapProtocolPrefix+"wireguard", platform.CapSupported),
		gateCapability(platform.NativeOperationCapabilityID("wireguard", platform.NativeCreate), state),
		gateCapability(platform.NativeOperationCapabilityID("wireguard", platform.NativeRemove), state))
	cfg := s.config()
	cfg.Demo, cfg.NativeFirewallZone = false, chosen
	s.cfg = &cfg
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.uciReader = func() (string, string, error) {
		if firewall == "" {
			return "", "", errors.New("uci: Entry not found")
		}
		return "", firewall, nil
	}
	return s
}

// Without sing-box a WireGuard connection was refused with "install sing-box" alone, on routers that have no
// room for it and could run the tunnel themselves.
func TestWireGuardWithoutSingBoxNamesTheRoutersWay(t *testing.T) {
	const way = " Or let the router run it: Settings, Who runs WireGuard and AmneziaWG."
	open := strings.Replace(zoneUCI(), "masq='1'", "masq='0'", 1)
	for _, c := range []struct {
		name     string
		chosen   string
		makes    bool
		firewall string
		code     int
		said     bool
	}{
		{"the router could", "", true, zoneUCI(), http.StatusUnprocessableEntity, true},
		{"it has no packages", "", false, zoneUCI(), http.StatusUnprocessableEntity, false},
		{"no zone fits", "", true, open, http.StatusUnprocessableEntity, false},
		{"its zones cannot be read", "", true, "", http.StatusUnprocessableEntity, false},
		{"it does", "wan", true, zoneUCI(), 0, false},
		{"it did, in a zone that is gone", "old", true, zoneUCI(), http.StatusUnprocessableEntity, true},
		{"it does, its zones cannot be read", "wan", true, "", 0, false},
	} {
		s := zoneServer(t, c.chosen, c.makes, c.firewall)
		code, msg := s.gateEndpoint(context.Background(), gateEndpointOf("wireguard", true))
		if code != c.code || strings.Contains(msg, way) != c.said || code != 0 && !strings.Contains(msg, "engine.singbox is unavailable: sing-box is not installed") {
			t.Errorf("%s: %d %q", c.name, code, msg)
		}
		if offer := s.enginePluginOffers(s.capabilitySet(context.Background(), false))["wireguard"]; offer.Router != c.said {
			t.Errorf("%s: offered to the form: %v", c.name, offer.Router)
		}
	}
	// The health monitor asks the same: a tunnel the router will run is not down for want of sing-box.
	for zone, want := range map[string]bool{"wan": true, "": false, "old": false} {
		s, off := zoneServer(t, zone, true, zoneUCI()), gateEndpointOf("wireguard", false)
		if got := s.runsWithoutCore(gateEndpointOf("wireguard", true)); got != want || s.runsWithoutCore(off) || s.runsWithoutCore(gateEndpointOf("vless", true)) {
			t.Errorf("zone %q: runs without sing-box %v, want %v (never a connection that is off, never VLESS)", zone, got, want)
		}
	}
	withCore := zoneServer(t, "", true, zoneUCI())
	withCore.caps.set = gateSeed(t, gateCapability(platform.CapEngineSingbox, platform.CapSupported), gateCapability(platform.CapProtocolPrefix+"wireguard", platform.CapSupported)).caps.set
	if withCore.runsWithoutCore(gateEndpointOf("wireguard", true)) {
		t.Error("runs without sing-box where sing-box is there")
	}
	// Another protocol only sing-box runs is not sent there.
	s := zoneServer(t, "", true, zoneUCI())
	if _, msg := s.gateEndpoint(context.Background(), gateEndpointOf("vless", true)); strings.Contains(msg, "let the router") {
		t.Errorf("vless: %q", msg)
	}
}

func TestTunnelZonesOfferedInSettings(t *testing.T) {
	ask := func(s *Server) (out struct {
		Supported            bool
		Zones                []tunnelZone
		WireGuard, AmneziaWG bool
	}) {
		w := httptest.NewRecorder()
		s.handleTunnelZones(w, httptest.NewRequest(http.MethodGet, "/api/native/zones", nil))
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		if out.Supported && out.Zones == nil {
			t.Errorf("zones are not a list: %s", w.Body)
		}
		return out
	}
	got := ask(zoneServer(t, "", true, zoneUCI()))
	if !got.Supported || !got.WireGuard || got.AmneziaWG || fmt.Sprint(got.Zones) != "[{lan false false} {wan true false}]" {
		t.Errorf("OpenWrt: %+v", got)
	}
	if got := ask(zoneServer(t, "", true, "")); !got.Supported || len(got.Zones) != 0 {
		t.Errorf("unread: %+v", got)
	}
	s := zoneServer(t, "", true, zoneUCI())
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	if ask(s).Supported {
		t.Error("offered on KeeneticOS, which runs its own tunnels anyway")
	}
	s = zoneServer(t, "", true, zoneUCI())
	s.cfg.Demo = true
	if ask(s).Supported {
		t.Error("offered in the demo")
	}
}

// A zone chosen once and then renamed or deleted: the planner leaves the tunnels to WayHop, and the review
// went on saying that nothing needs sing-box any more.
func TestReviewSaysWhenTheChosenZoneIsGoneOrOpen(t *testing.T) {
	wg := model.Endpoint{ID: "wg", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Enabled: true}
	awg := model.Endpoint{ID: "awg", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true}
	offWG, vless, own := wg, model.Endpoint{ID: "v", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true}, wg
	offWG.Enabled = false
	own.Engine, own.Owner = model.EngineExternal, model.OwnerExternal
	for _, c := range []struct {
		zone, firewall string
		e              model.Endpoint
		want           string
	}{
		{"wan", zoneUCI(), wg, ""},
		{"old", zoneUCI(), wg, findingTunnelZoneGone},
		{"old", zoneUCI(), awg, findingTunnelZoneGone},
		{"lan", zoneUCI(), wg, findingTunnelZoneOpen},
		{"old", "", wg, ""},
		{"", zoneUCI(), wg, ""},
		{"old", zoneUCI(), offWG, ""},
		{"old", zoneUCI(), vless, ""},
		{"old", zoneUCI(), own, ""},
	} {
		s := zoneServer(t, c.zone, true, c.firewall)
		prof := &model.Profile{Endpoints: []model.Endpoint{c.e}}
		got := ""
		for _, f := range s.tunnelZoneFindings(s.config(), prof) {
			got += f.ID
			if f.Blocks != platform.BlocksNothing || f.Severity != platform.SeverityDegraded || !strings.Contains(f.Remedy, tunnelSetting) || f.Item != c.zone {
				t.Errorf("%+v", f)
			}
		}
		if got != c.want {
			t.Errorf("zone %q, %s: %q, want %q", c.zone, c.e.ID, got, c.want)
		}
	}
	for _, c := range []struct {
		installed, read bool
		e               model.Endpoint
		want            string
	}{{false, false, wg, findingTunnelNoWG}, {true, false, wg, findingTunnelNoWG}, {true, true, wg, ""}, {false, false, awg, ""}, {false, false, own, ""}} {
		s := wgServer(t, &wgRouter{installed: c.installed, read: c.read}, pm.Opkg)
		s.forgetCapabilities()
		s.cfg.NativeFirewallZone = "wan"
		got := ""
		for _, f := range s.tunnelZoneFindings(s.config(), &model.Profile{Endpoints: []model.Endpoint{offWG, vless, c.e}}) {
			if got += f.ID; f.Blocks != platform.BlocksNothing || !strings.Contains(f.Remedy, tunnelSetting) {
				t.Errorf("%+v", f)
			}
		}
		if got != c.want {
			t.Errorf("packages %v, read %v, %s: %q, want %q", c.installed, c.read, c.e.ID, got, c.want)
		}
	}
	devices := func(zone string) int {
		s := zoneServer(t, zone, true, zoneUCI())
		s.caps.set = openWrtWireGuardCapabilities()
		e := model.Endpoint{ID: "wg-conf", Name: "Office", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "198.51.100.40", Port: 443, Enabled: true, Params: executionAWGEndpoint("k").Params}
		return len(s.openwrtWireGuardDevices(config.Config{NativeFirewallZone: zone}, &model.Profile{Endpoints: []model.Endpoint{e}}))
	}
	if a, b := devices("wan"), devices("old"); a != 1 || b != 0 {
		t.Errorf("tunnels made by the router: %d in a zone of its, %d in one that is gone", a, b)
	}
}
