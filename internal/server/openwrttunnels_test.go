package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// On OpenWrt with no firewall zone named (the panel has no field for one) WayHop runs its tunnels itself:
// sing-box a WireGuard one, amneziawg-go or the kernel module an AmneziaWG one. The save check and the
// review asked for netifd's handlers and kmod-wireguard all the same: a WireGuard connection could not be
// saved switched on, one from a backup blocked every Apply, and a running AmneziaWG one could not be edited.

// openWrtBareCapabilities is OpenWrt with sing-box and none of the router's own tunnel packages.
func openWrtBareCapabilities(protos ...string) platform.CapabilitySet {
	handlers := map[string]bool{"dhcp": true}
	for _, p := range protos {
		handlers[p] = true
	}
	set := platform.Evaluate(platform.Capabilities{Platform: string(platform.OpenWrt), Native: map[string]bool{},
		NetifdProtos: handlers, PackageManager: "apk",
		Installable: map[string]string{"wireguard": "kmod-wireguard", "amneziawg": "kmod-amneziawg"}},
		platform.RuntimeFacts{SingboxRunnable: true, SingboxVersion: "sing-box version 1.14.4"})
	set.ProbedAt = time.Now()
	return set
}

func wireGuardOnCore() model.Endpoint {
	e := qa133Endpoint("wg-core")
	e.Engine, e.Protocol = model.EngineSingBox, model.ProtoWireGuard
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"} {
		delete(e.Params, k)
	}
	return e
}

func TestOpenWrtTunnelsNeedNoRouterPackages(t *testing.T) {
	set := openWrtBareCapabilities()
	findings := func(s *Server, e model.Endpoint) (out []PlanFinding) {
		for _, f := range s.endpointFindings(model.Profile{Endpoints: []model.Endpoint{e}}, set) {
			if strings.HasPrefix(f.ID, "endpoint.protocol.") || strings.HasPrefix(f.ID, "endpoint.engine.") {
				out = append(out, f)
			}
		}
		return out
	}
	s := qa133Server(t, platform.OpenWrt, set, true, true)
	for _, e := range []model.Endpoint{wireGuardOnCore(), qa133Endpoint("awg")} {
		if code, msg := s.gateEndpoint(context.Background(), e); code != 0 {
			t.Errorf("%s refused: %d %s", e.ID, code, msg)
		}
		if got := findings(s, e); len(got) != 0 {
			t.Errorf("%s: %+v", e.ID, got)
		}
	}
	offers := s.enginePluginOffers(set)
	if wg, a := offers["wireguard"], offers["amneziawg"]; !wg.Carried || !wg.Core || !a.Carried || a.Core || !a.Installed {
		t.Errorf("offers %+v", offers)
	}

	// amneziawg-go still to install: saved, and the review asks for it - also where the router has the awg
	// tools and their handler but no module, which it took for a working AmneziaWG.
	for _, protos := range [][]string{nil, {"amneziawg"}} {
		set = openWrtBareCapabilities(protos...)
		s = qa133Server(t, platform.OpenWrt, set, true, false)
		if code, msg := s.gateEndpoint(context.Background(), qa133Endpoint("awg")); code != 0 {
			t.Errorf("%v: refused: %d %s", protos, code, msg)
		}
		if got := findings(s, qa133Endpoint("awg")); len(got) != 1 || got[0].ID != "endpoint.engine.amneziawg_go" ||
			got[0].Blocks != platform.BlocksFeature || strings.Contains(got[0].Detail, ";") {
			t.Errorf("%v: %+v", protos, got)
		}
	}

	// Nothing can run it: neither a module nor /dev/net/tun.
	s = qa133Server(t, platform.OpenWrt, set, false, true)
	if code, msg := s.gateEndpoint(context.Background(), qa133Endpoint("awg")); code != http.StatusUnprocessableEntity ||
		!strings.Contains(msg, "/dev/net/tun") || strings.Contains(msg, "netifd") {
		t.Errorf("no tun: %d %s", code, msg)
	}
	if got := findings(s, qa133Endpoint("awg")); len(got) != 1 || got[0].ID != "endpoint.engine.amneziawg" || !strings.Contains(got[0].Detail, "/dev/net/tun") {
		t.Errorf("no tun: %+v", got)
	}

	// The Components row names what runs it, not a router's own AmneziaWG that no Apply makes.
	s = qa133Server(t, platform.OpenWrt, openWrtAWGCapabilities(), true, true)
	s.caps.set.ProbedAt = time.Now()
	if st := s.awgComponent(context.Background(), model.Profile{Endpoints: []model.Endpoint{qa133Endpoint("awg")}}); awgRuns(st)["awg"] != "userspace" || !st.Needed {
		t.Errorf("component %+v", st)
	}

	// With no zone named nothing but the core runs a WireGuard one, and the refusal says what to install.
	bare := platform.Evaluate(platform.Capabilities{Platform: string(platform.OpenWrt), Native: map[string]bool{},
		NetifdProtos: map[string]bool{"dhcp": true}, Installable: map[string]string{}}, platform.RuntimeFacts{})
	bare.ProbedAt = time.Now()
	s = qa133Server(t, platform.OpenWrt, bare, true, true)
	if code, msg := s.gateEndpoint(context.Background(), wireGuardOnCore()); code != http.StatusUnprocessableEntity || !strings.Contains(msg, "not installed. Install sing-box on the Components page.") {
		t.Errorf("no core: %d %s", code, msg)
	}
}

// A refusal names the package to install, so it is not given on an observation made before the install.
func TestRefusedSaveLooksAtTheRouterAgain(t *testing.T) {
	probedAt := func(s *Server) time.Time {
		s.caps.mu.Lock()
		defer s.caps.mu.Unlock()
		return s.caps.set.ProbedAt
	}
	for _, c := range []struct {
		age   time.Duration
		again bool
	}{{time.Minute, true}, {0, false}} {
		set := openWrtBareCapabilities()
		set.ProbedAt = time.Now().Add(-c.age)
		s := qa133Server(t, platform.OpenWrt, set, true, true)
		s.cfg.NativeFirewallZone = "vpn"
		s.gateEndpoint(context.Background(), qa133Endpoint("awg"))
		if again := !probedAt(s).Equal(set.ProbedAt); again != c.again {
			t.Errorf("an observation %v old: asked again %v, want %v", c.age, again, c.again)
		}
	}
}
