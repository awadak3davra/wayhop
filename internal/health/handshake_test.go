package health

import (
	"testing"
	"time"

	"wayhop/internal/model"
)

func TestADownTunnelSaysWhetherItsServerAnswers(t *testing.T) {
	p := model.Profile{Endpoints: []model.Endpoint{{ID: "wg", Name: "WG", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Server: "203.0.113.10", Port: 51820, Enabled: true,
		Params: map[string]any{"private_key": "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8tMTI=", "peer_public_key": "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8tMTI="}}},
		Groups: []model.Group{{ID: "grp", Name: "G", Type: "urltest", Members: []string{"wg"}}}}
	m := NewMonitor(nil, health_newStore(t, p), nil, false)
	down := time.Now().Add(-100 * time.Second)
	m.record("wg", "WG", "endpoint", Down, 0, down.UnixMilli())
	m.record("wg", "WG", "endpoint", Down, 0, down.UnixMilli())
	both := func() [2]View {
		for _, v := range m.Snapshot() {
			if v.ID == "wg" {
				return [2]View{v, m.viewWithCause("wg")}
			}
		}
		t.Fatal("no view")
		return [2]View{}
	}
	if v := both()[0]; v.State != string(Down) || v.DownSinceMs == 0 {
		t.Fatalf("the fixture is not down: %+v", v)
	}
	ago := func(d time.Duration) Handshake { return Handshake{Known: true, At: time.Now().Add(-d)} }
	for _, c := range []struct {
		name             string
		h                Handshake
		handshake, cause string
	}{
		{"answered since", ago(5 * time.Second), "ok", causeServerNoInternet},
		{"answered before it went down", ago(110 * time.Second), "unknown", causeNoResponse},
		{"an old handshake, heard since", Handshake{Known: true, At: time.Now().Add(-4 * time.Minute), Heard: time.Now().Add(-9 * time.Second)}, "ok", causeServerNoInternet},
		{"heard since, but not lately", Handshake{Known: true, At: time.Now().Add(-4 * time.Minute), Heard: time.Now().Add(-time.Minute)}, "unknown", causeNoResponse},
		{"heard long ago", Handshake{Known: true, At: time.Now().Add(-9 * time.Minute), Heard: time.Now().Add(-8 * time.Minute)}, "failed", causeNoResponse},
		{"silent for longer than a session lives", ago(4 * time.Minute), "failed", causeNoResponse},
		{"never", Handshake{Known: true}, "failed", causeNoResponse},
		{"not read", Handshake{}, "unknown", causeNoResponse},
		{"a clock set back", ago(-time.Hour), "unknown", causeNoResponse},
		{"no packages for it", Handshake{Lacks: "WireGuard"}, "unknown", causeWireGuardMissing},
		{"stopped on the router", Handshake{Stopped: true}, "unknown", causeTunnelStopped},
		{"no packages for AmneziaWG", Handshake{Lacks: "AmneziaWG"}, "unknown", causeAmneziaWGMissing},
	} {
		var asked []string
		m.SetHandshakes(func(id, iface string) Handshake {
			if iface == "" { // the group, which has none
				return Handshake{}
			}
			asked = append(asked, id+" "+iface)
			return c.h
		})
		for i, v := range both() {
			if v.State != string(Down) || v.Handshake != c.handshake || v.CauseID != c.cause || v.Cause == "" || v.CauseFix == "" {
				t.Errorf("%s (%s): handshake %q, cause %q, want %q and %q", c.name, []string{"card", "Test"}[i], v.Handshake, v.CauseID, c.handshake, c.cause)
			}
		}
		if want := "wg " + EndpointIface(p.Endpoints[0], nil, false); len(asked) != 2 || asked[0] != want || asked[1] != want {
			t.Errorf("asked about %q, want %q twice", asked, want)
		}
	}
	// The group it is the only member of is down for the same reason, on its card and after its Test.
	m.SetHandshakes(func(_, iface string) Handshake {
		if iface == "" {
			return Handshake{}
		}
		return Handshake{Lacks: "WireGuard"}
	})
	for i := range 2 {
		var g View
		if i == 1 {
			g = m.ProbeOne(t.Context(), "grp")
		}
		for _, v := range m.Snapshot() {
			if i == 0 && v.ID == "grp" {
				g = v
			}
		}
		if g.State != string(Down) || g.CauseID != causeWireGuardMissing || g.CauseFix == "" {
			t.Errorf("the group (%d): %+v", i, g)
		}
	}
	// One that works is not asked about.
	m.SetHandshakes(func(string, string) Handshake { t.Error("a working tunnel was asked"); return Handshake{} })
	m.record("wg", "WG", "endpoint", Alive, 50, time.Now().UnixMilli())
	m.record("wg", "WG", "endpoint", Alive, 50, time.Now().UnixMilli())
	if v := both()[0]; v.State != string(Alive) || v.Handshake != "ok" || v.CauseID != "" {
		t.Errorf("working: %+v", v)
	}
}
