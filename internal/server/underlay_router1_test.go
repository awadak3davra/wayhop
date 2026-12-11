package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/store"
	"wayhop/internal/underlay"
)

// routerPinger answers through the devices in alive.
type routerPinger struct{ alive map[string]float64 }

func (r routerPinger) Ping(_ context.Context, dev, _ string, _, count int, _ bool) underlay.PingStats {
	if rtt, ok := r.alive[dev]; ok {
		return underlay.PingStats{Sent: count, Recv: count, RTTMin: rtt, RTTAvg: rtt, RTTMax: rtt, Ran: true}
	}
	return underlay.PingStats{Sent: count, Ran: true}
}

// showWG prints `show interface` the way the router did in test 1.
func showWG(name, remote, via string) string {
	return "               id: " + name + "\n   interface-name: " + name + "\n             type: Wireguard\n" +
		"             link: up\n            state: up\n  remote-endpoint-address: " + remote + "\n              via: " + via + "\n" +
		"        wireguard: \n             peer: \n                   link: running\n"
}

// Router test 1 (build eb4c9631): adopted paths with no endpoint_ip and a WAN `via:` were measured
// down and never tried, and the carried tunnel on the WAN read as "carried by GigabitEthernet1".
func TestUnderlayRouterTest1(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, ndm string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm, "source": "ndm"}, Enabled: true}
	}
	ca := adopt("external-awg1", "Wireguard20")
	ca.Params["endpoint_ip"] = "203.0.113.10"
	ca.Carrier = &model.Carrier{Paths: []string{"external-nwg0-2", "external-nwg1", "external-nwg4", "external-nwg5"}, Direct: true}
	for _, e := range []model.Endpoint{adopt("external-nwg0-2", "Wireguard0"), adopt("external-nwg1", "Wireguard1"),
		adopt("external-nwg4", "Wireguard4"), adopt("external-nwg5", "Wireguard5"), ca} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	running := "interface Wireguard20\n    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n        endpoint 203.0.113.10:8443\n" +
		"        allow-ips 10.0.0.1 255.255.255.255\n!\n"
	s := &Server{cfg: &config.Config{}, store: st, keeneticConfigReader: func(context.Context) (string, error) { return running, nil }}
	shows := map[string]string{
		"Wireguard20": showWG("Wireguard20", "203.0.113.10", "GigabitEthernet1"),
		"Wireguard0":  showWG("Wireguard0", "198.51.100.45", "GigabitEthernet1"),
		"Wireguard1":  showWG("Wireguard1", "198.51.100.22", "GigabitEthernet1"),
		"Wireguard4":  showWG("Wireguard4", "198.51.100.91", "GigabitEthernet1"),
		"Wireguard5":  showWG("Wireguard5", "10.0.0.30", "GigabitEthernet1"), // rides inside CA
	}
	k := &keeneticUnderlay{s: s, tunnel: "external-awg1",
		showInterface: func(_ context.Context, name string) (string, error) { return shows[name], nil },
		pinger:        routerPinger{alive: map[string]float64{"nwg1": 165, "nwg4": 185}}}
	ctx := context.Background()
	if cur, ok := k.Current(ctx); !ok || cur != underlay.Direct {
		t.Fatalf("WAN underlay: current %q %v, want direct", cur, ok)
	}
	if p := k.ProbePath(ctx, "external-nwg1"); !p.OK || p.RTTms != 165 {
		t.Fatalf("nwg1: %+v", p)
	}
	if p := k.ProbePath(ctx, "external-nwg4"); !p.OK || p.RTTms != 185 {
		t.Fatalf("nwg4: %+v", p)
	}
	if p := k.ProbePath(ctx, "external-nwg0-2"); p.OK || !p.Ran || !strings.Contains(p.Reason, "no reply from 203.0.113.10 through nwg0") {
		t.Fatalf("nwg0: %+v", p)
	}
	if p := k.ProbePath(ctx, "external-nwg5"); p.OK || !strings.Contains(p.Reason, "private address") {
		t.Fatalf("nwg5: %+v", p)
	}
	// The same through the machine: the view shows standby with RTTs and the reason of a down path.
	m := underlay.NewMachine(underlay.Config{ID: "external-awg1", Direct: true,
		Paths: []underlay.Path{{ID: "external-nwg0-2"}, {ID: "external-nwg1"}, {ID: "external-nwg4"}, {ID: "external-nwg5"}}}, underlay.Timing{}, k, k)
	k.cached = nil
	k.iptables = func(context.Context, ...string) (string, error) { return "", nil }
	now := time.Now()
	_ = m.Step(ctx, now)
	v := m.View(now)
	got := map[string]string{}
	for _, p := range v.Paths {
		got[p.ID] = p.State + "|" + p.Reason
	}
	if !strings.HasPrefix(got["external-nwg1"], "standby|") || !strings.HasPrefix(got["external-nwg0-2"], "down|no reply") ||
		!strings.Contains(got["external-nwg5"], "private address") {
		t.Fatalf("paths %v", got)
	}
	if v.Active != underlay.Direct || v.State != "direct" {
		t.Fatalf("view state %s active %s", v.State, v.Active)
	}
}

func TestResolvePing(t *testing.T) {
	dir := t.TempDir()
	opt := filepath.Join(dir, "ping")
	if err := os.WriteFile(opt, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	notOnPath := func(string) (string, error) { return "", errors.New("not found") }
	if got := resolvePing([]string{filepath.Join(dir, "missing"), opt}, notOnPath); got != opt {
		t.Fatalf("got %q", got)
	}
	if got := resolvePing([]string{filepath.Join(dir, "missing")}, func(string) (string, error) { return "/x/ping", nil }); got != "/x/ping" {
		t.Fatalf("PATH fallback %q", got)
	}
	if got := resolvePing(nil, notOnPath); got != "ping" {
		t.Fatalf("last resort %q", got)
	}
}
