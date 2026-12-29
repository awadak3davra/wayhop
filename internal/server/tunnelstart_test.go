package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/failover"
	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// The panel said "the traffic stops" for a tunnel whose device was gone, while its sites opened through the
// provider.
func TestWhereTheTrafficOfADeadExitGoes(t *testing.T) {
	s, _ := applytest_server(t)
	m := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	m.Kernel.Plan = &pbr.Plan{Egresses: []pbr.Egress{
		{Tag: "direct", Kind: pbr.EgressWAN},
		{Tag: "one", Kind: pbr.EgressInterface, Iface: "wr_1", Table: 151},
		{Tag: "guarded", Kind: pbr.EgressInterface, Iface: "wr_1", Table: 152, FailClosed: true},
		{Tag: "group", Kind: pbr.EgressInterface, Iface: "wr_1", Ifaces: []string{"wr_1", "wr_2"}, Table: 153},
		{Tag: "list:l", Kind: pbr.EgressInterface, Iface: "wr_1", Ifaces: []string{"wr_2"}, Table: 154},
	}}
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: *m})
	down := map[string]bool{}
	s.routeTables = &routeTableIO{up: func(iface string) bool { return !down[iface] }}
	look := func(what, want string, units ...failover.UnitState) {
		t.Helper()
		past := s.exitsPast(units)
		if _, ok := past["direct"]; ok {
			t.Errorf("%s: an exit without a table of its own is answered for", what)
		}
		var got []string
		for _, tag := range []string{"one", "guarded", "group", "list:l"} {
			if p, ok := past[tag]; !ok {
				t.Errorf("%s: %s is not answered for", what, tag)
			} else if p {
				got = append(got, tag)
			}
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s: past %q, want %q", what, g, want)
		}
	}
	look("every device is there", "")
	down["wr_1"] = true
	look("the first is gone", "one")
	down["wr_2"] = true
	look("both are gone", "one group list:l")
	down = map[string]bool{}
	look("a list told to use the provider while its tunnels are down", "list:l",
		failover.UnitState{Table: 154, List: &failover.ListState{}}, failover.UnitState{Table: 153})
	look("the list is on a tunnel", "", failover.UnitState{Table: 154, Current: "a", List: &failover.ListState{}})

	demo := *s.cfg
	demo.Demo = true
	was := s.cfg
	if s.cfg = &demo; s.exitsPast(nil) != nil {
		t.Error("the demo has no routes to speak of")
	}
	s.cfg = was
	m.Kernel.Plan = nil
	s.recordApplied(true, &appliedRevision{Rev: "without", At: 2, Materialization: *m})
	if past := s.exitsPast(nil); past != nil {
		t.Errorf("no kernel plane, and %v", past)
	}
}

func startRig(t *testing.T) *raiseRig {
	t.Helper()
	r := newRaiseRig(t)
	for _, e := range []model.Endpoint{
		{ID: "wg", Name: "WG", Protocol: model.ProtoWireGuard, Engine: model.EngineSingBox, Server: "198.51.100.7", Port: 51820},
		{ID: "vless", Name: "V", Protocol: model.ProtoVLESS, Engine: model.EngineSingBox, Server: "198.51.100.8", Port: 443},
	} {
		if err := r.s.store.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	plan := r.s.supervisedBaseline().Materialization.nativeTarget()
	plan.OpenWrt = []netvpn.Plan{{Iface: "wr_a"}, {Iface: "wr_b"}}
	plan.Decisions = []nativeplan.EndpointDecision{{EndpointID: "wg", Path: nativeplan.PathNativeCreate, Interface: "wr_a"}}
	r.down["wr_a"] = true
	r.status = `{"up":false,"pending":false,"autostart":false}`
	was := tunnelStartWait
	tunnelStartWait = 40 * time.Millisecond
	t.Cleanup(func() { tunnelStartWait = was })
	return r
}

// press is the button on the connection's card; what the network service is asked goes to r.asked.
func (r *raiseRig) press(id string) *httptest.ResponseRecorder {
	r.asked = nil
	req := httptest.NewRequest(http.MethodPost, "/api/endpoints/"+id+"/start", strings.NewReader("{}"))
	req.SetPathValue("id", id)
	w := httptest.NewRecorder()
	r.s.handleStartTunnel(w, req)
	return w
}

// A tunnel stopped in the router's own panel stayed stopped: Apply had nothing to apply, and the way back
// was ifup over SSH.
func TestAStoppedTunnelIsStartedFromThePanel(t *testing.T) {
	works := func(r *raiseRig) {
		run := r.s.wanRun
		r.s.wanRun = func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := run(ctx, name, args...)
			if err == nil && args[2] == "up" {
				r.down["wr_a"] = false
			}
			return out, err
		}
	}
	r := startRig(t)
	works(r)
	r.s.readHandshake = func(_ context.Context, id, iface string) (health.Handshake, int64) {
		return health.Handshake{Stopped: r.down[iface]}, 0
	}
	r.s.tunnelHandshake("wg", "wr_a")
	r.s.bg.wg.Wait()
	if h := r.s.tunnelHandshake("wg", "wr_a"); !h.Stopped {
		t.Errorf("read before: %+v", h)
	}
	if w := r.press("wg"); w.Code != http.StatusOK || strings.Join(r.asked, ", ") != "status wr_a, up wr_a" {
		t.Errorf("stopped: %d %s, asked %q", w.Code, w.Body, r.asked)
	}
	if h := r.s.tunnelHandshake("wg", "wr_a"); h.Stopped {
		t.Error("the started tunnel is still called stopped")
	}
	r.s.bg.wg.Wait()
	if w := r.press("wg"); w.Code != http.StatusOK || len(r.asked) != 0 {
		t.Errorf("it runs already: %d %s, asked %q", w.Code, w.Body, r.asked)
	}
	// The service calls it up and its device is gone: a start alone does nothing then.
	r = startRig(t)
	works(r)
	r.status = `{"up":true,"pending":false,"autostart":true}`
	if w := r.press("wg"); w.Code != http.StatusOK || strings.Join(r.asked, ", ") != "status wr_a, down wr_a, up wr_a" {
		t.Errorf("up without a device: %d %s, asked %q", w.Code, w.Body, r.asked)
	}

	r = startRig(t)
	r.status = `{"up":false,"pending":true,"autostart":true,"errors":[{"subsystem":"wireguard","code":"NO_DEVICE"}]}`
	if w := r.press("wg"); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "NO_DEVICE") {
		t.Errorf("the device never came: %d %s", w.Code, w.Body)
	}
	r = startRig(t)
	r.fail["up"] = true
	if w := r.press("wg"); w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "service refused") {
		t.Errorf("refused: %d %s", w.Code, w.Body)
	}
	for id, code := range map[string]int{"vless": http.StatusConflict, "nobody": http.StatusNotFound} {
		if w := r.press(id); w.Code != code || len(r.asked) != 0 {
			t.Errorf("%s: %d %s, asked %q", id, w.Code, w.Body, r.asked)
		}
	}
	r.s.supervisedBaseline().Materialization.nativeTarget().Platform = platform.Keenetic
	if w := r.press("wg"); w.Code != http.StatusConflict || len(r.asked) != 0 {
		t.Errorf("KeeneticOS: %d %s, asked %q", w.Code, w.Body, r.asked)
	}
	r = startRig(t)
	r.s.supervisedBaseline().Materialization.nativeTarget().Decisions[0].Interface = "wr_c"
	if w := r.press("wg"); w.Code != http.StatusConflict || len(r.asked) != 0 {
		t.Errorf("an interface the plan does not make: %d %s, asked %q", w.Code, w.Body, r.asked)
	}
	r = startRig(t)
	off := *r.s.cfg
	off.Demo = true
	r.s.cfg = &off
	if w := r.press("wg"); w.Code != http.StatusOK || len(r.asked) != 0 {
		t.Errorf("the demo: %d %s, asked %q", w.Code, w.Body, r.asked)
	}
}

// Only a tunnel WayHop made can be started, and only one that is not there is called stopped.
func TestWhichTunnelIsStopped(t *testing.T) {
	r := startRig(t)
	for _, c := range []struct {
		id, iface string
		down      bool
		want      bool
	}{{"wg", "wr_a", true, true}, {"wg", "wr_a", false, false}, {"vless", "wr_z", true, false}, {"wg", "awg0", true, false}} {
		r.down[c.iface] = c.down
		if h, _ := r.s.askHandshake(t.Context(), c.id, c.iface); h.Known || h.Stopped != c.want {
			t.Errorf("%+v: %+v", c, h)
		}
	}
}

// Every tunnel stopped at once is not a lost uplink, unless the uplink is lost.
func TestATunnelThatIsOffWhileTheRouterHasAWayOut(t *testing.T) {
	const head = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
	lan := "br-lan\t004DA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	wan := "eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
	r := startRig(t)
	was := kernelRoutesPath
	t.Cleanup(func() { kernelRoutesPath = was })
	kernelRoutesPath = filepath.Join(t.TempDir(), "route")
	if r.s.tunnelOff("wr_a") {
		t.Error("the routes could not be read")
	}
	r.down["nwg0"] = true
	for routes, want := range map[string]bool{
		head + lan + wan: true,
		head + lan:       false,
		head + lan + strings.Replace(wan, "eth0", "wr_b", 1):                                   false,
		head + lan + strings.Replace(wan, "\t00000000\t0\t0\t0\n", "\t00000080\t0\t0\t0\n", 1): false, // half of the net
	} {
		if err := os.WriteFile(kernelRoutesPath, []byte(routes), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := r.s.tunnelOff("wr_a"); got != want {
			t.Errorf("off %v, want %v, with\n%s", got, want, routes)
		}
		if r.s.tunnelOff("wr_b") || r.s.tunnelOff("nwg0") || r.s.tunnelOff("") {
			t.Error("one that runs, or one the router runs by itself, is called off")
		}
	}
}

// One the network service does not know is made again as an Apply's first step makes it.
func TestAStoppedTunnelThatIsGoneIsMadeAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		comes bool
		code  int
		says  string
	}{
		{"made", nil, true, http.StatusOK, "ok"},
		{"somebody changed it", errors.New("the configuration changed"), false, http.StatusBadGateway, "the configuration changed"},
		{"there, and disabled", nil, false, http.StatusBadGateway, "disabled in the router's network settings"},
	} {
		r, made := startRig(t), 0
		r.fail["status"] = true
		ops := applyExecOps{prepareNative: func(_ context.Context, target nativeplan.Plan) error {
			if made++; len(target.OpenWrt) != 2 {
				t.Errorf("%s: made from %+v", c.name, target)
			}
			r.down["wr_a"] = !c.comes
			return c.err
		}}
		r.s.execOps = &ops
		if w := r.press("wg"); w.Code != c.code || !strings.Contains(w.Body.String(), c.says) || made != 1 {
			t.Errorf("%s: %d %s, made %d times", c.name, w.Code, w.Body, made)
		}
	}
}
