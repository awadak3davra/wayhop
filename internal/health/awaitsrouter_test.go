package health

import (
	"testing"

	"wayhop/internal/model"
)

// A WireGuard connection the router itself will run is not "down, install sing-box" while it waits for its
// first Apply: nothing is wrong with it. Once it is on the router its own probe speaks.
func TestTunnelThatAwaitsTheRouterIsNotBlamedOnTheCore(t *testing.T) {
	wg := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Server: "203.0.113.9", Port: 51820, Enabled: true,
			Params: map[string]any{"private_key": "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8tMTI=", "peer_public_key": "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8tMTI="}}
	}
	p := model.Profile{Endpoints: []model.Endpoint{wg("e-router"), wg("e-core")},
		Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{"e-router"}}}}
	m := NewMonitor(nil, health_newStore(t, p), nil, false)
	now := nowMS()
	for _, id := range []string{"e-router", "e-core"} {
		m.record(id, id, "endpoint", Down, 0, now)
		m.record(id, id, "endpoint", Down, 0, now)
	}
	core := false
	m.SetCoreAvailable(func() bool { return core })
	m.SetRunsWithoutCore(func(e model.Endpoint) bool { return e.ID == "e-router" })
	check := func(when, id, state, cause string) {
		t.Helper()
		views := map[string]View{}
		for _, v := range m.Snapshot() {
			views[v.ID] = v
		}
		if v := views[id]; v.State != state || v.CauseID != cause || v.Name == "" || v.Kind == "" {
			t.Errorf("%s: %s reads %+v, want %s %q", when, id, v, state, cause)
		}
		if id == "g" {
			return
		}
		if v := m.viewWithCause(id); v.State != state || v.CauseID != cause {
			t.Errorf("%s: Test on %s reads %s %q, want %s %q", when, id, v.State, v.CauseID, state, cause)
		}
	}
	check("before the Apply", "e-router", string(Unknown), "")
	check("before the Apply", "g", string(Unknown), "")
	check("before the Apply", "e-core", string(Down), causeEngineMissing)
	core = true
	check("with the core", "e-router", string(Down), causeNoResponse)
	core = false
	m.SetNativeInterfaceResolver(func() (map[string]string, bool) { return map[string]string{"e-router": "wr_1"}, true })
	check("on the router", "e-router", string(Down), causeNoResponse)
}
