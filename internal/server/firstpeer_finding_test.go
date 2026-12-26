package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// KeeneticOS's own tunnel is given one server. A .conf with several [Peer] sections loses the networks behind
// the others there, and the review says so; amneziawg-go and OpenWrt call them all.
func TestEndpointFindings_KeeneticTakesTheFirstServer(t *testing.T) {
	s, _ := sharehandlers_server(t)
	find := func(p platform.Platform, e model.Endpoint) *PlanFinding {
		s.platformOf = func() platform.Platform { return p }
		for _, f := range s.endpointFindings(model.Profile{Endpoints: []model.Endpoint{e}}, platform.CapabilitySet{}) {
			if f.ID == "endpoint.peers.first_only" {
				return &f
			}
		}
		return nil
	}
	peers := []any{map[string]any{"server": "192.0.2.4", "public_key": "a"}, map[string]any{"server": "192.0.2.5", "public_key": "b"}}
	awg := model.Endpoint{ID: "a", Name: "Office", Enabled: true, Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG,
		Server: "192.0.2.4", Port: 51820, Params: map[string]any{"peers": peers}}
	wg := awg
	wg.Engine, wg.Protocol = model.EngineSingBox, model.ProtoWireGuard
	for _, e := range []model.Endpoint{awg, wg} {
		f := find(platform.Keenetic, e)
		if f == nil || f.Severity != platform.SeverityDegraded || f.Item != "Office" || !strings.Contains(f.Detail, "only the first") ||
			strings.Contains(f.Remedy, "amneziawg-go") != (e.Protocol == model.ProtoAmneziaWG) {
			t.Fatalf("%s: finding %+v", e.Protocol, f)
		}
		if f := find(platform.OpenWrt, e); f != nil {
			t.Errorf("%s on OpenWrt: %+v", e.Protocol, f)
		}
		one := e
		one.Params = map[string]any{"peers": peers[:1]}
		if f := find(platform.Keenetic, one); f != nil {
			t.Errorf("%s with one server: %+v", e.Protocol, f)
		}
	}
	awg.AWGUserspace = true
	if f := find(platform.Keenetic, awg); f != nil {
		t.Errorf("on amneziawg-go: %+v", f)
	}
}
