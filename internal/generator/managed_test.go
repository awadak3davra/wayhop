package generator

import (
	"reflect"
	"testing"

	"wayhop/internal/model"
)

// TestGroupOutboundManagedEmitsSelector pins F4b slice 1: a Managed group is emitted as a plain
// sing-box `selector` (so sing-box's own urltest prober can't fight the daemon control loop),
// regardless of its Type, and carries NO urltest url/interval/tolerance/idle_timeout. Its members
// and the opt-in interrupt flag round-trip. An UNMANAGED group is byte-identical to before.
func TestGroupOutboundManagedEmitsSelector(t *testing.T) {
	for _, gt := range []model.GroupType{model.GroupURLTest, model.GroupFallback, model.GroupSelector} {
		g := &model.Group{ID: "g", Type: gt, Members: []string{"a", "b"}, Managed: true,
			Test: &model.Health{URL: "http://x/204", Interval: 30, Tolerance: 80}}
		ob := groupOutbound(g)
		if ob["type"] != "selector" {
			t.Errorf("managed %s: type=%v, want selector", gt, ob["type"])
		}
		for _, k := range []string{"url", "interval", "tolerance", "idle_timeout"} {
			if _, ok := ob[k]; ok {
				t.Errorf("managed %s: unexpected urltest key %q on a selector: %v", gt, k, ob[k])
			}
		}
		if !reflect.DeepEqual(ob["outbounds"], []string{"a", "b"}) {
			t.Errorf("managed %s: outbounds=%v, want members in order", gt, ob["outbounds"])
		}
	}

	// A managed group NEVER emits the static interrupt_exist_connections flag — even with
	// InterruptOnSwitch set — because the daemon control loop interrupts DECISION-AWARE (F11:
	// hard-cut on an emergency switch, drain on a graceful failback). A static "interrupt on every
	// switch" would wrongly kill connections on a graceful failback.
	gi := &model.Group{ID: "g", Type: model.GroupURLTest, Members: []string{"a"}, Managed: true, InterruptOnSwitch: true}
	if _, ok := groupOutbound(gi)["interrupt_exist_connections"]; ok {
		t.Errorf("managed group must not emit static interrupt_exist_connections (daemon controls it)")
	}

}

// A "fastest" group is a selector the daemon moves, on its first member until then, unless the delays
// of its members cannot be compared: a tunnel is pinged, a proxy fetches a page, "direct" is neither.
func TestFastestGroupIsMeasuredByWhoCanCompare(t *testing.T) {
	proxy := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true}
	}
	p := &model.Profile{
		Endpoints: []model.Endpoint{proxy("p1"), proxy("p2"),
			{ID: "awg", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true},
			{ID: "ovpn", Engine: model.EngineExternal, Protocol: "openvpn", Enabled: true},
			{ID: "wg", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Enabled: true}},
		Groups: []model.Group{
			{ID: "proxies", Type: model.GroupURLTest, Members: []string{"p1", "p2"}},
			{ID: "tunnels", Type: model.GroupURLTest, Members: []string{"awg", "ovpn", "wg"}},
			{ID: "loop", Type: model.GroupURLTest, Members: []string{"p1", "loop"}},
		},
	}
	for _, c := range []struct {
		name    string
		typ     model.GroupType
		members []string
		core    bool
	}{
		{"proxies", model.GroupURLTest, []string{"p1", "p2"}, false},
		{"tunnels", model.GroupURLTest, []string{"awg", "ovpn", "wg"}, false},
		{"a tunnel beside a proxy", model.GroupURLTest, []string{"p1", "awg"}, true},
		{"an adopted tunnel beside a proxy", model.GroupURLTest, []string{"ovpn", "p1"}, true},
		{"groups of one kind", model.GroupURLTest, []string{"p1", "proxies"}, false},
		{"groups of two kinds", model.GroupURLTest, []string{"proxies", "tunnels"}, true},
		{"a group in itself", model.GroupURLTest, []string{"loop"}, false},
		{"direct as a member", model.GroupURLTest, []string{"p1", "direct"}, true},
		{"in order", model.GroupFallback, []string{"p1", "awg"}, false},
		{"manual", model.GroupSelector, []string{"p1", "awg"}, false},
	} {
		if got := coreMeasures(p, &model.Group{ID: "g", Type: c.typ, Members: c.members}); got != c.core {
			t.Errorf("%s: measured by the core = %v, want %v", c.name, got, c.core)
		}
	}
	if coreMeasures(p, &model.Group{ID: "g", Type: model.GroupURLTest, Members: []string{"p1", "awg"}, Managed: true}) {
		t.Error("a managed group is the daemon's whatever it holds")
	}
	ob := groupOutbound(&p.Groups[0])
	if ob["type"] != "selector" || ob["default"] != "p1" || ob["interval"] != nil || ob["url"] != nil {
		t.Errorf("a fastest group of proxies: %v", ob)
	}
}
