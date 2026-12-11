package pbr

import (
	"slices"
	"testing"

	"wayhop/internal/model"
)

// Options.ElectedMembers moves a group's seed to the elected member's device, and only to a device of
// that group; the candidate set (Devices) is the same either way.
func TestCompileSeedsTheElectedMember(t *testing.T) {
	ep := func(id, iface string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": iface}}
	}
	p := model.Profile{
		Endpoints: []model.Endpoint{ep("cz", "nwg1"), ep("nl", "nwg3"), ep("other", "nwg9")},
		Groups:    []model.Group{{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{"cz", "nl"}}},
		RoutingLists: []model.RoutingList{
			{ID: "tg", Name: "TG", Outbound: "g", Enabled: true, Manual: []string{"149.154.160.0/20"}},
			{ID: "x", Name: "X", Outbound: "other", Enabled: true, Manual: []string{"192.0.2.0/24"}},
		},
	}
	seed := func(elected map[string]string) Egress {
		t.Helper()
		plan, _, err := Compile(&p, Options{ElectedMembers: elected})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range plan.Egresses {
			if e.Tag == "g" {
				return e
			}
		}
		t.Fatal("no egress for the group")
		return Egress{}
	}
	base := seed(nil)
	if base.Iface != "nwg1" {
		t.Fatalf("pin %q", base.Iface)
	}
	for elected, want := range map[string]string{"nl": "nwg3", "other": "nwg1", "missing": "nwg1", "": "nwg1"} {
		got := seed(map[string]string{"g": elected})
		gd, bd := got.Devices(), base.Devices()
		slices.Sort(gd)
		slices.Sort(bd)
		if got.Iface != want || !slices.Equal(gd, bd) {
			t.Errorf("elected %q: seed %q devices %v, want %q over %v", elected, got.Iface, gd, want, bd)
		}
	}
}

// A seed-device change alone is no reflush for a held table; any other route change still is.
func TestReflushTablesHeld(t *testing.T) {
	prev := "ip route add default dev nwg1 table 152 2>/dev/null || true\nip route add default dev nwg5 table 153 2>/dev/null || true\n"
	next := "ip route add default dev nwg3 table 152 2>/dev/null || true\nip route add default dev nwg6 table 153 2>/dev/null || true\n"
	got := ReflushTablesHeld(prev, next, map[int]bool{152: true})
	if !slices.Equal(got, []string{"ip route flush table 153 2>/dev/null || true"}) {
		t.Fatalf("reflush %q", got)
	}
	kill := next + "ip route replace blackhole default metric 1000 table 152 2>/dev/null || true\n"
	if got := ReflushTablesHeld(prev, kill, map[int]bool{152: true, 153: true}); !slices.Equal(got, []string{"ip route flush table 152 2>/dev/null || true"}) {
		t.Fatalf("a held table with another route change: %q", got)
	}
}
