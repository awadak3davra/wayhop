package pbr

import (
	"slices"
	"testing"

	"wayhop/internal/model"
)

// A device sent past the VPN follows a kill-switched list for the addresses both hold, and only then.
func TestHeldExemptions(t *testing.T) {
	wg := model.Endpoint{ID: "wg", Name: "wg", Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": "wg0"}}
	p := model.Profile{Endpoints: []model.Endpoint{wg},
		Groups:       []model.Group{{ID: "ks", Name: "ks", Type: model.GroupFallback, Members: []string{"wg"}, KillSwitch: true}},
		DeviceGroups: []model.DeviceGroup{{ID: "tv", Name: "TV", Members: []model.DeviceMember{{IP: "192.168.77.20"}}}},
	}
	tv := func(id, cidr string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: "direct", Manual: []string{cidr}, ScopeMode: "only", ScopeGroups: []string{"tv"}}
	}
	p.RoutingLists = []model.RoutingList{
		{ID: "held", Name: "held", Enabled: true, Outbound: "ks", Manual: []string{"198.51.100.0/24"}},
		{ID: "open", Name: "open", Enabled: true, Outbound: "wg", Manual: []string{"203.0.113.0/24"}},
		tv("inside", "198.51.100.8/32"), tv("around", "198.51.0.0/16"), tv("open-tv", "203.0.113.8/32"),
	}
	plan, _, err := Compile(&p, Options{ListEgresses: true, Devices: map[string]string{"wg": "nwg3"}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, zone := range plan.HeldExemptions() {
		o, ok := plan.ZoneOrigin(zone)
		if !ok {
			t.Fatalf("no origin for the zone %q", zone)
		}
		got = append(got, o.ID)
	}
	slices.Sort(got)
	if want := []string{"around", "inside"}; !slices.Equal(got, want) {
		t.Errorf("exemptions under a kill switch: %q, want %q", got, want)
	}
}
