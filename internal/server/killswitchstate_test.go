package server

import (
	"slices"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/failover"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

func unheldProfile() *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "nl", Name: "nl", Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": "awg0"}},
			{ID: "fi", Name: "fi", Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": "awg1"}},
			{ID: "wg", Name: "wg", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard},
			{ID: "px", Name: "px", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS},
		},
		Groups: []model.Group{
			{ID: "k", Name: "k", Type: model.GroupFallback, KillSwitch: true, Members: []string{"nl"}},
			{ID: "kpx", Name: "kpx", Type: model.GroupFallback, KillSwitch: true, Members: []string{"px"}},
			{ID: "kwg", Name: "kwg", Type: model.GroupFallback, KillSwitch: true, Members: []string{"wg"}},
		},
	}
}

// A list whose choice is off keeps its first tunnel, in an egress of its own that drops, and the elector
// puts that table's route back when the tunnel returns.
func TestKillSwitchedListWithoutAChoiceIsLookedAfter(t *testing.T) {
	p := unheldProfile()
	p.RoutingLists = []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "fi", Candidates: []string{"fi", "k"}, Manual: []string{"198.51.100.0/24"}}}
	plan, _, err := pbr.Compile(p, pbr.Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	units := fastestUnitsFrom(plan, p, map[string]string{"nl": "awg0", "fi": "awg1"},
		func(model.RoutingList) []string { return []string{"203.0.113.1:443"} }, nil, 0)
	if len(units) != 1 || !slices.Equal(units[0].Candidates, []string{"fi"}) || units[0].Policy != failover.PolicyOrdered ||
		units[0].List == nil || units[0].List.OnAllDown != model.OnAllDownKeep {
		t.Fatalf("%+v", units)
	}
	// Its route is put back when the link returns, whether its targets answer or not.
	lost := lostTableRoutes(plan, p, map[int]string{}, func(string) bool { return true })
	if len(lost) != 1 || lost[0].Table != egressTable(t, plan, model.ListEgressTag("l")) {
		t.Fatalf("lost routes %+v", lost)
	}
}

// With one tunnel to go by, silent targets are no reason to empty the table: the tunnel may work and only
// they not answer. A choice between two still ends in the block.
func TestSilentTargetsDoNotCloseTheOnlyTunnel(t *testing.T) {
	for _, c := range []struct {
		name string
		cand []string
		on   bool
		want string
	}{
		{"one tunnel", []string{"fi"}, true, model.OnAllDownKeep},
		{"a tunnel and a proxy", []string{"fi", "px"}, true, model.OnAllDownKeep},
		{"two tunnels", []string{"fi", "nl"}, true, model.OnAllDownBlock},
	} {
		p := unheldProfile()
		p.RoutingLists = []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "fi", Candidates: c.cand, Manual: []string{"198.51.100.0/24"},
			Fastest: &model.FastestPolicy{Enabled: c.on, OnAllDown: model.OnAllDownBlock}}}
		plan, _, err := pbr.Compile(p, pbr.Options{ListEgresses: true})
		if err != nil {
			t.Fatal(err)
		}
		units := fastestUnitsFrom(plan, p, map[string]string{"nl": "awg0", "fi": "awg1"},
			func(model.RoutingList) []string { return []string{"203.0.113.1:443"} }, nil, 0)
		if len(units) != 1 || units[0].List == nil || units[0].List.OnAllDown != c.want {
			t.Errorf("%s: %+v", c.name, units)
		}
	}
}

// A kill-switched group whose tunnels only the core carries has no way out without it, "direct" or not.
func TestFormWithoutCoreBlocksAKillSwitchedGroupLeftWithDirect(t *testing.T) {
	src := *unheldProfile()
	src.Groups = append(src.Groups, model.Group{ID: "kd", Name: "kd", Type: model.GroupFallback, KillSwitch: true, Members: []string{"px", "direct"}},
		model.Group{ID: "od", Name: "od", Type: model.GroupFallback, Members: []string{"px", "direct"}})
	src.RoutingLists = []model.RoutingList{
		{ID: "held", Name: "held", Enabled: true, Outbound: "kd", Manual: []string{"198.51.100.0/24"}},
		{ID: "open", Name: "open", Enabled: true, Outbound: "od", Manual: []string{"203.0.113.0/24"}}}
	form, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	if held := form.RoutingLists[0]; !held.Enabled || held.Outbound != model.OutboundBlock {
		t.Errorf("not blocked: %+v", held)
	}
	if open := form.RoutingLists[1]; open.Outbound != "od" {
		t.Errorf("a group no kill switch covers lost its way out: %+v", open)
	}
}

// A chain that follows a kill-switched group asks through its tunnels only.
func TestDNSChainKeepsAKillSwitchedGroupOffTheProvider(t *testing.T) {
	p := unheldProfile()
	for _, ks := range []bool{false, true} {
		p.Groups = []model.Group{{ID: "g", Name: "g", Type: model.GroupFallback, KillSwitch: ks, Members: []string{"nl", "direct"}}}
		rows, err := expandChainRows(p, []chainRowReq{{Address: "192.0.2.53", Via: "g"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{false: 2, true: 1}[ks]; len(rows) != want || rows[0].Iface != "awg0" {
			t.Errorf("kill switch %v: %+v", ks, rows)
		}
	}
}

// The form without the core blocks a list that blocks by its own choice, as it does one under a kill switch:
// it was switched off instead, and its traffic took the router's own route.
func TestFormWithoutCoreKeepsAListsOwnBlock(t *testing.T) {
	src := *unheldProfile()
	list := func(id, allDown string, cands ...string) model.RoutingList {
		rl := model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: cands[0], Candidates: cands, Manual: []string{"198.51.100.0/24"},
			Fastest: &model.FastestPolicy{Enabled: true, OnAllDown: allDown}}
		return rl
	}
	src.RoutingLists = []model.RoutingList{list("held", model.OnAllDownBlock, "px"), list("open", "", "px"), list("both", model.OnAllDownBlock, "px", "nl")}
	form, _, _, err := coreFreeProfile(src, *config.Default(), coreguardtest_required, false)
	if err != nil {
		t.Fatal(err)
	}
	held, open, both := form.RoutingLists[0], form.RoutingLists[1], form.RoutingLists[2]
	if !held.Enabled || held.Outbound != model.OutboundBlock {
		t.Errorf("a list that blocks goes to the provider without the core: %+v", held)
	}
	if open.Enabled {
		t.Errorf("a list that asks for the provider is held: %+v", open)
	}
	if !model.ListFailsClosed(&form, both) || both.Outbound != "nl" {
		t.Errorf("the tunnel that is left lost the block: %+v", both)
	}
	if got := killSwitchBlocks(src, form); !got[pbr.ZoneFromList+":held"] || len(got) != 1 {
		t.Errorf("blocks the backstop holds: %v", got)
	}
}
