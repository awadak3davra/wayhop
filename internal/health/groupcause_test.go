package health

import (
	"testing"

	"wayhop/internal/model"
)

func TestAGroupIsDownForWhatItsMembersAre(t *testing.T) {
	down := func(id, cause string) View {
		return View{ID: id, State: string(Down), CauseID: cause, Cause: "title of " + cause, CauseFix: "fix of " + cause}
	}
	wg, wg2, quiet := down("wg", causeWireGuardMissing), down("wg2", causeWireGuardMissing), down("quiet", causeNoResponse)
	alive, noNet := View{ID: "alive", State: string(Alive)}, down("nonet", causeServerNoInternet)
	other := down("other", causeWireGuardMissing) // the same name, other words: one log line each
	other.Cause = "title of another"
	unchecked := View{ID: "new", State: string(Unknown)}
	// One that has a cause of its own keeps it.
	views := []View{wg, down("g", causeTunnelNotRunning)}
	passGroupCauses([]model.Group{{ID: "g", Members: []string{"wg"}}}, views, map[string]int{"wg": 0, "g": 1})
	if views[1].CauseID != causeTunnelNotRunning {
		t.Errorf("a cause of the group's own became %q", views[1].CauseID)
	}
	for _, c := range []struct {
		name    string
		members []View
		state   State
		want    string
	}{
		{"both for one reason", []View{wg, wg2}, Down, causeWireGuardMissing},
		{"one of them not checked yet", []View{unchecked, wg}, Down, causeWireGuardMissing},
		{"for two reasons", []View{wg, noNet}, Down, causeNoResponse},
		{"one in other words", []View{wg, other}, Down, causeNoResponse},
		{"one just silent", []View{wg, quiet}, Down, causeNoResponse},
		{"works", []View{alive, wg}, Alive, ""},
	} {
		inner, outer := down("inner", causeNoResponse), down("outer", causeNoResponse)
		if inner.State = string(c.state); c.state != Down {
			inner.CauseID, inner.Cause, inner.CauseFix = "", "", ""
			outer = inner
			outer.ID = "outer"
		}
		views := append([]View{outer, inner}, c.members...)
		g := model.Group{ID: "inner"}
		for _, m := range c.members {
			g.Members = append(g.Members, m.ID)
		}
		groups := []model.Group{{ID: "outer", Members: []string{"inner", "gone"}}, g}
		idx := map[string]int{}
		for i, v := range views {
			idx[v.ID] = i
		}
		passGroupCauses(groups, views, idx)
		for _, v := range views[:2] {
			if v.CauseID != c.want || c.want != "" && v.CauseFix != "fix of "+c.want {
				t.Errorf("%s: %s is down for %q (%s), want %q", c.name, v.ID, v.CauseID, v.CauseFix, c.want)
			}
		}
	}
}
