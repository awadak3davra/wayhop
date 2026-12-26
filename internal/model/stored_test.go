package model

import "testing"

func TestValidateStoredTakesWhatIsOnlyUnfinished(t *testing.T) {
	ep := func(id string, on bool) Endpoint { e := stoodIn(id); e.Enabled = on; return e }
	list := func(out string) RoutingList {
		return RoutingList{ID: "l", Name: "L", Manual: []string{"example.com"}, Outbound: out, Enabled: true}
	}
	unfinished := map[string]Profile{
		"a group with no members":       {Groups: []Group{{ID: "g", Name: "G", Type: GroupURLTest}}},
		"a member that was deleted":     {Endpoints: []Endpoint{ep("a", true)}, Groups: []Group{{ID: "g", Name: "G", Type: GroupURLTest, Members: []string{"a", "gone", "gone2"}}}},
		"a member that is switched off": {Endpoints: []Endpoint{ep("a", false)}, Groups: []Group{{ID: "g", Name: "G", Type: GroupURLTest, Members: []string{"a"}}}},
		"a list to a deleted exit":      {RoutingLists: []RoutingList{list("gone")}},
		"a list to an exit that is off": {Endpoints: []Endpoint{ep("a", false)}, RoutingLists: []RoutingList{list("a")}},
		"a list with nothing in it yet": {RoutingLists: []RoutingList{{ID: "l", Name: "L", Outbound: OutboundDirect, Enabled: true}}},
		"a rule to a deleted exit":      {Rules: []Rule{{ID: "r", Domain: []string{"example.com"}, Outbound: "gone"}}},
	}
	for name, p := range unfinished {
		if p.Validate() == nil {
			t.Errorf("%s: Validate takes it, so this case proves nothing", name)
		}
		eps, groups := len(p.Endpoints), len(p.Groups)
		if err := p.ValidateStored(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(p.Endpoints) != eps || len(p.Groups) != groups || groups > 0 && name == "a group with no members" && len(p.Groups[0].Members) != 0 {
			t.Errorf("%s: the profile itself was changed", name)
		}
	}
	broken := map[string]Profile{
		"a rule that matches nothing": {Rules: []Rule{{ID: "r", Outbound: "gone"}}},
		"one id twice":                {Endpoints: []Endpoint{ep("a", true), ep("a", true)}},
		"a ring of groups": {Groups: []Group{{ID: "g1", Name: "1", Type: GroupURLTest, Members: []string{"g2", "gone"}},
			{ID: "g2", Name: "2", Type: GroupURLTest, Members: []string{"g1"}}}},
		"a missing exit and a bad port": {Endpoints: []Endpoint{func() Endpoint { e := ep("a", true); e.Port = 70000; return e }()}, RoutingLists: []RoutingList{list("gone")}},
	}
	for name, p := range broken {
		if p.ValidateStored() == nil {
			t.Errorf("%s was taken", name)
		}
	}
}
