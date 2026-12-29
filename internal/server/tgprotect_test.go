package server

import (
	"context"
	"errors"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/tgbot"
)

// What the router holds back, the bot asks about: every way a change may let such traffic out past the
// tunnels is recognised, and one that lets nothing out is not.
func TestChatSeesEveryWayOutOfTheKillSwitch(t *testing.T) {
	list := func(id, to string, sites ...string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: to, Manual: sites}
	}
	outer := model.Group{ID: "outer", Name: "Outer", Type: model.GroupFallback, Members: []string{"held", "two"}, Test: newGroupTest()}
	rest := func(p *model.Profile) {
		p.Rules = append(p.Rules, model.Rule{ID: "rest", Default: true, Outbound: "held"})
	}
	feed := model.RoutingList{ID: "ru", Name: "RU", Enabled: true, Outbound: "direct", Source: "https://lists.example/ru.srs"}
	cases := []struct {
		name  string
		lists []model.RoutingList
		more  func(*model.Profile)
		c     tgbot.Change
		weak  bool
	}{
		{name: "a list with several ways out, one of them held",
			lists: []model.RoutingList{{ID: "many", Name: "many", Enabled: true, Outbound: "two", Candidates: []string{"two", "held"}, Manual: []string{"bank.example"}}},
			c:     tgbot.Change{Op: tgbot.OpListVia, ID: "many", Value: "two"}, weak: true},
		{name: "a group inside a group", more: func(p *model.Profile) { p.Groups = append(p.Groups, outer) },
			lists: []model.RoutingList{list("deep", "outer", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListOff, ID: "deep"}, weak: true},
		{name: "the held group taken out of the one a list uses", more: func(p *model.Profile) { p.Groups = append(p.Groups, outer) },
			lists: []model.RoutingList{list("deep", "outer", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpGroupDrop, ID: "outer", Value: "held"}, weak: true},
		{name: "a plain member taken out", more: func(p *model.Profile) { p.Groups = append(p.Groups, outer) },
			lists: []model.RoutingList{list("deep", "outer", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpGroupDrop, ID: "outer", Value: "two"}},
		{name: "the same site added to an earlier list that goes out directly",
			lists: []model.RoutingList{list("early", "direct", "other.example"), list("safe", "held", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListAdd, ID: "early", Values: []string{"bank.example"}}, weak: true},
		{name: "a parent of it",
			lists: []model.RoutingList{list("early", "direct", "other.example"), list("safe", "held", "login.bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListAdd, ID: "early", Values: []string{"bank.example"}}, weak: true},
		{name: "another site",
			lists: []model.RoutingList{list("early", "direct", "other.example"), list("safe", "held", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListAdd, ID: "early", Values: []string{"news.example"}}},
		{name: "a later list",
			lists: []model.RoutingList{list("safe", "held", "bank.example"), list("late", "direct", "other.example")},
			c:     tgbot.Change{Op: tgbot.OpListAdd, ID: "late", Values: []string{"bank.example"}}},
		{name: "an earlier direct list switched on",
			lists: []model.RoutingList{{ID: "early", Name: "early", Outbound: "direct", Manual: []string{"bank.example"}}, list("safe", "held", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListOn, ID: "early"}, weak: true},
		{name: "a name added before a held list of addresses it may lead to",
			lists: []model.RoutingList{list("early", "direct", "other.example"), list("nets", "held", "203.0.113.0/24")},
			c:     tgbot.Change{Op: tgbot.OpListAdd, ID: "early", Values: []string{"bank.example"}}, weak: true},
		{name: "a site sent directly past a held list that is downloaded",
			lists: []model.RoutingList{{ID: "big", Name: "big", Enabled: true, Outbound: "held", Source: "https://lists.example/all.srs"}},
			c:     tgbot.Change{Op: tgbot.OpSite, ID: "bank.example", Name: "bank.example", Value: "direct"}, weak: true},
		{name: "a site sent directly that some devices have held", more: func(p *model.Profile) {
			p.DeviceGroups = append(p.DeviceGroups, model.DeviceGroup{ID: "kids", Name: "Kids", Members: []model.DeviceMember{{IP: "192.168.77.20"}}})
		},
			lists: []model.RoutingList{{ID: "kidslist", Name: "kids", Enabled: true, Outbound: "held", Manual: []string{"bank.example"}, ScopeMode: "only", ScopeGroups: []string{"kids"}}},
			c:     tgbot.Change{Op: tgbot.OpSite, ID: "bank.example", Name: "bank.example", Value: "direct"}, weak: true},
		{name: "a site sent directly behind a held list of addresses, which keeps what is its own",
			lists: []model.RoutingList{list("nets", "held", "203.0.113.0/24")},
			c:     tgbot.Change{Op: tgbot.OpSite, ID: "bank.example", Name: "bank.example", Value: "direct"}},
		{name: "everything is held: a list switched off in front of one that goes out directly", more: rest,
			lists: []model.RoutingList{list("mine", "held", "bank.example"), feed}, c: tgbot.Change{Op: tgbot.OpListOff, ID: "mine"}, weak: true},
		{name: "everything is held: such a list deleted", more: rest,
			lists: []model.RoutingList{list("mine", "held", "bank.example"), feed}, c: tgbot.Change{Op: tgbot.OpListDelete, ID: "mine"}, weak: true},
		{name: "everything is held: a site taken out of such a list", more: rest,
			lists: []model.RoutingList{list("mine", "held", "bank.example", "x.example"), list("ru", "direct", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListDrop, ID: "mine", Value: "bank.example"}, weak: true},
		{name: "everything is held: another site taken out", more: rest,
			lists: []model.RoutingList{list("mine", "held", "bank.example", "x.example"), list("ru", "direct", "bank.example")},
			c:     tgbot.Change{Op: tgbot.OpListDrop, ID: "mine", Value: "x.example"}},
		{name: "everything is held: a list switched off behind the direct one", more: rest,
			lists: []model.RoutingList{feed, list("mine", "held", "bank.example")}, c: tgbot.Change{Op: tgbot.OpListOff, ID: "mine"}},
		{name: "everything is held and nothing goes out directly", more: rest,
			lists: []model.RoutingList{list("mine", "held", "bank.example")}, c: tgbot.Change{Op: tgbot.OpListDelete, ID: "mine"}},
		{name: "a site sent directly where nothing is held",
			lists: []model.RoutingList{list("free", "open", "video.example")},
			c:     tgbot.Change{Op: tgbot.OpSite, ID: "bank.example", Name: "bank.example", Value: "direct"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, b := chatServer(t)
			if err := s.store.Reconcile(func(p *model.Profile) bool {
				if tc.more != nil {
					tc.more(p)
				}
				p.RoutingLists = tc.lists
				return true
			}); err != nil {
				t.Fatal(err)
			}
			gen := s.store.Gen()
			_, err := b.Change(context.Background(), ownerActor, tc.c)
			if got := errors.Is(err, tgbot.ErrWeakens); got != tc.weak {
				t.Fatalf("asked = %v (%v), want %v", got, err, tc.weak)
			}
			if tc.weak && s.store.Gen() != gen {
				t.Fatal("changed before the answer")
			}
			if tc.c.Strong = true; tc.weak {
				change(t, b, tc.c)
			}
		})
	}
}

// An undo puts back what was, in part or whole: every way it can let held traffic out is told.
func TestAnUndoIsComparedWhole(t *testing.T) {
	base := func() model.Profile {
		return model.Profile{
			Groups: []model.Group{{ID: "held", Type: model.GroupFallback, Members: []string{"one"}, KillSwitch: true}},
			Rules:  []model.Rule{{ID: "r", Outbound: "held", DomainSuffix: []string{"bank.example"}}},
			RoutingLists: []model.RoutingList{{ID: "l", Enabled: true, Outbound: "held", Manual: []string{"a.example", "b.example"}, ScopeMode: "only", ScopeGroups: []string{"kids"}},
				{ID: "m", Enabled: true, Outbound: "held", Manual: []string{"c.example"}}},
			DeviceGroups: []model.DeviceGroup{{ID: "kids", Members: []model.DeviceMember{{IP: "192.168.77.20"}}}, {ID: "tv"}},
			DNS: &model.DNSSettings{Enabled: true, Final: "doh", Intercept: true, Servers: []model.DNSServer{{Tag: "doh", Type: "https", Server: "192.0.2.1", Enabled: true},
				{Tag: "isp", Type: "udp", Server: "192.0.2.2", Enabled: true}}},
		}
	}
	for name, tc := range map[string]struct {
		change func(*model.Profile)
		weak   bool
	}{
		"nothing":           {func(*model.Profile) {}, false},
		"a name":            {func(p *model.Profile) { p.RoutingLists[0].Name = "New" }, false},
		"for all devices":   {func(p *model.Profile) { p.RoutingLists[0].ScopeMode, p.RoutingLists[0].ScopeGroups = "", nil }, false},
		"for other devices": {func(p *model.Profile) { p.RoutingLists[0].ScopeGroups = []string{"tv"} }, true},
		"for some devices only": {func(p *model.Profile) {
			p.RoutingLists[1].ScopeMode, p.RoutingLists[1].ScopeGroups = "only", []string{"tv"}
		}, true},
		"other devices in the group": {func(p *model.Profile) { p.DeviceGroups[0].Members = nil }, true},
		"another group's devices":    {func(p *model.Profile) { p.DeviceGroups[1].Members = []model.DeviceMember{{IP: "192.168.77.30"}} }, false},
		"a held rule about less":     {func(p *model.Profile) { p.Rules[0].DomainSuffix = []string{"x.example"} }, true},
		"a site moved to a held list": {func(p *model.Profile) {
			p.RoutingLists[0].Manual, p.RoutingLists[1].Manual = []string{"a.example"}, []string{"b.example", "c.example"}
		}, false},
		"the provider asked by default": {func(p *model.Profile) { p.DNS.Final = "isp" }, true},
		"a plain DNS server added": {func(p *model.Profile) {
			p.DNS.Servers = append(p.DNS.Servers, model.DNSServer{Tag: "new", Type: "tcp", Server: "192.0.2.3", Enabled: true})
		}, true},
		"an encrypted one added": {func(p *model.Profile) {
			p.DNS.Servers = append(p.DNS.Servers, model.DNSServer{Tag: "new", Type: "tls", Server: "192.0.2.3", Enabled: true})
		}, false},
		"devices may ask past it": {func(p *model.Profile) { p.DNS.Intercept = false }, true},
	} {
		a, b := base(), base()
		tc.change(&b)
		if got := unprotects(&a, &b); got != tc.weak {
			t.Errorf("%s: %v, want %v", name, got, tc.weak)
		}
	}
	// A site moved behind a list that goes out directly is not held any more.
	a, b := base(), base()
	free := model.RoutingList{ID: "free", Enabled: true, Outbound: "direct", Manual: []string{"b.example"}}
	mid := func(p *model.Profile) {
		p.RoutingLists = []model.RoutingList{p.RoutingLists[0], free, p.RoutingLists[1]}
	}
	mid(&a)
	mid(&b)
	b.RoutingLists[0].Manual, b.RoutingLists[2].Manual = []string{"a.example"}, []string{"b.example", "c.example"}
	if !unprotects(&a, &b) {
		t.Error("a site moved behind a direct list that takes it")
	}
}
