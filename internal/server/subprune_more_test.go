package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

// More servers of the same fake provider, and two whose password the provider changed.
const (
	subprune_d    = "trojan://pw-d@203.0.113.13:443?security=tls&sni=d.example.com#PL Warsaw"
	subprune_e    = "trojan://pw-e@203.0.113.14:443?security=tls&sni=e.example.com#FI Helsinki"
	subprune_aNew = "trojan://pw-a-new@203.0.113.10:443?security=tls&sni=a.example.com#DE Frankfurt"
	subprune_bNew = "trojan://pw-b-new@203.0.113.11:443?security=tls&sni=b.example.com#NL Amsterdam"
)

// A provider's bad day lists one server of five. That is not "four were dropped": nothing goes, and
// the refresh says what it kept and why. An answer that is merely shorter removes as before, and so
// does a filter narrowed on purpose, which the provider's own list does not shrink for.
func TestSubPrune_APartialAnswerRemovesNothing(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b, subprune_c, subprune_d, subprune_e)
	if n, _ := subprune_refresh(t, s); n != 5 {
		t.Fatalf("first refresh added %d, want 5", n)
	}

	p.set(subprune_a)
	_, res := subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 5 || res.Removed != 0 || res.HeldBack != 4 || res.Pruned {
		t.Fatalf("one of five listed: %d endpoints left, result %+v; want 5 left, 4 held back, nothing removed", got, res)
	}
	if n, why := s.subStatus.skippedSnapshot(); n != 1 || !strings.Contains(why, "partial answer") {
		t.Fatalf("the refresh did not say what it kept: %d %q", n, why)
	}

	p.set(subprune_a, subprune_b, subprune_c) // three of five: the provider dropped two
	_, res = subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 3 || res.Removed != 2 || res.HeldBack != 0 || !res.Pruned {
		t.Fatalf("three of five listed: %d endpoints left, result %+v; want 3 left, 2 removed", got, res)
	}

	s2, p2 := subprune_setup(t, true)
	p2.set(subprune_a, subprune_b, subprune_c, subprune_d, subprune_e)
	subprune_refresh(t, s2)
	s2.cfg.Subscription.Include = "frankfurt" // the operator keeps one; the provider still lists five
	_, res = subprune_refresh(t, s2)
	if got := len(s2.store.Profile().Endpoints); got != 1 || res.Removed != 4 || res.HeldBack != 0 {
		t.Fatalf("a narrowed filter: %d endpoints left, result %+v; want 1 left, 4 removed", got, res)
	}
}

func TestSubCollapse(t *testing.T) {
	for _, tc := range []struct {
		listed, owned int
		want          bool
	}{
		{1, 3, false}, {1, 4, true}, {2, 4, false}, {2, 5, true}, {3, 5, false}, {10, 54, true}, {27, 54, false}, {60, 54, false}, {0, 0, false},
	} {
		if got := subCollapse(tc.listed, tc.owned); got != tc.want {
			t.Errorf("subCollapse(%d listed, %d owned) = %v, want %v", tc.listed, tc.owned, got, tc.want)
		}
	}
}

// subprune_strip makes the stored endpoints look as a 0.5.x profile left them, or as another
// subscription URL did: no origin, or that one's.
func subprune_strip(t *testing.T, s *Server, origin string) {
	t.Helper()
	if err := s.store.Reconcile(func(p *model.Profile) bool {
		for i := range p.Endpoints {
			p.Endpoints[i].Origin = origin
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

// Endpoints stored before origins existed carry none, and a refresh removed only what carried its
// own: for a profile brought from 0.5.x, removal never removed anything, whatever was switched on.
// What the answer lists is the subscription's; what it does not list stays the operator's.
func TestSubRefresh_AdoptsWhatTheAnswerLists(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b, subprune_c)
	subprune_refresh(t, s)
	subprune_strip(t, s, "")
	origin := subscriptionOrigin(s.cfg.Subscription.URL)

	p.set(subprune_a, subprune_b) // C had been dropped before this version could know whose it was
	n, res := subprune_refresh(t, s)
	eps := subprune_byName(s)
	if n != 0 || res.Removed != 0 || len(eps) != 3 {
		t.Fatalf("added %d, result %+v, %d endpoints; want nothing added or removed", n, res, len(eps))
	}
	if eps["DE Frankfurt"].Origin != origin || eps["NL Amsterdam"].Origin != origin {
		t.Fatalf("listed endpoints were not taken over: %q %q", eps["DE Frankfurt"].Origin, eps["NL Amsterdam"].Origin)
	}
	if eps["RU Moscow"].Origin != "" {
		t.Fatalf("an endpoint the answer does not list was taken over: %q", eps["RU Moscow"].Origin)
	}

	p.set(subprune_a)
	_, res = subprune_refresh(t, s)
	eps = subprune_byName(s)
	if _, ok := eps["NL Amsterdam"]; ok || res.Removed != 1 {
		t.Fatalf("a taken-over endpoint the provider dropped stayed: result %+v", res)
	}
	if _, ok := eps["RU Moscow"]; !ok {
		t.Fatal("an endpoint without origin was removed")
	}

	// With removal off the listed ones are taken over all the same, so switching it on later works.
	s2, p2 := subprune_setup(t, false)
	p2.set(subprune_a)
	subprune_refresh(t, s2)
	subprune_strip(t, s2, "")
	subprune_refresh(t, s2)
	if got := subprune_byName(s2)["DE Frankfurt"].Origin; got != subscriptionOrigin(s2.cfg.Subscription.URL) {
		t.Fatalf("removal off: origin %q", got)
	}
}

// The origin is a digest of the URL, and a provider that resets the token changes the URL. The
// servers stay the subscription's: before, nothing imported under the old URL was ever removed again.
func TestSubRefresh_ANewURLKeepsItsServers(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)
	old := subscriptionOrigin(s.cfg.Subscription.URL)
	s.cfg.Subscription.URL += "/?token=reset"
	now := subscriptionOrigin(s.cfg.Subscription.URL)
	if now == old {
		t.Fatal("the fixture did not change the origin")
	}

	n, _ := subprune_refresh(t, s)
	for name, e := range subprune_byName(s) {
		if e.Origin != now {
			t.Fatalf("%s: origin %q after the URL changed, want %q", name, e.Origin, now)
		}
	}
	if n != 0 || len(s.store.Profile().Endpoints) != 2 {
		t.Fatalf("added %d, %d endpoints; want the same two", n, len(s.store.Profile().Endpoints))
	}
	p.set(subprune_a)
	if _, res := subprune_refresh(t, s); res.Removed != 1 {
		t.Fatalf("result %+v, want the dropped server removed", res)
	}
}

// A provider that changes an entry (here every password, as a credential reset does) changes the
// stored endpoint. Before, each came back as a second endpoint under a new id, switched on and under
// the provider's name, while the group still named the first one, whose password no longer worked.
func TestSubRefresh_AProviderChangeIsTakenIntoTheStoredEndpoint(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)
	eps := subprune_byName(s)
	aID, bID := eps["DE Frankfurt"].ID, eps["NL Amsterdam"].ID
	// The operator renames A and switches it off, and picks B in a manual group.
	mine := eps["DE Frankfurt"]
	mine.Name, mine.Enabled = "My DE", false
	if code, out := s.saveEndpoint(context.Background(), mine, nil, store.AnyRev); code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "g1", Name: "Pick", Type: model.GroupSelector, Members: []string{bID}}); err != nil {
		t.Fatal(err)
	}

	p.set(subprune_aNew, subprune_bNew)
	n, res := subprune_refresh(t, s)
	prof := s.store.Profile()
	if n != 0 || len(prof.Endpoints) != 2 || res.Updated != 2 || res.Removed != 0 || res.KeptInUse != 0 {
		t.Fatalf("added %d, %d endpoints, result %+v; want the same two endpoints, both updated", n, len(prof.Endpoints), res)
	}
	a, b := prof.EndpointByID(aID), prof.EndpointByID(bID)
	if a == nil || b == nil {
		t.Fatalf("an endpoint changed its id: %v", subprune_byName(s))
	}
	if a.Name != "My DE" || a.Enabled {
		t.Errorf("the operator's name and switch were lost: %q enabled %v", a.Name, a.Enabled)
	}
	if a.Params["password"] != "pw-a-new" || b.Params["password"] != "pw-b-new" {
		t.Errorf("passwords %v %v, want the provider's new ones", a.Params["password"], b.Params["password"])
	}
	if !b.Enabled || b.Origin != subscriptionOrigin(s.cfg.Subscription.URL) {
		t.Errorf("B: enabled %v origin %q", b.Enabled, b.Origin)
	}
	if err := prof.Validate(); err != nil {
		t.Fatalf("profile does not validate: %v", err)
	}
	// And it is the same content from here on: the next refresh changes nothing.
	if n, res := subprune_refresh(t, s); n != 0 || res.Updated != 0 || res.Unchanged != 2 || len(s.store.Profile().Endpoints) != 2 {
		t.Fatalf("the refresh after: added %d, result %+v", n, res)
	}
}

// New servers join the target group by themselves, and that membership used to count as "in use":
// with the setup the feature is for, nothing was ever removed and the group grew by every server the
// provider had ever listed.
func TestSubPrune_TargetGroupMembersGoWithTheirServer(t *testing.T) {
	s, p := subprune_setup(t, true)
	own := model.Endpoint{ID: "own", Name: "Mine", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "198.51.100.50", Port: 443, Params: map[string]any{"password": "x"}, Enabled: true}
	if err := s.store.UpsertEndpoint(own); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "g1", Name: "Fastest", Type: model.GroupURLTest, Members: []string{"own"}}); err != nil {
		t.Fatal(err)
	}
	s.cfg.Subscription.TargetGroup = "g1"
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)
	first := s.store.Profile()
	if got := len(first.GroupByID("g1").Members); got != 3 {
		t.Fatalf("the group has %d members after the first refresh, want 3", got)
	}

	p.set(subprune_c) // the provider replaced both
	_, res := subprune_refresh(t, s)
	prof := s.store.Profile()
	g := prof.GroupByID("g1")
	if res.Removed != 2 || res.KeptInUse != 0 || len(prof.Endpoints) != 2 {
		t.Fatalf("result %+v, %d endpoints; want both dropped servers removed", res, len(prof.Endpoints))
	}
	if len(g.Members) != 2 || g.Members[0] != "own" || g.Members[1] != subprune_byName(s)["RU Moscow"].ID {
		t.Fatalf("group members %v, want the operator's own and the new server", g.Members)
	}
	if err := prof.Validate(); err != nil {
		t.Fatalf("profile does not validate: %v", err)
	}
}

// The merge decides against the profile as it is under the write lock, not as the refresh read it.
func TestMergeSubscription_Edges(t *testing.T) {
	ep := func(id, name, server, origin string) model.Endpoint {
		return model.Endpoint{ID: id, Name: name, Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: server, Port: 443, Params: map[string]any{"password": "pw-" + id}, Enabled: true, Origin: origin}
	}
	const origin = "sub:aaaaaaaaaaaa"
	s := &Server{}
	on := true

	t.Run("a group left empty keeps its members", func(t *testing.T) {
		a, b, c := ep("a", "A", "203.0.113.1", origin), ep("b", "B", "203.0.113.2", origin), ep("c", "C", "203.0.113.3", origin)
		p := model.Profile{Endpoints: []model.Endpoint{a, b, c},
			Groups: []model.Group{{ID: "g", Name: "Fastest", Type: model.GroupURLTest, Members: []string{"a", "b"}}}}
		cfg := config.Config{}
		cfg.Subscription.Prune, cfg.Subscription.TargetGroup = &on, "g"
		var res subRefreshResult
		s.mergeSubscription(&p, cfg, nil, origin, map[string]bool{importer.ContentKey(c): true}, nil, true, &res)
		if len(p.Endpoints) != 3 || res.Removed != 0 || res.KeptInUse != 2 || len(p.Groups[0].Members) != 2 {
			t.Fatalf("%d endpoints, members %v, result %+v; want everything kept", len(p.Endpoints), p.Groups[0].Members, res)
		}
		if len(res.KeptNames) != 2 || !strings.Contains(res.KeptNames[0], "Fastest") {
			t.Fatalf("kept names %v", res.KeptNames)
		}
	})

	t.Run("a manual target group is the operator's pick", func(t *testing.T) {
		a, c := ep("a", "A", "203.0.113.1", origin), ep("c", "C", "203.0.113.3", origin)
		p := model.Profile{Endpoints: []model.Endpoint{a, c},
			Groups: []model.Group{{ID: "g", Name: "Pick", Type: model.GroupSelector, Members: []string{"a", "c"}}}}
		cfg := config.Config{}
		cfg.Subscription.Prune, cfg.Subscription.TargetGroup = &on, "g"
		var res subRefreshResult
		s.mergeSubscription(&p, cfg, nil, origin, map[string]bool{importer.ContentKey(c): true}, nil, true, &res)
		if len(p.Endpoints) != 2 || res.KeptInUse != 1 {
			t.Fatalf("%d endpoints, result %+v; want the dropped member kept", len(p.Endpoints), res)
		}
	})

	t.Run("an id taken by the operator's endpoint is not overwritten", func(t *testing.T) {
		mine := ep("x", "Mine", "203.0.113.9", "") // same id, other content, no origin
		fresh := ep("x", "Provider", "203.0.113.9", origin)
		fresh.Params = map[string]any{"password": "theirs"}
		dup := ep("y", "Same as mine", "203.0.113.9", origin)
		dup.Params = map[string]any{"password": "pw-x"} // the content mine already has
		p := model.Profile{Endpoints: []model.Endpoint{mine}}
		var res subRefreshResult
		present := map[string]bool{importer.ContentKey(fresh): true}
		if !s.mergeSubscription(&p, config.Config{}, []model.Endpoint{fresh, dup}, origin, present, nil, false, &res) {
			t.Fatal("nothing changed")
		}
		if len(p.Endpoints) != 2 || res.added != 1 || res.Updated != 0 {
			t.Fatalf("%d endpoints, result %+v; want one added beside the operator's", len(p.Endpoints), res)
		}
		if p.Endpoints[0].Params["password"] != "pw-x" || p.Endpoints[0].Name != "Mine" {
			t.Fatalf("the operator's endpoint was overwritten: %+v", p.Endpoints[0])
		}
		if p.Endpoints[1].ID == "x" || p.Endpoints[1].Params["password"] != "theirs" {
			t.Fatalf("the provider's entry was stored as %+v", p.Endpoints[1])
		}
	})

	t.Run("an entry this router cannot carry does not switch off the stored one", func(t *testing.T) {
		old := ep("a", "A", "203.0.113.1", origin)
		changed := old
		changed.Params = map[string]any{"password": "new"}
		changed.Enabled = false // the gate refused it
		p := model.Profile{Endpoints: []model.Endpoint{old}}
		var res subRefreshResult
		s.mergeSubscription(&p, config.Config{}, []model.Endpoint{changed}, origin, map[string]bool{importer.ContentKey(changed): true}, nil, false, &res)
		if res.Updated != 0 || len(p.Endpoints) != 2 || !p.Endpoints[0].Enabled || p.Endpoints[1].Enabled {
			t.Fatalf("result %+v, endpoints %+v; want the stored one untouched and the new one beside it, off", res, p.Endpoints)
		}
	})
}

// The hold is measured after the filter on both sides. Measured by the whole answer, a subscription
// narrowed to a few servers out of many was not protected: a partial answer that still lists other
// servers is longer than half of the few, and the few were removed on the provider's bad day.
func TestSubPrune_AFilteredSubscriptionIsHeldToo(t *testing.T) {
	link := func(name string, n int) string {
		return fmt.Sprintf("trojan://pw-%s-%d@203.0.113.%d:443?security=tls&sni=s%d.example.com#%s %d", name, n, 100+n, 100+n, name, n)
	}
	var keep, other []string
	for i := 1; i <= 4; i++ {
		keep = append(keep, link("Keep", i))
	}
	for i := 5; i <= 12; i++ {
		other = append(other, link("Other", i))
	}
	s, p := subprune_setup(t, true)
	s.cfg.Subscription.Include = "keep"
	p.set(append(append([]string{}, keep...), other...)...)
	if n, _ := subprune_refresh(t, s); n != 4 {
		t.Fatalf("first refresh added %d, want the 4 the filter keeps", n)
	}

	// A bad day: six servers listed, one of them of the four. Longer than half of four, all the same.
	p.set(append([]string{keep[0]}, other[:5]...)...)
	_, res := subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 4 || res.Removed != 0 || res.HeldBack != 3 {
		t.Fatalf("one of the four kept servers listed: %d endpoints left, result %+v; want 4 left, 3 held back", got, res)
	}

	// Two of the four: the provider dropped two, and they go.
	p.set(append([]string{keep[0], keep[1]}, other...)...)
	_, res = subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 2 || res.Removed != 2 || res.HeldBack != 0 {
		t.Fatalf("two of the four listed: %d endpoints left, result %+v; want 2 left, 2 removed", got, res)
	}
}

// A stored endpoint that is switched off takes the provider's new settings like any other and stays
// off: who switched it off is not recorded. The refresh says so, since an earlier refresh may have
// done it for a protocol this router could not carry then.
func TestMergeSubscription_AnUpdateOfASwitchedOffEndpointIsReported(t *testing.T) {
	const origin = "sub:aaaaaaaaaaaa"
	old := model.Endpoint{ID: "a", Name: "A", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "203.0.113.1", Port: 443, Params: map[string]any{"password": "old"}, Enabled: false, Origin: origin}
	changed := old
	changed.Params = map[string]any{"password": "new"}
	changed.Enabled = true
	p := model.Profile{Endpoints: []model.Endpoint{old}}
	var res subRefreshResult
	(&Server{}).mergeSubscription(&p, config.Config{}, []model.Endpoint{changed}, origin,
		map[string]bool{importer.ContentKey(changed): true}, nil, false, &res)
	if res.Updated != 1 || len(p.Endpoints) != 1 || p.Endpoints[0].Enabled || p.Endpoints[0].Params["password"] != "new" {
		t.Fatalf("result %+v, endpoints %+v; want one endpoint, updated, still off", res, p.Endpoints)
	}
	if len(res.updatedOff) != 1 || res.updatedOff[0] != "A" {
		t.Fatalf("the refresh does not name the endpoint it left off: %v", res.updatedOff)
	}
}

// The timer, the panel and the bot can each start a refresh. Two at once read the same profile, and
// each stored its own copy of every new server.
func TestSubRefresh_TwoAtOnceAddEachServerOnce(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b, subprune_c)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
				t.Errorf("refresh: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := len(s.store.Profile().Endpoints); got != 3 {
		t.Fatalf("%d endpoints after four refreshes at once, want 3", got)
	}
}

// Info entries and entries the filter leaves out that a fastest group already holds (stored by an
// older build, before an origin or the filter existed) leave the automatic groups on the next
// refresh, with removal on or off; a manual group's pick stays, and so does a group's only member.
// With removal on they are removed unless anything else uses them.
func TestSubRefresh_RejectedLeaveAutomaticGroups(t *testing.T) {
	const burst = "vless://00000000-0000-0000-0000-000000000000@198.51.100.20:443?security=none#%F0%9F%93%A2%20Burst%3A%20promo"
	for _, prune := range []bool{false, true} {
		s, p := subprune_setup(t, prune)
		s.cfg.Subscription.Exclude = "RU"
		var a, c, d model.Endpoint
		for dst, link := range map[*model.Endpoint]string{&a: subprune_a, &c: subprune_c, &d: burst} {
			e, err := importer.Parse(link)
			if err != nil {
				t.Fatalf("%s: %v", link, err)
			}
			*dst = *e // no origin: stored by a build before origins, or pasted
		}
		lone := model.Endpoint{ID: "lone", Name: "Expires 2026-12-31", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: "120", Port: 443, Enabled: true, Params: map[string]any{"password": "pw-l"}}
		if err := s.store.Reconcile(func(pr *model.Profile) bool {
			pr.Endpoints = append(pr.Endpoints, a, c, d, lone)
			pr.Groups = append(pr.Groups,
				model.Group{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{a.ID, c.ID, d.ID}},
				model.Group{ID: "pick", Name: "Pick", Type: model.GroupSelector, Members: []string{c.ID}},
				model.Group{ID: "only", Name: "Only", Type: model.GroupFallback, Members: []string{"lone"}})
			return true
		}); err != nil {
			t.Fatal(err)
		}
		p.set(subprune_a, subprune_c, burst)
		_, res := subprune_refresh(t, s)

		prof := s.store.Profile()
		members := func(id string) []string {
			for _, g := range prof.Groups {
				if g.ID == id {
					return g.Members
				}
			}
			return nil
		}
		if got := members("auto"); len(got) != 1 || got[0] != a.ID {
			t.Errorf("prune=%v: Auto = %v, want only %s", prune, got, a.ID)
		}
		if got := members("pick"); len(got) != 1 || got[0] != c.ID {
			t.Errorf("prune=%v: a manual group's pick changed: %v", prune, got)
		}
		if got := members("only"); len(got) != 1 {
			t.Errorf("prune=%v: a group was emptied: %v", prune, got)
		}
		if res.Ungrouped != 2 || res.InfoN != 1 || res.Filtered != 1 {
			t.Errorf("prune=%v: result %+v", prune, res)
		}
		has := map[string]bool{}
		for _, e := range prof.Endpoints {
			has[e.ID] = true
		}
		if !has[a.ID] || !has[c.ID] || !has["lone"] {
			t.Errorf("prune=%v: removed a server in use or the operator's own: %v", prune, has)
		}
		if prune {
			if has[d.ID] || res.Removed != 1 {
				t.Errorf("prune on: the info entry stays (removed %d)", res.Removed)
			}
		} else if !has[d.ID] || res.FilteredStored != 2 {
			t.Errorf("prune off: removed something or did not say (filtered_stored %d)", res.FilteredStored)
		}
		if err := prof.Validate(); err != nil {
			t.Errorf("prune=%v: profile does not validate: %v", prune, err)
		}
	}
}
