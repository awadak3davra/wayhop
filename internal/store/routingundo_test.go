package store

import (
	"reflect"
	"testing"

	"wayhop/internal/model"
)

// Undo of a routing-list delete puts the lists back exactly: same position in the match order, feed
// caches kept, and the DNS rules a detaching delete changed restored, whatever order the deletes ran.
func TestRestoreRoutingLists_PutsBackPositionCachesAndDNSRules(t *testing.T) {
	s, _ := storemodelconfig_newStore(t)
	storemodelconfig_seedEndpoint(t, s, "e1")
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		rl := model.RoutingList{ID: id, Name: id, Outbound: "e1", Enabled: true, Manual: []string{id + ".example"}}
		if id == "b" {
			rl.CIDRSource = "https://feed.example/b.txt"
			rl.CIDRCache = []string{"192.0.2.0/24"}
			rl.CIDRRefreshed = 1234
		}
		if err := s.UpsertRoutingList(rl); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetDNS(&model.DNSSettings{Rules: []model.DNSRule{
		{ID: "r0", Domain: []string{"x.example"}, Server: "reject"},
		{ID: "only-b", RuleSets: []string{"b"}, Server: "reject"},
		{ID: "b-and-d", RuleSets: []string{"b", "d"}, Server: "reject"},
		{ID: "mixed-d", RuleSets: []string{"d"}, Domain: []string{"y.example"}, Server: "reject"},
	}}); err != nil {
		t.Fatal(err)
	}
	before := s.Profile()

	var removed []RemovedRoutingList
	for _, id := range []string{"b", "d"} {
		r, err := s.DeleteRoutingListUndoable(id, true)
		if err != nil {
			t.Fatal(err)
		}
		removed = append(removed, r)
	}
	mid := s.Profile()
	if got := undoIDs(mid.RoutingLists); !reflect.DeepEqual(got, []string{"a", "c", "e"}) {
		t.Fatalf("lists after delete = %v", got)
	}
	if len(mid.DNS.Rules) != 2 || mid.DNS.Rules[0].ID != "r0" || mid.DNS.Rules[1].ID != "mixed-d" {
		t.Fatalf("rules after delete = %+v", mid.DNS.Rules)
	}

	if err := s.RestoreRoutingLists(removed); err != nil {
		t.Fatal(err)
	}
	after := s.Profile()
	if !reflect.DeepEqual(after.RoutingLists, before.RoutingLists) {
		t.Fatalf("lists not restored exactly:\n got %+v\nwant %+v", after.RoutingLists, before.RoutingLists)
	}
	if !reflect.DeepEqual(after.DNS.Rules, before.DNS.Rules) {
		t.Fatalf("DNS rules not restored exactly:\n got %+v\nwant %+v", after.DNS.Rules, before.DNS.Rules)
	}
}

// An undo never duplicates a list: with a list of the same id made since, nothing is restored.
func TestRestoreRoutingLists_RefusesAnIdThatExistsAgain(t *testing.T) {
	s, _ := storemodelconfig_newStore(t)
	storemodelconfig_seedEndpoint(t, s, "e1")
	for _, id := range []string{"a", "b"} {
		if err := s.UpsertRoutingList(model.RoutingList{ID: id, Name: id, Outbound: "e1", Enabled: true, Manual: []string{"z.example"}}); err != nil {
			t.Fatal(err)
		}
	}
	ra, err := s.DeleteRoutingListUndoable("a", false)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := s.DeleteRoutingListUndoable("b", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRoutingList(model.RoutingList{ID: "b", Name: "new b", Outbound: "e1", Manual: []string{"q.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.RestoreRoutingLists([]RemovedRoutingList{ra, rb}); err == nil {
		t.Fatal("restore over an existing id should be refused")
	}
	if got := undoIDs(s.Profile().RoutingLists); !reflect.DeepEqual(got, []string{"b"}) {
		t.Fatalf("a refused restore changed the lists: %v", got)
	}
}

// The plain (non-detaching) undoable delete keeps the old refusal while an enabled DNS rule uses the list.
func TestDeleteRoutingListUndoable_PlainRefusesWhileADNSRuleUsesIt(t *testing.T) {
	s, _ := storemodelconfig_newStore(t)
	storemodelconfig_seedEndpoint(t, s, "e1")
	if err := s.UpsertRoutingList(model.RoutingList{ID: "l1", Name: "L1", Outbound: "e1", Enabled: true, Manual: []string{"z.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDNS(&model.DNSSettings{Rules: []model.DNSRule{{ID: "r", RuleSets: []string{"l1"}, Server: "reject"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteRoutingListUndoable("l1", false); err == nil {
		t.Fatal("expected a refusal")
	}
	if len(s.Profile().RoutingLists) != 1 {
		t.Fatal("a refused delete removed the list")
	}
}

func undoIDs(lists []model.RoutingList) []string {
	out := make([]string, 0, len(lists))
	for _, l := range lists {
		out = append(out, l.ID)
	}
	return out
}

// Nothing guards what a deleted list names while it is gone. Its exit deleted in the five minutes the
// undo is kept, the list came back pointing at nothing: the undo answered 200 and every later Apply
// failed validation.
func TestRestoreRoutingLists_AListWhoseExitIsGoneIsNotPutBack(t *testing.T) {
	s, _ := storemodelconfig_newStore(t)
	storemodelconfig_seedEndpoint(t, s, "e1")
	storemodelconfig_seedEndpoint(t, s, "e2")
	for id, out := range map[string]string{"a": "e2", "b": "e1"} {
		if err := s.UpsertRoutingList(model.RoutingList{ID: id, Name: id, Outbound: out, Enabled: true, Manual: []string{id + ".example"}}); err != nil {
			t.Fatal(err)
		}
	}
	ra, err := s.DeleteRoutingListUndoable("a", false)
	if err != nil {
		t.Fatal(err)
	}
	rb, err := s.DeleteRoutingListUndoable("b", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteEndpoint("e2"); err != nil {
		t.Fatalf("with its list deleted nothing holds e2: %v", err)
	}
	before := s.Profile()
	err = s.RestoreRoutingLists([]RemovedRoutingList{ra, rb})
	if err == nil {
		p := s.Profile()
		t.Fatalf("the list was put back with its exit gone; the profile now says: %v", p.Validate())
	}
	if after := s.Profile(); !reflect.DeepEqual(before, after) {
		t.Fatal("a refused undo changed the profile")
	}
	// What still resolves is put back as before.
	if err := s.RestoreRoutingLists([]RemovedRoutingList{rb}); err != nil {
		t.Fatalf("the list whose exit is still there: %v", err)
	}
	if p := s.Profile(); p.RoutingListByID("b") == nil || p.Validate() != nil {
		t.Fatalf("list b not restored, or the profile fails: %v", p.Validate())
	}
}

// A device group the list was scoped to, deleted while the list was gone, is such a reference too,
// and the model reports it as a plain error, not as one of its reference classes.
func TestRestoreRoutingLists_AListWhoseDeviceGroupIsGoneIsNotPutBack(t *testing.T) {
	s, _ := storemodelconfig_newStore(t)
	storemodelconfig_seedEndpoint(t, s, "e1")
	if err := s.UpsertDeviceGroup(model.DeviceGroup{ID: "kids", Name: "kids"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertRoutingList(model.RoutingList{ID: "a", Name: "a", Outbound: "e1", Enabled: true, Manual: []string{"a.example"},
		ScopeMode: "only", ScopeGroups: []string{"kids"}}); err != nil {
		t.Fatal(err)
	}
	ra, err := s.DeleteRoutingListUndoable("a", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteDeviceGroup("kids"); err != nil {
		t.Fatal(err)
	}
	before := s.Profile()
	if before.Validate() != nil {
		t.Fatal("the profile is expected to be valid before the undo")
	}
	if err := s.RestoreRoutingLists([]RemovedRoutingList{ra}); err == nil {
		p := s.Profile()
		t.Fatalf("the list was put back scoped to a group that is gone; the profile now says: %v", p.Validate())
	}
	if after := s.Profile(); !reflect.DeepEqual(before, after) {
		t.Fatal("a refused undo changed the profile")
	}
}
