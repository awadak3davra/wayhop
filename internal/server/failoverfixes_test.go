package server

import (
	"context"
	"reflect"
	"testing"

	"wayhop/internal/failover"
	"wayhop/internal/model"
)

// A clock set back leaves a list's last cycle in the future. Counted as "not due yet", no fastest
// list was measured for the size of the step, so none of them left a tunnel that died meanwhile.
func TestFastestDue_AClockSetBackDoesNotStopTheCycles(t *testing.T) {
	was := busyLoad
	busyLoad = func() bool { return false } // a loaded test machine would double the interval
	t.Cleanup(func() { busyLoad = was })
	s := &Server{}
	units := []failover.TableUnit{{Key: failover.UnitKey{Owner: "list:a", Table: 200}, List: &failover.ListPolicy{List: "a"}}}
	every := func(string) int { return 60 }
	t0 := int64(10_000_000_000)
	if !s.fastestDue(units, every, t0)["a"] {
		t.Fatal("the first cycle is due")
	}
	back := t0 - 3_600_000 // one hour
	if !s.fastestDue(units, every, back)["a"] {
		t.Fatal("after the clock went back an hour the list must be measured at once, not in an hour")
	}
	// From there on, its own interval again.
	due := 0
	for now := back + 20_000; now <= back+10*60_000; now += 20_000 {
		if s.fastestDue(units, every, now)["a"] {
			due++
		}
	}
	if due != 10 {
		t.Errorf("cycles in the ten minutes after the step: %d, want one a minute", due)
	}
}

// When a list's targets answer through no tunnel, the router's own path is asked too: one to three
// keys. That measurement stored its place among those keys in the cycle's own counter, so with a
// budget that does not reach every key, every cycle of an outage began at the first keys again and the
// rest were never measured.
func TestProbeKeysWith_TheReferenceMeasurementLeavesTheCyclesRotationAlone(t *testing.T) {
	was, wasRef := probeRotation.Load(), referenceRotation.Load()
	t.Cleanup(func() { probeRotation.Store(was); referenceRotation.Store(wasRef) })

	resolve := func(_ context.Context, target string) (string, error) { return target, nil }
	answer := func(context.Context, string, string) (int, bool, bool) { return 5, true, true }
	refs := []failover.ProbeKey{
		{Iface: failover.ReferenceIface, Target: "203.0.113.9:443"},
		{Iface: failover.ReferenceIface, Target: "203.0.113.10:443"},
		{Iface: failover.ReferenceIface, Target: "203.0.113.11:443"},
	}
	// The cycle stopped at key 17 of 30: the next one starts there, whatever the reference does.
	probeRotation.Store(17)
	referenceRotation.Store(0)
	probeKeysWith(context.Background(), refs, resolve, answer)
	// The reference keys go round on their own counter.
	if got := referenceRotation.Load(); got != 1 {
		t.Errorf("the reference measurement's own rotation is %d, want 1", got)
	}
	probeKeysWith(context.Background(), refs, resolve, answer)
	if got := probeRotation.Load(); got != 17 {
		t.Errorf("the cycle's next start is %d after two reference measurements, want 17", got)
	}
	// A cycle that mixes tunnel keys with reference keys is the cycle's own.
	mixed := append([]failover.ProbeKey{{Iface: "tun00", Target: "203.0.113.7:443"}}, refs...)
	probeKeysWith(context.Background(), mixed, resolve, answer)
	if got := probeRotation.Load(); got == 17 {
		t.Error("a cycle with tunnel keys did not move the cycle's rotation")
	}
}

// nestedProfile is a group whose first member is itself a group: [inner(ca on awg1, nl1 on nwg1), ...].
func nestedProfile(outer ...string) model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{nativeEndpoint("ca", "awg1"), nativeEndpoint("nl1", "nwg1"), nativeEndpoint("nl5", "nwg5")},
		Groups: []model.Group{
			{ID: "outer", Name: "Outer", Type: model.GroupFallback, Members: outer},
			{ID: "inner", Name: "Inner", Type: model.GroupFallback, Members: []string{"ca", "nl1"}},
		},
		RoutingLists: []model.RoutingList{
			{ID: "tg", Name: "TG", Outbound: "outer", Enabled: true, Manual: []string{"203.0.113.0/24"}},
		},
	}
}

func nestedServer(t *testing.T, profile model.Profile) (*Server, *fakeTables, int) {
	t.Helper()
	if err := profile.Validate(); err != nil {
		t.Fatalf("a group inside a group is a valid profile: %v", err)
	}
	tables := &fakeTables{up: map[string]bool{"awg1": true, "nwg1": true, "nwg5": true}}
	s, plan := appliedFailoverServer(t, profile, profile, tables)
	keeneticPlane(s)
	table := egressTable(t, plan, "outer")
	tables.show = map[bool]string{false: "default dev awg1 table " + itoa(table) + " scope link \n"}
	s.monitor = healthWith(t, []string{"ca", "nl1", "nl5"}, "spare")
	return s, tables, table
}

// The compiler reaches a member one group down and pins the table to its device. The elector knew the
// direct members only: the pinned device belonged to no candidate, so with every member alive the
// table was moved to the last direct member on the first tick, and never back.
func TestListFailover_AMemberInsideANestedGroupIsACandidate(t *testing.T) {
	profile := nestedProfile("inner", "nl5")
	s, tables, table := nestedServer(t, profile)
	units := kernelUnitsFrom(s.applyState.rec.Committed.Materialization.kernelPlan(), &profile, kernelIfaceByEndpoint(&profile, s.appliedKernelDevices()))
	if len(units) != 1 || !reflect.DeepEqual(units[0].Candidates, []string{"ca", "nl1", "nl5"}) ||
		!reflect.DeepEqual(units[0].Iface, map[string]string{"ca": "awg1", "nl1": "nwg1", "nl5": "nwg5"}) {
		t.Fatalf("units %+v", units)
	}
	// The Failover page's count of exits the kernel can elect is taken from the same members.
	if got := s.kernelElectableMembers()["outer"]; !reflect.DeepEqual(got, []string{"ca", "nl1", "nl5"}) {
		t.Fatalf("kernel members of the group: %v", got)
	}

	tables.probes = handshakes("cp.cloudflare.com:80", map[string]int{"awg1": 40, "nwg1": 50, "nwg5": 20})
	s.listFailoverTick(context.Background())
	if len(tables.writes) != 0 {
		t.Fatalf("every member works and the table is on the first of them; it was moved: %v", tables.writes)
	}

	// The first member dies. It held the table alive, so it gets the fall hysteresis every incumbent
	// gets (three cycles without an answer); then the next in the operator's order takes the table,
	// and that is the nested group's second member, not the direct one after the group.
	tables.probes = handshakes("cp.cloudflare.com:80", map[string]int{"awg1": -1, "nwg1": 50, "nwg5": 20})
	for cycle := 1; cycle <= 2; cycle++ {
		s.listFailoverTick(context.Background())
		if len(tables.writes) != 0 {
			t.Fatalf("cycle %d without an answer moved the table: %v", cycle, tables.writes)
		}
	}
	s.listFailoverTick(context.Background())
	if want := []string{"v4 nwg1 " + itoa(table)}; !reflect.DeepEqual(tables.writes, want) {
		t.Fatalf("writes %v, want %v", tables.writes, want)
	}
}

// A group whose only member is a group had no owner at all: no unit elected its table, and the restore
// of lost routes leaves every group's table to the elector.
func TestListFailover_AGroupOfANestedGroupFailsOver(t *testing.T) {
	profile := nestedProfile("inner")
	s, tables, table := nestedServer(t, profile)
	tables.probes = handshakes("cp.cloudflare.com:80", map[string]int{"awg1": -1, "nwg1": 50})
	s.listFailoverTick(context.Background())
	if want := []string{"v4 nwg1 " + itoa(table)}; !reflect.DeepEqual(tables.writes, want) {
		t.Fatalf("the table stayed on the dead tunnel: writes %v, want %v", tables.writes, want)
	}
}

func TestFlatGroupMembers(t *testing.T) {
	groups := []model.Group{
		{ID: "outer", Members: []string{"a", "inner", "b", "deep", "a"}},
		{ID: "inner", Members: []string{"c", "deep", "a"}},
		{ID: "deep", Members: []string{"d", "direct"}},
		{ID: "loop", Members: []string{"x", "loop2"}},
		{ID: "loop2", Members: []string{"loop", "y"}},
		{ID: "plain", Members: []string{"b", "direct", "a"}},
	}
	for id, want := range map[string][]string{
		"outer": {"a", "c", "d", "direct", "b"}, // each exit once, where the order first reaches it
		"plain": {"b", "direct", "a"},           // no group among the members: as written
		"loop":  {"x", "y"},                     // a cycle ends, it does not hang
	} {
		for i := range groups {
			if groups[i].ID == id {
				if got := flatGroupMembers(groups, &groups[i]); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: %v, want %v", id, got, want)
				}
			}
		}
	}
}

// The depth row counts what the group reaches, a nested group's members in its place.
func TestShallowKernelGroups_CountsANestedGroupsMembers(t *testing.T) {
	groups := []model.Group{
		{ID: "outer", Name: "Outer", Members: []string{"inner", "proxy"}},
		{ID: "inner", Name: "Inner", Members: []string{"a", "b"}},
		{ID: "full", Name: "Full", Members: []string{"inner"}},
	}
	got := shallowKernelGroups(groups, map[string][]string{"outer": {"a", "b"}, "full": {"a", "b"}})
	if len(got) != 1 || got[0].ID != "outer" || got[0].Electable != 2 || got[0].Members != 3 {
		t.Errorf("shallow groups %+v, want outer alone at 2 of 3", got)
	}
}

// A group decides on every tick, a list on its own cycle, and the lists' last results are kept for
// their panels. Where a group and a list ask the same link for the same target, the list's result,
// minutes old, stood in for the group's on a tick the budget did not reach that key: one more cycle
// without an answer, or an answer nobody gave.
func TestFastestMerge_AGroupIsNotJudgedByAListsOldResult(t *testing.T) {
	shared := failover.ProbeKey{Iface: "nwg1", Target: "cp.cloudflare.com:80"}
	listOnly := failover.ProbeKey{Iface: "nwg1", Target: "203.0.113.7:443"}
	old := failover.ProbeResult{Ran: true, Attempts: 3}
	s := &Server{}
	s.fastest.cache = map[failover.ProbeKey]failover.ProbeResult{shared: old, listOnly: old}

	got := s.fastestMerge(map[failover.ProbeKey]failover.ProbeResult{}, []failover.ProbeKey{shared})
	if _, ok := got[shared]; ok {
		t.Errorf("the group's key carries the list's old result: %+v", got[shared])
	}
	if _, ok := got[listOnly]; !ok {
		t.Error("the list's own key lost its kept result")
	}

	now := failover.ProbeResult{Ran: true, Attempts: 3, Successes: 3, MedianMs: 40}
	got = s.fastestMerge(map[failover.ProbeKey]failover.ProbeResult{shared: now}, []failover.ProbeKey{shared})
	if got[shared] != now {
		t.Errorf("this tick's result for the group's key: %+v, want %+v", got[shared], now)
	}

	// A backup target is the group's own as well: unmeasured this tick, it stays unmeasured.
	units := []failover.TableUnit{{Candidates: []string{"a"}, Iface: map[string]string{"a": "nwg1"}, Targets: []string{"192.0.2.1:80"}, Backup: []string{shared.Target}}}
	got = s.fastestMerge(map[failover.ProbeKey]failover.ProbeResult{}, groupProbeKeys(units))
	if _, ok := got[shared]; ok {
		t.Error("a list's old result stands in for the group's backup target")
	}
}
