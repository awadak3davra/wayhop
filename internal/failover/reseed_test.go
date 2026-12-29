package failover

import (
	"errors"
	"reflect"
	"testing"
)

func allUp(string) bool { return true }

// A tunnel's device went away and came back, so its table is empty, and the check address answers
// through nothing: the member that held the table is put back, as an Apply would seed it.
func TestReseedGroupWithSilentCheckAddress(t *testing.T) {
	u := awg31(PolicyOrdered)
	silent := probes(map[string]int{"awg1": -1, "nwg1": -1, "nwg4": -1, "nwg5": -1})
	routes := &fakeTables{held: map[int]string{152: "awg1"}}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, probes(map[string]int{"awg1": -1, "nwg1": 40, "nwg4": 50, "nwg5": 60}), nil, routes, 1_000)
	if routes.held[152] != "nwg1" {
		t.Fatalf("table = %q, want nwg1", routes.held[152])
	}
	routes.held, routes.writes = map[int]string{}, nil
	for now := int64(20_000); now <= 100_000; now += 20_000 {
		e.Tick([]TableUnit{u}, silent, nil, routes, now)
	}
	if len(routes.writes) != 0 {
		t.Fatalf("a dead member was elected: %v", routes.writes)
	}
	if got := e.Reseed([]TableUnit{u}, routes, func(string) bool { return false }); len(got) != 0 {
		t.Fatalf("a member whose link is down was written: %v", routes.writes)
	}
	if got := e.Reseed([]TableUnit{u}, routes, allUp); len(got) != 1 || routes.held[152] != "nwg1" {
		t.Fatalf("reseeded %d, table %q, want the member that held it (nwg1)", len(got), routes.held[152])
	}
	if st := e.States(); st[0].Current != "nl1" || st[0].CurrentIface != "nwg1" {
		t.Errorf("state says %q on %q", st[0].Current, st[0].CurrentIface)
	}
	// The table holds a route: nothing more to do, dead or not.
	routes.writes = nil
	if got := e.Reseed([]TableUnit{u}, routes, allUp); len(got) != 0 || len(routes.writes) != 0 {
		t.Errorf("a table with a route was written: %v", routes.writes)
	}
}

// The order of choice: who held the table (also before a restart), the operator's pick, the group's order;
// links that are down are passed over. A table that could not be read is not an empty one.
func TestReseedChoice(t *testing.T) {
	down := func(names ...string) func(string) bool {
		return func(iface string) bool {
			for _, n := range names {
				if n == iface {
					return false
				}
			}
			return true
		}
	}
	for name, c := range map[string]struct {
		memory, pick string
		up           func(string) bool
		unread       bool
		want         string
	}{
		"first in order":            {up: allUp, want: "awg1"},
		"first whose link is up":    {up: down("awg1", "nwg1"), want: "nwg4"},
		"the pick":                  {pick: "nl5", up: allUp, want: "nwg5"},
		"remembered from before":    {memory: "nl4", pick: "nl5", up: allUp, want: "nwg4"},
		"remembered, its link down": {memory: "nl4", pick: "nl5", up: down("nwg4"), want: "nwg5"},
		"no link up":                {up: func(string) bool { return false }},
		"unread":                    {up: allUp, unread: true},
	} {
		u := awg31(PolicyOrdered)
		u.Pick = c.pick
		routes := &fakeTables{held: map[int]string{}, unread: map[int]bool{152: c.unread}}
		e := NewTableElector()
		if c.memory != "" {
			e.SetMemory(map[string]string{u.Key.Owner: c.memory}, nil)
		}
		e.Tick([]TableUnit{u}, nil, monitorStub{}, routes, 1_000)
		e.Reseed([]TableUnit{u}, routes, c.up)
		if routes.held[152] != c.want {
			t.Errorf("%s: table = %q, want %q", name, routes.held[152], c.want)
		}
	}
}

// A list decides on its own cycle, minutes apart: a table that lost its route in between is filled again
// at once, by a tunnel that worked at the last cycle. One the list emptied itself stays empty.
func TestReseedList(t *testing.T) {
	u := tgList(nil)
	routes := &fakeTables{held: map[int]string{160: "nwg1"}}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, listProbes(u, map[string]int{"nwg1": -1, "nwg4": 69, "nwg5": 90}), nil, routes, 1_000)
	e.Tick([]TableUnit{u}, listProbes(u, map[string]int{"nwg1": -1, "nwg4": 69, "nwg5": 90}), nil, routes, 300_000)
	between := tgList(func(lp *ListPolicy) { lp.Fresh = false })

	delete(routes.held, 160)
	e.Tick([]TableUnit{between}, nil, nil, routes, 320_000)
	if e.Reseed([]TableUnit{between}, routes, allUp); routes.held[160] != "nwg4" {
		t.Errorf("table = %q, want the tunnel that held it (nwg4)", routes.held[160])
	}
	delete(routes.held, 160)
	noCz := func(iface string) bool { return iface != "nwg4" }
	if e.Reseed([]TableUnit{between}, routes, noCz); routes.held[160] != "nwg5" {
		t.Errorf("table = %q, want the other working tunnel (nwg5), not the dead first one", routes.held[160])
	}
	delete(routes.held, 160)
	excluded := tgList(func(lp *ListPolicy) { lp.Fresh = false; lp.Excluded = []string{"cz", "de"} })
	if e.Reseed([]TableUnit{excluded}, routes, allUp); routes.held[160] != "nwg1" {
		t.Errorf("table = %q, want the one tunnel not excluded (nwg1)", routes.held[160])
	}

	dead := listProbes(u, map[string]int{"nwg1": -1, "nwg4": -1, "nwg5": -1})
	dead[ProbeKey{ReferenceIface, u.Targets[0]}] = ProbeResult{Ran: true, Attempts: 3, Successes: 3, MedianMs: 20}
	for now := int64(600_000); now <= 1_500_000; now += 300_000 {
		e.Tick([]TableUnit{u}, dead, nil, routes, now)
	}
	if routes.held[160] != "" {
		t.Fatalf("every tunnel is dead and the table still holds %q", routes.held[160])
	}
	routes.writes = nil
	e.Reseed([]TableUnit{u}, routes, allUp)
	e.Reseed([]TableUnit{between}, routes, allUp)
	if len(routes.writes) != 0 {
		t.Errorf("a table the list emptied on purpose was filled: %v", routes.writes)
	}
}

// A refused write is not a reseed.
func TestReseedRefused(t *testing.T) {
	u := awg31(PolicyOrdered)
	routes := &fakeTables{held: map[int]string{}, writeErr: errors.New("refused")}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, nil, monitorStub{}, routes, 1_000)
	if got := e.Reseed([]TableUnit{u}, routes, allUp); len(got) != 0 {
		t.Errorf("reseeded %+v", got)
	}
	if st := e.States(); st[0].Current != "" {
		t.Errorf("state says %q", st[0].Current)
	}
	var none *TableElector
	if got := none.Reseed([]TableUnit{u}, routes, allUp); !reflect.DeepEqual(got, []TableUnit(nil)) {
		t.Errorf("nil elector reseeded %+v", got)
	}
}

// A tunnel can go down in the seconds between an Apply and the first Tick after it. A group's table is
// filled then too; a list may be one that keeps its table empty, which only a Tick finds out.
func TestReseedBeforeTheFirstTick(t *testing.T) {
	group := TableUnit{Key: UnitKey{Table: 152, Owner: "grp"}, Policy: PolicyOrdered, Candidates: []string{"a", "b"},
		Iface: map[string]string{"a": "nwg1", "b": "nwg3"}}
	list := group
	list.Key, list.List = UnitKey{Table: 160, Owner: "list"}, &ListPolicy{OnAllDown: "block"}
	routes := &fakeTables{held: map[int]string{152: "", 160: ""}}
	e := NewTableElector()
	onlyB := func(iface string) bool { return iface == "nwg3" }
	if got := e.Reseed([]TableUnit{group, list}, routes, onlyB); len(got) != 1 || routes.held[152] != "nwg3" || routes.held[160] != "" {
		t.Errorf("seeded %d units, tables %v", len(got), routes.held)
	}
	if got := e.States(); len(got) != 0 {
		t.Errorf("a state was made up for a unit no Tick has seen: %+v", got)
	}
}

// A tunnel whose device is down is not a choice, whatever its last measurement or the monitor says: on
// the measurement's word a group moved into it.
func TestDownLinkIsNeverElected(t *testing.T) {
	u := TableUnit{Key: UnitKey{Table: 152, Owner: "grp"}, Policy: PolicyOrdered, Candidates: []string{"a", "b"},
		Iface: map[string]string{"a": "nwg1", "b": "nwg3"}, Targets: []string{"t"}, LinkDown: map[string]bool{"a": true}}
	health, ms := HealthFor(u, map[ProbeKey]ProbeResult{
		{Iface: "nwg1", Target: "t"}: {Ran: true, Attempts: 1, Successes: 1, MedianMs: 10},
		{Iface: "nwg3", Target: "t"}: {Ran: true, Attempts: 1, Successes: 1, MedianMs: 90},
	}, nil, 1)
	if health[0].Alive || ms["a"].Alive || !health[1].Alive {
		t.Errorf("health %+v, measurements %+v", health, ms)
	}
}
