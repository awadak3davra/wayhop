package failover

import (
	"reflect"
	"testing"
)

// The owner's group: Czech first in the configured order, Netherlands the fastest by a few ms.
func awgFastest() TableUnit {
	return TableUnit{
		Key:        UnitKey{Owner: "group:awg31", Table: 152},
		Name:       "AWG31",
		Policy:     PolicyLatency,
		Candidates: []string{"ex1", "ex2", "ex3", "awg"},
		Iface:      map[string]string{"ex1": "nwg1", "ex2": "nwg2", "ex3": "nwg3", "awg": "awg0"},
		Targets:    []string{probeTarget},
	}
}

func steady(first, third int) map[ProbeKey]ProbeResult {
	return probes(map[string]int{"nwg1": first, "nwg2": 120, "nwg3": third, "awg0": 150})
}

// savedMemory records every save the elector makes.
type savedMemory struct {
	calls int
	last  map[string]string
}

func (s *savedMemory) save(m map[string]string) { s.calls++; s.last = m }

// A restart: the new elector reads the remembered member back and the table still holds it. Even a
// Czech measurement beyond the deadband does not move the table on the first tick; it waits for the
// failback hold like any optimisation.
func TestTableElectorAdoptsTheRememberedMemberAfterARestart(t *testing.T) {
	u := awgFastest()
	routes := &fakeTables{held: map[int]string{152: "nwg1"}} // the Apply pin: Czech
	mem := &savedMemory{}
	e := NewTableElector()
	e.SetMemory(nil, mem.save)
	e.Tick([]TableUnit{u}, steady(140, 73), nil, routes, 1_000)
	if routes.held[152] != "nwg3" || mem.calls != 1 || mem.last["group:awg31"] != "ex3" {
		t.Fatalf("first election: table %q, saves %d %v", routes.held[152], mem.calls, mem.last)
	}
	// Steady state: no further saves (RAM file written only on change).
	for now := int64(21_000); now < 200_000; now += 20_000 {
		e.Tick([]TableUnit{u}, steady(76, 73), nil, routes, now)
	}
	if mem.calls != 1 {
		t.Fatalf("memory saved %d times without a change", mem.calls)
	}

	// Restart.
	routes.writes = nil
	e2 := NewTableElector()
	mem2 := &savedMemory{}
	e2.SetMemory(mem.last, mem2.save)
	if sw := e2.Tick([]TableUnit{u}, steady(10, 73), nil, routes, 300_000); len(sw) != 1 || sw[0].Wrote || sw[0].To != "ex3" {
		t.Fatalf("restart: %+v", sw)
	}
	if len(routes.writes) != 0 || e2.Committed(u.Key) != "ex3" {
		t.Fatalf("restart wrote %v, committed %q", routes.writes, e2.Committed(u.Key))
	}
	if mem2.calls != 0 {
		t.Fatalf("adopting the remembered member rewrote the memory: %d", mem2.calls)
	}
}

// No memory (first start of a new build, /tmp lost): a member the table holds that the policy would
// keep as incumbent (inside the tolerance) is adopted; one beyond it is not.
func TestTableElectorAdoptsWithinToleranceWithoutMemory(t *testing.T) {
	u := awgFastest()
	for _, tc := range []struct {
		name         string
		first, third int
		wantTable    string
		wantWrite    bool
	}{
		{"pin within tolerance", 76, 73, "nwg1", false},
		{"pin beyond tolerance", 140, 73, "nwg3", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := &fakeTables{held: map[int]string{152: "nwg1"}}
			e := NewTableElector()
			e.Tick([]TableUnit{u}, steady(tc.first, tc.third), nil, routes, 1_000)
			for now := int64(21_000); now < 200_000; now += 20_000 {
				e.Tick([]TableUnit{u}, steady(tc.first, tc.third), nil, routes, now)
			}
			if routes.held[152] != tc.wantTable || (len(routes.writes) > 0) != tc.wantWrite || len(routes.writes) > 1 {
				t.Fatalf("table %q, writes %v", routes.held[152], routes.writes)
			}
		})
	}
}

// An Apply renumbered the group's table (a new unit key): the remembered member, seeded into the new
// table by the plan pin, is adopted with zero writes; the old key's state goes, the memory stays.
func TestTableElectorKeepsTheElectedMemberAcrossARenumberingApply(t *testing.T) {
	u := awgFastest()
	routes := &fakeTables{held: map[int]string{152: "nwg3"}}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, steady(140, 73), nil, routes, 1_000)
	moved := u
	moved.Key.Table = 153
	routes.held[153] = "nwg3"
	routes.writes = nil
	for now := int64(21_000); now < 200_000; now += 20_000 {
		e.Tick([]TableUnit{moved}, steady(70, 73), nil, routes, now)
	}
	if len(routes.writes) != 0 || e.Committed(moved.Key) != "ex3" || e.Remembered("group:awg31") != "ex3" {
		t.Fatalf("writes %v committed %q", routes.writes, e.Committed(moved.Key))
	}
}

// Fall hysteresis: fewer than FailCycles (default 3) consecutive cycles of the incumbent without a
// success do not switch, FailCycles do, and a link known to be down switches at once.
func TestTableElectorFallHysteresis(t *testing.T) {
	u := awgFastest()
	deadNL := probes(map[string]int{"nwg1": 76, "nwg2": 120, "nwg3": -1, "awg0": 150})
	alive := steady(76, 73)
	t.Run("dead runs shorter than the default, then alive", func(t *testing.T) {
		routes := &fakeTables{held: map[int]string{152: "nwg3"}}
		e := NewTableElector()
		e.Tick([]TableUnit{u}, alive, nil, routes, 1_000)
		for i, pr := range []map[ProbeKey]ProbeResult{deadNL, alive, deadNL, deadNL, alive, deadNL} {
			if sw := e.Tick([]TableUnit{u}, pr, nil, routes, int64(21_000+20_000*i)); len(sw) != 0 {
				t.Fatalf("cycle %d switched: %+v", i, sw)
			}
		}
		if len(routes.writes) != 0 {
			t.Fatalf("writes %v", routes.writes)
		}
	})
	t.Run("three dead cycles (default)", func(t *testing.T) {
		routes := &fakeTables{held: map[int]string{152: "nwg3"}}
		e := NewTableElector()
		e.Tick([]TableUnit{u}, alive, nil, routes, 1_000)
		e.Tick([]TableUnit{u}, deadNL, nil, routes, 21_000)
		if sw := e.Tick([]TableUnit{u}, deadNL, nil, routes, 41_000); len(sw) != 0 {
			t.Fatalf("second dead cycle switched: %+v", sw)
		}
		sw := e.Tick([]TableUnit{u}, deadNL, nil, routes, 61_000)
		if len(sw) != 1 || sw[0].To != "ex1" || !sw[0].Emergency || sw[0].Reason != ReasonDead {
			t.Fatalf("third dead cycle: %+v", sw)
		}
	})
	for _, n := range []int{1, 5} {
		t.Run("custom FailCycles", func(t *testing.T) {
			cu := u
			cu.Cfg.FailCycles = n
			routes := &fakeTables{held: map[int]string{152: "nwg3"}}
			e := NewTableElector()
			e.Tick([]TableUnit{cu}, alive, nil, routes, 1_000)
			for i := 1; i < n; i++ {
				if sw := e.Tick([]TableUnit{cu}, deadNL, nil, routes, int64(1_000+20_000*i)); len(sw) != 0 {
					t.Fatalf("FailCycles %d: dead cycle %d switched: %+v", n, i, sw)
				}
			}
			if sw := e.Tick([]TableUnit{cu}, deadNL, nil, routes, int64(1_000+20_000*n)); len(sw) != 1 || sw[0].To != "ex1" {
				t.Fatalf("FailCycles %d: dead cycle %d: %+v", n, n, sw)
			}
		})
	}
	t.Run("link down", func(t *testing.T) {
		routes := &fakeTables{held: map[int]string{152: "nwg3"}}
		e := NewTableElector()
		e.Tick([]TableUnit{u}, steady(76, 73), nil, routes, 1_000)
		down := u
		down.LinkDown = map[string]bool{"ex3": true}
		sw := e.Tick([]TableUnit{down}, deadNL, nil, routes, 21_000)
		if len(sw) != 1 || sw[0].To != "ex1" || !sw[0].Emergency {
			t.Fatalf("link down: %+v", sw)
		}
	})
	t.Run("a monitor verdict is immediate", func(t *testing.T) {
		routes := &fakeTables{held: map[int]string{152: "nwg3"}}
		e := NewTableElector()
		mon := monitorStub{"ex1": {Alive: true, LatencyMs: 76}, "ex3": {Alive: true, LatencyMs: 73}}
		e.Tick([]TableUnit{u}, nil, mon, routes, 1_000)
		mon["ex3"] = MemberHealth{Alive: false}
		if sw := e.Tick([]TableUnit{u}, nil, mon, routes, 21_000); len(sw) != 1 || sw[0].To != "ex1" {
			t.Fatalf("monitor death: %+v", sw)
		}
	})
}

// After an emergency the way back is an optimisation: NL recovering a few ms faster than the stand-in
// does not move the table at all, and a clear win moves it only after the failback hold.
func TestTableElectorNoPingPongAfterAnEmergency(t *testing.T) {
	u := awgFastest()
	routes := &fakeTables{held: map[int]string{152: "nwg3"}}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, steady(76, 73), nil, routes, 1_000)
	deadNL := probes(map[string]int{"nwg1": 76, "nwg2": 120, "nwg3": -1, "awg0": 150})
	e.Tick([]TableUnit{u}, deadNL, nil, routes, 21_000)
	e.Tick([]TableUnit{u}, deadNL, nil, routes, 31_000)
	e.Tick([]TableUnit{u}, deadNL, nil, routes, 41_000)
	if routes.held[152] != "nwg1" {
		t.Fatalf("emergency did not take the best alive: %q", routes.held[152])
	}
	writes := len(routes.writes)
	now := int64(41_000)
	for i := 0; i < 20; i++ {
		now += 15_000
		e.Tick([]TableUnit{u}, steady(76, 73), nil, routes, now)
	}
	if len(routes.writes) != writes {
		t.Fatalf("NL back within tolerance moved the table: %v", routes.writes)
	}
	// A clear win: held for the failback hold (30 s), then one move.
	now += 15_000
	if sw := e.Tick([]TableUnit{u}, steady(76, 10), nil, routes, now); len(sw) != 0 {
		t.Fatalf("committed without the hold: %+v", sw)
	}
	now += 15_000
	if sw := e.Tick([]TableUnit{u}, steady(76, 10), nil, routes, now); len(sw) != 0 {
		t.Fatalf("committed after 15 s of the hold: %+v", sw)
	}
	now += 15_000
	if sw := e.Tick([]TableUnit{u}, steady(76, 10), nil, routes, now); len(sw) != 1 || sw[0].To != "ex3" || sw[0].Emergency {
		t.Fatalf("after the hold: %+v", sw)
	}
}

// An ordered group keeps its rule: a remembered second member in the table does not stop the first
// one, alive, from taking it back at once.
func TestTableElectorOrderedIgnoresTheMemory(t *testing.T) {
	u := awgFastest()
	u.Policy = PolicyOrdered
	routes := &fakeTables{held: map[int]string{152: "nwg3"}}
	e := NewTableElector()
	e.SetMemory(map[string]string{"group:awg31": "ex3"}, nil)
	sw := e.Tick([]TableUnit{u}, steady(76, 73), nil, routes, 1_000)
	if len(sw) != 1 || sw[0].To != "ex1" || routes.held[152] != "nwg1" {
		t.Fatalf("ordered: %+v table %q", sw, routes.held[152])
	}
	// ...and the first member, already in the table, is adopted without a write.
	routes2 := &fakeTables{held: map[int]string{152: "nwg1"}}
	e2 := NewTableElector()
	if sw := e2.Tick([]TableUnit{u}, steady(76, 73), nil, routes2, 1_000); len(sw) != 1 || sw[0].Wrote || !reflect.DeepEqual(routes2.writes, []string(nil)) {
		t.Fatalf("ordered adoption: %+v %v", sw, routes2.writes)
	}
}
