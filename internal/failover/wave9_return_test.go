package failover

import "testing"

// A manual group whose pick works again stays where it is until the operator says so
// (Config.KeepAfterRecovery), and RequestReturn takes it back without the failback hold.
func TestTableElectorManualGroupWaitsForTheOperator(t *testing.T) {
	routes := &fakeTables{held: map[int]string{152: "nwg4"}}
	el := awg31(PolicySelector)
	el.Pick = "nl4"
	el.Cfg.KeepAfterRecovery = true
	e := NewTableElector()
	all := probes(map[string]int{"awg1": 5, "nwg1": 5, "nwg4": 200, "nwg5": 5})
	e.Tick([]TableUnit{el}, all, nil, routes, 1_000)
	dead := probes(map[string]int{"awg1": -1, "nwg1": 5, "nwg4": -1, "nwg5": 5})
	for _, now := range []int64{2_000, 2_500, 3_000} {
		e.Tick([]TableUnit{el}, dead, nil, routes, now)
	}
	if routes.held[152] != "nwg1" {
		t.Fatalf("pick down: want the first alive member, got %q", routes.held[152])
	}
	for now := int64(22_000); now <= 122_000; now += 20_000 {
		e.Tick([]TableUnit{el}, all, nil, routes, now)
	}
	if routes.held[152] != "nwg1" {
		t.Fatalf("a manual group must not go back on its own: %q", routes.held[152])
	}
	e.RequestReturn(el.Key.Owner, 130_000)
	for now := int64(131_000); now <= 151_000; now += 10_000 {
		e.Tick([]TableUnit{el}, all, nil, routes, now)
	}
	if routes.held[152] != "nwg4" {
		t.Fatalf("switch back asked: want the pick, got %q", routes.held[152])
	}
	if _, pending := e.returns[el.Key.Owner]; pending {
		t.Fatalf("the request must end once the unit is on its pick")
	}
}

// A switch-back request for a pick that stays dead lapses instead of waiting forever.
func TestTableElectorReturnRequestLapses(t *testing.T) {
	e := NewTableElector()
	u := awg31(PolicySelector)
	u.Pick = "nl4"
	e.RequestReturn(u.Key.Owner, 0)
	if cfg := e.returnCfgLocked(u, "nl1", 1_000); cfg.KeepAfterRecovery || cfg.FailbackHoldMS != 1 {
		t.Fatalf("a fresh request lifts the keep and the hold: %+v", cfg)
	}
	u.Cfg.KeepAfterRecovery = true
	if cfg := e.returnCfgLocked(u, "nl1", returnWindowMS+1); !cfg.KeepAfterRecovery {
		t.Fatalf("an old request must lapse: %+v", cfg)
	}
}

// Decide-level: the reason says why it stayed.
func TestDecideSelectorKeepAfterRecovery(t *testing.T) {
	in := DecideInput{Policy: PolicySelector, Pick: "a", Current: "b", Cfg: Config{KeepAfterRecovery: true},
		Members: []MemberHealth{{ID: "a", Alive: true, LatencyMs: 10}, {ID: "b", Alive: true, LatencyMs: 10}}}
	if got, _ := ideal(in); got != "b" {
		t.Fatalf("keep after recovery: want b, got %q", got)
	}
	in.Cfg.KeepAfterRecovery = false
	if got, _ := ideal(in); got != "a" {
		t.Fatalf("default: back to the pick, got %q", got)
	}
}
