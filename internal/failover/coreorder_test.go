package failover

import (
	"errors"
	"testing"
)

// fakeCoreHealth is the monitor as the core elector reads it.
type fakeCoreHealth map[string]MemberProbe

func (f fakeCoreHealth) MemberProbes(ids []string) []MemberProbe {
	out := make([]MemberProbe, 0, len(ids))
	for _, id := range ids {
		p := f[id]
		p.ID = id
		out = append(out, p)
	}
	return out
}

func (f fakeCoreHealth) up(id string) {
	f[id] = MemberProbe{Known: true, Alive: true, LatencyMs: 50}
}

// fail records one more failed probe; the monitor commits Down after two.
func (f fakeCoreHealth) fail(id string) {
	p := f[id]
	p.Known = true
	p.ConsecFail++
	if p.ConsecFail >= 2 {
		p.Alive = false
	}
	f[id] = p
}

// fakeCore is the core's selectors: the live selection per group and every Select made.
type fakeCore struct {
	now     map[string]string
	selects []string
	refuse  bool
}

func (c *fakeCore) Now(g string) (string, bool) {
	m, ok := c.now[g]
	return m, ok
}

func (c *fakeCore) Select(g, m string) error {
	if c.refuse {
		return errors.New("refused")
	}
	c.now[g] = m
	c.selects = append(c.selects, g+"="+m)
	return nil
}

const sec = int64(1000)

func ordGroup() CoreGroup {
	return CoreGroup{ID: "ord", Name: "Ordered", Members: []string{"a", "b", "c"}, Cfg: Config{FailbackHoldMS: 300 * sec}}
}

func TestCoreOrderKeepsFirstWorkingMember(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	h.up("c")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	if evs := e.Tick([]CoreGroup{ordGroup()}, h, core, 1000*sec); len(evs) != 0 || len(core.selects) != 0 {
		t.Fatalf("first member alive and selected: events %v, selects %v", evs, core.selects)
	}
	if e.Committed("ord") != "a" {
		t.Fatalf("committed = %q, want a (adopted)", e.Committed("ord"))
	}
	if got := e.Owned(); len(got) != 1 || got[0] != "ord" {
		t.Fatalf("owned = %v", got)
	}
}

func TestCoreOrderElectsFirstWorkingNotFastest(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h["a"] = MemberProbe{Known: true, Alive: true, LatencyMs: 300}
	h["b"] = MemberProbe{Known: true, Alive: true, LatencyMs: 20}
	// The core came up on b (a cached urltest pick, say): the order wants a, now, without a hold.
	core := &fakeCore{now: map[string]string{"ord": "b"}}
	e := NewCoreElector()
	evs := e.Tick([]CoreGroup{{ID: "ord", Members: []string{"a", "b"}, Cfg: Config{FailbackHoldMS: 300 * sec}}}, h, core, 1000*sec)
	if core.now["ord"] != "a" || len(evs) != 1 || evs[0].Reason != ReasonElected || evs[0].From != "b" {
		t.Fatalf("want an election of a over the faster b; now=%q events=%+v", core.now["ord"], evs)
	}
}

func TestCoreOrderFallsAfterFailCyclesThenReturnsAfterHold(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	h.up("c")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	g := ordGroup()
	now := 1000 * sec
	e.Tick([]CoreGroup{g}, h, core, now)
	// Two failed probes: the monitor already calls a down, the elector's fall hysteresis (3) does not.
	for i := 0; i < 2; i++ {
		h.fail("a")
		now += 10 * sec
		if evs := e.Tick([]CoreGroup{g}, h, core, now); len(evs) != 0 {
			t.Fatalf("failure %d: moved before fail_cycles: %+v", i+1, evs)
		}
	}
	h.fail("a")
	now += 10 * sec
	evs := e.Tick([]CoreGroup{g}, h, core, now)
	if len(evs) != 1 || evs[0].To != "b" || evs[0].Reason != ReasonDead || !evs[0].Emergency {
		t.Fatalf("third failure: want a dead switch to b, got %+v", evs)
	}
	// a works again: held for the failback time, then back.
	h.up("a")
	now += 10 * sec
	if evs := e.Tick([]CoreGroup{g}, h, core, now); len(evs) != 0 {
		t.Fatalf("returned at once: %+v", evs)
	}
	for t2 := now + 10*sec; t2 < now+300*sec; t2 += 10 * sec {
		if evs := e.Tick([]CoreGroup{g}, h, core, t2); len(evs) != 0 {
			t.Fatalf("returned inside the hold at +%ds: %+v", (t2-now)/sec, evs)
		}
	}
	evs = e.Tick([]CoreGroup{g}, h, core, now+300*sec)
	if len(evs) != 1 || evs[0].From != "b" || evs[0].To != "a" || evs[0].Reason != ReasonRecovered || evs[0].Emergency {
		t.Fatalf("after the hold: want a return to a, got %+v", evs)
	}
}

func TestCoreOrderFailCyclesSetting(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}, Cfg: Config{FailCycles: 1}}
	e.Tick([]CoreGroup{g}, h, core, 1000*sec)
	h.fail("a")
	if evs := e.Tick([]CoreGroup{g}, h, core, 1010*sec); len(evs) != 1 || evs[0].To != "b" {
		t.Fatalf("fail_cycles 1: want a switch on the first failure, got %+v", evs)
	}
}

func TestCoreOrderWaitsForVerdictsAtStart(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("b") // a not probed yet
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}}
	if evs := e.Tick([]CoreGroup{g}, h, core, 1000*sec); len(evs) != 0 || len(core.selects) != 0 {
		t.Fatalf("moved on an unprobed member: %+v %v", evs, core.selects)
	}
	// Past the grace an unknown member is not working.
	if evs := e.Tick([]CoreGroup{g}, h, core, 1000*sec+coreStartupGraceMS); len(evs) != 1 || evs[0].To != "b" {
		t.Fatalf("after the grace: want b, got %+v", evs)
	}
}

func TestCoreOrderRestoresAfterCoreRestart(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}, Cfg: Config{FailbackHoldMS: 300 * sec}}
	now := 1000 * sec
	e.Tick([]CoreGroup{g}, h, core, now)
	for i := 0; i < 3; i++ {
		h.fail("a")
		now += 10 * sec
		e.Tick([]CoreGroup{g}, h, core, now)
	}
	if core.now["ord"] != "b" {
		t.Fatalf("setup: want b, got %q", core.now["ord"])
	}
	h.up("a")
	now += 10 * sec
	e.Tick([]CoreGroup{g}, h, core, now) // the hold starts
	// The core restarts and comes up on its default, a, inside the hold.
	core.now["ord"] = "a"
	core.selects = nil
	evs := e.Tick([]CoreGroup{g}, h, core, now+10*sec)
	if core.now["ord"] != "b" || len(evs) != 1 || !evs[0].Restore {
		t.Fatalf("want b restored (not a return inside the hold); now=%q events=%+v", core.now["ord"], evs)
	}
}

func TestCoreOrderMemorySurvivesRestart(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	var saved map[string]string
	e := NewCoreElector()
	e.SetMemory(nil, func(m map[string]string) { saved = m })
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}, Cfg: Config{FailbackHoldMS: 300 * sec}}
	now := 1000 * sec
	e.Tick([]CoreGroup{g}, h, core, now)
	for i := 0; i < 3; i++ {
		h.fail("a")
		now += 10 * sec
		e.Tick([]CoreGroup{g}, h, core, now)
	}
	if saved[memoryKey(g)] != "b" {
		t.Fatalf("memory = %v, want b saved", saved)
	}
	// A daemon restart with a working again, and a core restarted on its default (a).
	h.up("a")
	core.now["ord"] = "a"
	e2 := NewCoreElector()
	e2.SetMemory(saved, nil)
	evs := e2.Tick([]CoreGroup{g}, h, core, now+10*sec)
	if core.now["ord"] != "b" || e2.Committed("ord") != "b" || len(evs) != 1 || !evs[0].Restore {
		t.Fatalf("want the remembered b kept; now=%q committed=%q events=%+v", core.now["ord"], e2.Committed("ord"), evs)
	}
	// ... and the return to a still waits for the failback hold.
	for t2 := now + 20*sec; t2 < now+310*sec; t2 += 10 * sec {
		if evs := e2.Tick([]CoreGroup{g}, h, core, t2); len(evs) != 0 {
			t.Fatalf("returned inside the hold after a restart: %+v", evs)
		}
	}
	if evs := e2.Tick([]CoreGroup{g}, h, core, now+320*sec); len(evs) != 1 || evs[0].To != "a" {
		t.Fatalf("after the hold: want a, got %+v", evs)
	}
}

func TestCoreOrderMemoryIgnoredWhenDeadOrReordered(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}}
	// Remembered b, but b is down now: a, which the core holds, is adopted.
	h.fail("b")
	h.fail("b")
	h.fail("b")
	e := NewCoreElector()
	e.SetMemory(map[string]string{memoryKey(g): "b"}, nil)
	if evs := e.Tick([]CoreGroup{g}, h, core, 1000*sec); len(evs) != 0 || e.Committed("ord") != "a" {
		t.Fatalf("dead remembered member: events %+v committed %q", evs, e.Committed("ord"))
	}
	// Remembered under another member order: the operator restated the order, the new first wins now.
	h.up("b")
	re := CoreGroup{ID: "ord", Members: []string{"b", "a"}}
	e2 := NewCoreElector()
	e2.SetMemory(map[string]string{memoryKey(g): "a"}, nil)
	evs := e2.Tick([]CoreGroup{re}, h, core, 1000*sec)
	if core.now["ord"] != "b" || len(evs) != 1 {
		t.Fatalf("reordered: want b at once, now=%q events=%+v", core.now["ord"], evs)
	}
}

func TestCoreOrderSelectRefusedRetries(t *testing.T) {
	h := fakeCoreHealth{}
	h["a"] = MemberProbe{Known: true, Alive: false, ConsecFail: 5}
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}, refuse: true}
	e := NewCoreElector()
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}}
	if evs := e.Tick([]CoreGroup{g}, h, core, 1000*sec); len(evs) != 0 {
		t.Fatalf("a refused select is no switch: %+v", evs)
	}
	core.refuse = false
	if evs := e.Tick([]CoreGroup{g}, h, core, 1010*sec); len(evs) != 1 || core.now["ord"] != "b" {
		t.Fatalf("retry: want b, got %+v now=%q", evs, core.now["ord"])
	}
}

func TestCoreOrderUnreadableGroupSkipped(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	core := &fakeCore{now: map[string]string{}}
	e := NewCoreElector()
	if evs := e.Tick([]CoreGroup{{ID: "ord", Members: []string{"a"}}}, h, core, 1000*sec); len(evs) != 0 || len(core.selects) != 0 {
		t.Fatalf("group the core does not report: %+v %v", evs, core.selects)
	}
}

// An Apply that reorders the members takes effect at once: the old order's choice is not held for the
// failback time. An Apply that keeps them keeps the choice.
func TestCoreOrderReorderInProcess(t *testing.T) {
	h := fakeCoreHealth{}
	h.up("a")
	h.up("b")
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	g := CoreGroup{ID: "ord", Members: []string{"a", "b"}, Cfg: Config{FailbackHoldMS: 300 * sec}}
	now := 1000 * sec
	e.Tick([]CoreGroup{g}, h, core, now)
	for i := 0; i < 3; i++ {
		h.fail("a")
		now += 10 * sec
		e.Tick([]CoreGroup{g}, h, core, now)
	}
	h.up("a")
	now += 10 * sec
	if evs := e.Tick([]CoreGroup{g}, h, core, now); len(evs) != 0 || core.now["ord"] != "b" {
		t.Fatalf("setup: %+v now=%q", evs, core.now["ord"])
	}
	// Same members, core restarted on a: b is put back.
	core.now["ord"] = "a"
	if evs := e.Tick([]CoreGroup{g}, h, core, now+10*sec); len(evs) != 1 || !evs[0].Restore || core.now["ord"] != "b" {
		t.Fatalf("same list: %+v now=%q", evs, core.now["ord"])
	}
	// Reordered to [c, a, b] with c up: c at once.
	h.up("c")
	re := CoreGroup{ID: "ord", Members: []string{"c", "a", "b"}, Cfg: g.Cfg}
	if evs := e.Tick([]CoreGroup{re}, h, core, now+20*sec); len(evs) != 1 || core.now["ord"] != "c" {
		t.Fatalf("reordered: %+v now=%q", evs, core.now["ord"])
	}
}

func fastGroup() CoreGroup {
	return CoreGroup{ID: "ord", Name: "Fastest", Policy: PolicyLatency, Members: []string{"a", "b", "c"}}
}

func (f fakeCoreHealth) at(id string, ms int) {
	f[id] = MemberProbe{Known: true, Alive: true, LatencyMs: ms}
}

// A "fastest" group goes to the lowest delay that works, does not wait for members nobody has asked
// yet, and stays where it is within the tolerance.
func TestFastestTakesTheLowestDelayThatWorks(t *testing.T) {
	h := fakeCoreHealth{}
	core := &fakeCore{now: map[string]string{"ord": "a"}}
	e := NewCoreElector()
	tick := func(at int64) []CoreEvent { return e.Tick([]CoreGroup{fastGroup()}, h, core, at*sec) }
	if evs := tick(1000); len(evs) != 0 || len(core.selects) != 0 {
		t.Fatalf("nobody asked yet: %v %v", evs, core.selects)
	}
	h.fail("a")
	h.fail("a")
	if evs := tick(1001); len(evs) != 0 {
		t.Fatalf("nothing known to work: %v", evs)
	}
	h.at("c", 90) // b has not been asked
	if evs := tick(1002); len(evs) != 1 || core.now["ord"] != "c" {
		t.Fatalf("a dead first member and one that works: %v, on %s", evs, core.now["ord"])
	}
	h.at("b", 60) // 30 ms faster: within the default tolerance of 50
	for at := int64(1010); at < 1100; at += 10 {
		if evs := tick(at); len(evs) != 0 {
			t.Fatalf("moved for %v within the tolerance", evs)
		}
	}
	h.at("b", 30)
	at := int64(1100)
	for ; at < 1200 && core.now["ord"] == "c"; at += 10 {
		tick(at)
	}
	if core.now["ord"] != "b" || at-1100 < 30 {
		t.Fatalf("on %s after %d s: a member faster by 60 ms takes the group once it has been so for 30 s", core.now["ord"], at-1100)
	}
}

// Its own tolerance, and leaving a member that dies: at the third failed check, for the fastest left.
func TestFastestLeavesADeadMember(t *testing.T) {
	h := fakeCoreHealth{}
	h.at("a", 40)
	h.at("b", 160)
	h.at("c", 130)
	core := &fakeCore{now: map[string]string{"ord": "b"}}
	g := fastGroup()
	g.Cfg.ToleranceMs = 150
	e := NewCoreElector()
	tick := func(at int64) []CoreEvent { return e.Tick([]CoreGroup{g}, h, core, at*sec) }
	for at := int64(1000); at < 1200; at += 10 {
		if evs := tick(at); len(evs) != 0 {
			t.Fatalf("moved for 120 ms with a tolerance of 150: %v", evs)
		}
	}
	h.fail("b")
	h.fail("b")
	if evs := tick(1200); len(evs) != 0 {
		t.Fatalf("two failed checks: %v", evs)
	}
	h.fail("b")
	evs := tick(1201)
	if len(evs) != 1 || evs[0].To != "a" || evs[0].Reason != ReasonDead || !evs[0].Emergency {
		t.Fatalf("three failed checks: %v", evs)
	}
}

// The remembered member is kept over a daemon restart while it works; an order still waits for every
// member to have been asked.
func TestFastestKeepsItsMemberOverARestart(t *testing.T) {
	h := fakeCoreHealth{}
	h.at("a", 70)
	h.at("b", 60)
	core := &fakeCore{now: map[string]string{"ord": "a"}} // the core came back on its default
	e := NewCoreElector()
	e.SetMemory(map[string]string{memoryKey(fastGroup()): "b"}, nil)
	if evs := e.Tick([]CoreGroup{fastGroup()}, h, core, 1000*sec); len(evs) != 1 || core.now["ord"] != "b" || !evs[0].Restore {
		t.Fatalf("events %v, on %s", evs, core.now["ord"])
	}
	ord := NewCoreElector()
	h.fail("a")
	h.fail("a")
	h.fail("a")
	core.now["ord"] = "a"
	if evs := ord.Tick([]CoreGroup{ordGroup()}, h, core, 1000*sec); len(evs) != 0 {
		t.Fatalf("an order decided with c not asked: %v", evs)
	}
}
