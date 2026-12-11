package failover

import "testing"

// The elector's clock is wall time. When the system clock is set back (NTP correcting a clock that
// ran ahead, an operator fixing the date), every "how long since" went negative and held until the
// clock caught up: a failback for the size of the step, with the preferred member healthy throughout.
const hourMS = int64(3_600_000)

func TestRunner_AClockSetBackRestartsTheFailbackHold(t *testing.T) {
	cfg := Config{MinDwellMS: 1, FailbackHoldMS: 5000}
	hs := fakeHealth{byID: map[string]MemberHealth{"a": {Alive: true, LatencyMs: 10}, "b": {Alive: true, LatencyMs: 100}}}
	sel := &fakeSelector{now: map[string]string{"g": "b"}}
	r := NewRunner()
	spec := []GroupSpec{specLatencyCfg("g", cfg, "a", "b")}
	t0 := 10 * hourMS
	if sw := r.Tick(spec, hs, sel, t0); len(sw) != 0 {
		t.Fatalf("the hold starts, got %+v", sw)
	}
	back := t0 - hourMS // the clock went back an hour
	if sw := r.Tick(spec, hs, sel, back+1000); len(sw) != 0 {
		t.Fatalf("the hold starts over at the new time, got %+v", sw)
	}
	if sw := r.Tick(spec, hs, sel, back+3000); len(sw) != 0 {
		t.Fatalf("2 s into the restarted hold, got %+v", sw)
	}
	sw := r.Tick(spec, hs, sel, back+6500)
	if len(sw) != 1 || sw[0].To != "a" {
		t.Fatalf("the failback must commit one hold after the step, not an hour later; got %+v", sw)
	}
}

func TestDecide_ALastSwitchInTheFutureDoesNotHold(t *testing.T) {
	members := []MemberHealth{{ID: "a", Alive: true, LatencyMs: 10}, {ID: "b", Alive: true, LatencyMs: 200}}
	in := DecideInput{Policy: PolicyLatency, Members: members, Current: "b", Cfg: Config{MinDwellMS: 30_000}}
	in.Now, in.LastSwitch = 10*hourMS, 10*hourMS-5_000
	if _, why, sw := Decide(in); sw || why != "held (min-dwell)" {
		t.Fatalf("5 s after a switch: switch=%v why=%q, want held by the dwell", sw, why)
	}
	in.Now = 9 * hourMS // the clock went back; the last switch now reads as an hour ahead
	if to, _, sw := Decide(in); !sw || to != "a" {
		t.Fatalf("after the clock was set back: to=%q switch=%v, want the switch (the dwell cannot be measured)", to, sw)
	}
}

func TestDamper_AClockSetBackDoesNotStretchTheSuppressCap(t *testing.T) {
	// A half-life long enough that only the cap can release the member.
	d := NewDamper(DampConfig{FlapPenalty: 1000, HalfLifeMS: 1000 * hourMS, SuppressAt: 2000, ReuseAt: 750, MaxSuppressMS: 600_000})
	t0 := 10 * hourMS
	for i := int64(0); i < 4; i++ {
		d.Penalize("a", t0+i)
	}
	if !d.Suppressed("a", t0+10) {
		t.Fatal("four flaps must suppress the member")
	}
	back := t0 - hourMS
	if !d.Suppressed("a", back) || !d.Suppressed("a", back+599_000) {
		t.Fatal("still inside the cap counted from the step")
	}
	if d.Suppressed("a", back+600_000) {
		t.Fatal("the cap must end MaxSuppress after the step, not an hour later")
	}
}

func TestOutlier_AClockSetBackDoesNotStretchTheEjection(t *testing.T) {
	o := NewOutlierDetector(OutlierConfig{ConsecutiveFailures: 1, BaseEjectionMS: 30_000, MaxEjectionMS: 300_000})
	t0 := 10 * hourMS
	o.Record("a", false, t0)
	if !o.Ejected("a", t0+1) {
		t.Fatal("one failure must eject with ConsecutiveFailures 1")
	}
	back := t0 - hourMS
	if !o.Ejected("a", back) {
		t.Fatal("still ejected right after the step")
	}
	if o.Ejected("a", back+300_000) {
		t.Fatal("no ejection outlasts MaxEjection; after the step it lasted the size of the step")
	}
	// A normal window is untouched.
	o.Record("b", false, t0)
	if !o.Ejected("b", t0+29_999) || o.Ejected("b", t0+30_000) {
		t.Fatal("a 30 s window must end at 30 s")
	}
}
