package watchdog

import (
	"errors"
	"testing"
	"time"
)

// DownFor counts one outage from the first dead tick across restarts that die again before the stable
// period, and clears only once a run outlives it.
func TestDownForSpansACrashLoopAndClearsWhenStable(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSup{desired: true, alive: false}
	f.onStart = func() { f.alive = true } // every restart comes up...
	w := newAt(f, &now)
	if d := w.DownFor(now); d != 0 {
		t.Fatalf("before any tick DownFor = %s", d)
	}
	start := now
	w.tick() // dead: restart #1
	for i := 0; i < 40; i++ {
		now = now.Add(w.interval)
		w.tick() // ...and is seen alive by the next tick...
		now = now.Add(w.interval)
		f.alive = false // ...then dies a few seconds later, long before `stable`.
		w.tick()
	}
	if d := w.DownFor(now); d != now.Sub(start) {
		t.Fatalf("crash loop: DownFor = %s, want %s", d, now.Sub(start))
	}
	if w.Stats().DownSince == "" {
		t.Fatal("Stats does not carry DownSince during the outage")
	}
	// Up for good: once it outlives `stable` the outage is over.
	f.alive = true
	for i := 0; i <= int(w.stable/w.interval)+1; i++ {
		now = now.Add(w.interval)
		w.tick()
	}
	if d := w.DownFor(now); d != 0 {
		t.Fatalf("stable run: DownFor = %s, want 0", d)
	}
	if w.Stats().DownSince != "" {
		t.Fatal("Stats still carries DownSince after a stable run")
	}
}

// A core that is not desired (stopped on purpose) is never down, and a start error does not hide the
// outage.
func TestDownForNotDesiredAndFailedStarts(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeSup{desired: true, alive: false, startErr: errors.New("exec: no such file")}
	w := newAt(f, &now)
	w.tick()
	now = now.Add(2 * time.Minute)
	w.tick()
	if d := w.DownFor(now); d != 2*time.Minute {
		t.Fatalf("failed starts: DownFor = %s, want 2m", d)
	}
	f.desired = false
	w.tick()
	if d := w.DownFor(now); d != 0 {
		t.Fatalf("not desired: DownFor = %s, want 0", d)
	}
}
