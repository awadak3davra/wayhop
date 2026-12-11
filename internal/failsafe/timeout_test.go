package failsafe

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// The watcher itself rolls a healthy, unconfirmed Test back when the keep window ends, without
// waiting for the next check interval (review cycle 2, B-A7: commit confirmed).
func TestRun_HealthyUnconfirmedWindowRollsBack(t *testing.T) {
	m := New(Durations{Grace: time.Millisecond, Interval: time.Hour, RollbackAfter: time.Hour,
		RebootAfter: 2 * time.Hour, KeepWindow: 60 * time.Millisecond})
	var rolled atomic.Int32
	m.Arm(func() bool { return true }, func() error { rolled.Add(1); return nil }, nil, false)
	deadline := time.Now().Add(5 * time.Second)
	for rolled.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if rolled.Load() != 1 {
		t.Fatalf("rollback ran %d times, want 1 (the interval is an hour, so only the deadline can fire it)", rolled.Load())
	}
	st := m.Status()
	if st.Phase != "rolled_back" || st.Reason != ReasonTimeout || st.Extendable {
		t.Errorf("status %+v, want rolled_back by timeout and no longer extendable", st)
	}
	m.Confirm() // stop the watcher
}

// Keep before the end closes the window committed; no rollback follows.
func TestRun_KeepBeforeDeadlineNeverRollsBack(t *testing.T) {
	m := New(Durations{Grace: time.Millisecond, Interval: 5 * time.Millisecond, RollbackAfter: time.Hour,
		RebootAfter: 2 * time.Hour, KeepWindow: 80 * time.Millisecond})
	var rolled atomic.Int32
	m.Arm(func() bool { return true }, func() error { rolled.Add(1); return nil }, nil, false)
	m.Confirm()
	time.Sleep(150 * time.Millisecond)
	if rolled.Load() != 0 || m.Status().Phase != "committed" {
		t.Fatalf("rollbacks %d, phase %q: Keep must stand", rolled.Load(), m.Status().Phase)
	}
}

func TestExtend(t *testing.T) {
	m := New(Durations{Grace: time.Hour, Interval: time.Hour, RollbackAfter: time.Hour,
		RebootAfter: 2 * time.Hour, KeepWindow: 100 * time.Second})
	ep := m.Arm(func() bool { return true }, func() error { return nil }, nil, false)
	defer m.Confirm()
	st := m.Status()
	if !st.Extendable || st.WindowSeconds != 100 {
		t.Fatalf("armed status %+v, want extendable with a 100 s window", st)
	}
	left, err := m.Extend(ep)
	if err != nil || left < 195 || left > 200 {
		t.Fatalf("Extend = %d, %v; want about 200 s left", left, err)
	}
	// Repeated presses stop at MaxWindowFactor windows ahead.
	for i := 0; i < 5; i++ {
		left, err = m.Extend(ep)
	}
	if err != nil || left > MaxWindowFactor*100 || left < MaxWindowFactor*100-5 {
		t.Fatalf("Extend after many presses = %d, %v; want capped at %d s", left, err, MaxWindowFactor*100)
	}
	if _, err := m.Extend(ep + 1); !errors.Is(err, ErrSuperseded) {
		t.Errorf("Extend for another window = %v, want ErrSuperseded", err)
	}
}

// A window that began to roll back, or closed, cannot be extended: the rollback is already decided.
func TestExtend_RefusedOnceRollingBack(t *testing.T) {
	m := New(Durations{Grace: 0, Interval: time.Millisecond, RollbackAfter: time.Second,
		RebootAfter: 3 * time.Second, KeepWindow: 2 * time.Second})
	m.pending, m.phase, m.deadline, m.epoch = true, "armed", 2000, 7
	if a := m.tick(2000, true); a != ActRollback {
		t.Fatalf("setup: %v", a)
	}
	if _, err := m.Extend(7); !errors.Is(err, ErrNotExtendable) {
		t.Errorf("Extend after the timeout rollback = %v, want ErrNotExtendable", err)
	}
	m2 := New(Durations{KeepWindow: time.Second})
	if _, err := m2.Extend(0); !errors.Is(err, ErrNotExtendable) {
		t.Errorf("Extend with no window = %v, want ErrNotExtendable", err)
	}
}

// The reason a window rolled back is reported: lost connectivity, or a press of Roll back.
func TestReasonOfRollback(t *testing.T) {
	m := mgr()
	m.pending, m.deadline = true, 100000
	m.tick(0, false)
	if a := m.tick(1000, false); a != ActRollback {
		t.Fatalf("setup: %v", a)
	}
	if r := m.Status().Reason; r != ReasonLost {
		t.Errorf("reason %q, want %q", r, ReasonLost)
	}
	n := mgr()
	n.pending, n.deadline = true, 100000
	n.rollback = func() error { return nil }
	if err := n.RollbackNow(); err != nil {
		t.Fatal(err)
	}
	if r := n.Status().Reason; r != ReasonManual {
		t.Errorf("reason %q, want %q", r, ReasonManual)
	}
}
