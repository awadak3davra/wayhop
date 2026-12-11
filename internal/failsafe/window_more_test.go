package failsafe

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// A window whose rollback ran used to stay pending for good where the probe can never run (no ping
// binary on the init system's PATH): only a healthy check closed it, and Unknown is never one. The
// panel and the bot kept reporting a window in progress, and run() never returned.
func TestTickHealth_ABlindWindowClosesAfterItsRollback(t *testing.T) {
	d := Durations{Grace: time.Hour, Interval: time.Hour, RollbackAfter: 45 * time.Second, RebootAfter: 5 * time.Minute, KeepWindow: 3 * time.Minute}
	m := New(d)
	m.pending, m.phase, m.deadline, m.epoch = true, "armed", 180_000, 1
	if act := m.tickHealth(180_000, HealthUnknown); act != ActRollback {
		t.Fatalf("the window's end: %v, want a rollback", act)
	}
	// The rollback is still running: nothing may close the window under it.
	if !m.claimRollback(1) {
		t.Fatal("the rollback must be claimable")
	}
	if act := m.tickHealth(400_000, HealthUnknown); act != ActNone || !m.Status().Pending {
		t.Fatalf("while the rollback runs: action %v pending %v, want the window held", act, m.Status().Pending)
	}
	m.markRollbackDone(1)
	// One blind check closes nothing: a ping cut short while the core restarts is not a verdict.
	if act := m.tickHealth(401_000, HealthUnknown); act != ActNone || !m.Status().Pending {
		t.Fatalf("first blind check after the rollback: action %v pending %v, want the window held", act, m.Status().Pending)
	}
	if act := m.tickHealth(430_000, HealthUnknown); act != ActNone {
		t.Fatalf("blind for 29 s: %v, want none", act)
	}
	if act := m.tickHealth(446_000, HealthUnknown); act != ActDone {
		t.Fatalf("blind for RollbackAfter: %v, want the window closed", act)
	}
	st := m.Status()
	if st.Pending || st.Phase != "rolled_back" || st.Reason != ReasonTimeout {
		t.Fatalf("closed window: %+v, want rolled_back by timeout and not pending", st)
	}
}

// With a bad streak running the blind window waits as long as a measured outage would have taken
// to end it, and never reboots on no evidence.
func TestTickHealth_ABlindWindowAfterLostConnectivityWaitsTheRebootTime(t *testing.T) {
	d := Durations{Grace: time.Hour, Interval: time.Hour, RollbackAfter: 45 * time.Second, RebootAfter: 5 * time.Minute, KeepWindow: time.Hour}
	m := New(d)
	m.pending, m.phase, m.deadline, m.epoch = true, "armed", 3_600_000, 1
	m.allowReboot, m.reboot = true, func() {}
	m.tickHealth(1_000, HealthDown)
	if act := m.tickHealth(46_000, HealthDown); act != ActRollback {
		t.Fatalf("bad for RollbackAfter: %v, want a rollback", act)
	}
	m.claimRollback(1)
	m.markRollbackDone(1)
	if act := m.tickHealth(60_000, HealthUnknown); act != ActNone {
		t.Fatalf("first blind check: %v", act)
	}
	if act := m.tickHealth(200_000, HealthUnknown); act != ActNone || !m.Status().Pending {
		t.Fatalf("blind for 140 s with a bad streak: action %v, want the window held", act)
	}
	// A measurement in between starts the blind time again.
	if act := m.tickHealth(210_000, HealthDown); act != ActNone {
		t.Fatalf("a measured bad check before RebootAfter: %v", act)
	}
	if act := m.tickHealth(220_000, HealthUnknown); act != ActNone {
		t.Fatalf("blind again: %v", act)
	}
	if act := m.tickHealth(519_000, HealthUnknown); act != ActNone {
		t.Fatalf("blind for 299 s: %v, want none", act)
	}
	act := m.tickHealth(520_000, HealthUnknown)
	if st := m.Status(); act != ActDone || st.Pending || st.Phase != "rolled_back" || st.Reason != ReasonLost {
		t.Fatalf("blind for RebootAfter: action %v status %+v, want closed as rolled_back and no reboot", act, st)
	}
}

// A failed rollback leaves the Test partly on the router: the window holds, blind or not, so Roll
// back can be pressed again.
func TestTickHealth_ABlindWindowWithAFailedRollbackStaysOpen(t *testing.T) {
	m := New(Durations{Grace: time.Hour, Interval: time.Hour, RollbackAfter: time.Second, RebootAfter: 2 * time.Second, KeepWindow: time.Second})
	m.pending, m.phase, m.deadline, m.epoch = true, "armed", 1_000, 1
	if act := m.tickHealth(1_000, HealthUp); act != ActRollback {
		t.Fatalf("the window's end: %v", act)
	}
	m.claimRollback(1)
	m.markRollbackFailed(1, errors.New("nft refused"))
	for now := int64(2_000); now < 60_000; now += 1_000 {
		if act := m.tickHealth(now, HealthUnknown); act != ActNone {
			t.Fatalf("blind at %d after a failed rollback: %v, want none", now, act)
		}
	}
	if st := m.Status(); !st.Pending || st.Phase != "rollback_failed" {
		t.Fatalf("status %+v, want a pending rollback_failed", st)
	}
}

// A manual Roll back that failed, then lost connectivity: the automatic rollback is due and has to
// run. It was refused (the manual press had taken the window's one dispatch) while the tick had
// already relabelled the window "rolled back, connectivity lost", so the panel announced a rollback
// that never happened and the next healthy check closed the window on it.
func TestRun_LostConnectivityAfterAFailedManualRollbackRollsBackAgain(t *testing.T) {
	var calls, healthy atomic.Int32
	m := New(Durations{Grace: time.Millisecond, Interval: 2 * time.Millisecond, RollbackAfter: 6 * time.Millisecond, RebootAfter: time.Hour, KeepWindow: time.Hour})
	rb := func() error {
		if calls.Add(1) == 1 {
			return errors.New("the first try fails")
		}
		healthy.Store(1)
		return nil
	}
	healthy.Store(1)
	m.ArmHealth(func() Health {
		if healthy.Load() == 1 {
			return HealthUp
		}
		return HealthDown
	}, rb, nil, false)
	defer m.Confirm()
	if err := m.RollbackNow(); err == nil {
		t.Fatal("the manual Roll back must report its failure")
	}
	if st := m.Status(); st.Phase != "rollback_failed" || !st.Pending {
		t.Fatalf("after the failed press: %+v", st)
	}
	healthy.Store(0)
	deadline := time.Now().Add(3 * time.Second)
	for m.Status().Pending && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	st := m.Status()
	if calls.Load() != 2 {
		t.Fatalf("rollback ran %d times, want 2: the automatic one after the failed press (status %+v)", calls.Load(), st)
	}
	if st.Pending || st.Phase != "rolled_back" || st.Reason != ReasonLost || st.LastError != "" {
		t.Fatalf("status %+v, want closed as rolled_back for lost connectivity with no error left", st)
	}
}

// The automatic path still asks once: its own failed rollback is not run again by later ticks.
func TestRun_AFailedAutomaticRollbackIsNotRepeated(t *testing.T) {
	var calls atomic.Int32
	m := New(Durations{Grace: time.Millisecond, Interval: time.Millisecond, RollbackAfter: 3 * time.Millisecond, RebootAfter: time.Hour, KeepWindow: time.Hour})
	m.ArmHealth(func() Health { return HealthDown }, func() error { calls.Add(1); return errors.New("no") }, nil, false)
	defer m.Confirm()
	deadline := time.Now().Add(2 * time.Second)
	for m.Status().Phase != "rollback_failed" && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(40 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("rollback ran %d times, want 1", n)
	}
	if st := m.Status(); st.Phase != "rollback_failed" || !st.Pending {
		t.Fatalf("status %+v, want a pending rollback_failed", st)
	}
}

// The check of a window that a newer Test replaced while it ran is about the configuration before
// it. It was counted against the new window: degraded, with a bad streak older than the window.
func TestRun_ALateCheckOfAReplacedWindowIsDropped(t *testing.T) {
	inCheck, release := make(chan struct{}), make(chan struct{})
	m := New(Durations{Grace: time.Millisecond, Interval: time.Millisecond, RollbackAfter: time.Hour, RebootAfter: 2 * time.Hour, KeepWindow: time.Hour})
	var first atomic.Bool
	m.ArmHealth(func() Health {
		if first.CompareAndSwap(false, true) {
			close(inCheck)
			<-release
		}
		return HealthDown
	}, nil, nil, false)
	select {
	case <-inCheck:
	case <-time.After(2 * time.Second):
		t.Fatal("the first window never checked")
	}
	// The next Test, with a long grace so its own loop says nothing yet.
	m.mu.Lock()
	m.d.Grace = time.Hour
	m.mu.Unlock()
	m.ArmHealth(func() Health { return HealthUp }, nil, nil, false)
	defer m.Confirm()
	close(release)
	time.Sleep(30 * time.Millisecond)
	m.mu.Lock()
	bad, phase, lastAt := m.bad, m.phase, m.lastAt
	m.mu.Unlock()
	if bad || phase != "armed" || lastAt != 0 {
		t.Fatalf("new window: bad=%v phase=%q lastAt=%d, want untouched by the old window's check", bad, phase, lastAt)
	}
}

// Keep can win against a timed-out rollback that is already claimed: the closure then reports that
// it skipped. That is not a failed rollback, and the kept window must not keep the reason or the
// error of a rollback that never ran.
func TestRun_ARollbackSkippedForKeepIsNotAFailure(t *testing.T) {
	entered, proceed := make(chan struct{}), make(chan struct{})
	m := New(Durations{Grace: time.Millisecond, Interval: time.Millisecond, RollbackAfter: time.Hour, RebootAfter: 2 * time.Hour, KeepWindow: 5 * time.Millisecond})
	m.ArmHealth(func() Health { return HealthUp }, func() error {
		close(entered)
		<-proceed
		return ErrSuperseded // the Test was kept while this waited for the caller's lock
	}, nil, false)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the window never timed out")
	}
	close(proceed)
	time.Sleep(20 * time.Millisecond)
	if st := m.Status(); st.Phase == "rollback_failed" || st.LastError != "" {
		t.Fatalf("before Confirm: %+v, a skip must not read as a failed rollback", st)
	}
	m.Confirm()
	if st := m.Status(); st.Phase != "committed" || st.Reason != "" || st.LastError != "" || st.Pending {
		t.Fatalf("after Confirm: %+v, want committed with no rollback reason or error", st)
	}
}

// The window's clock must not follow the wall clock: it is the process's start time plus monotonic
// time, so it never runs backward and a step of the system time does not move a deadline.
func TestNowMS_IsMonotonic(t *testing.T) {
	if clockStart.String() == clockStart.Round(0).String() { // Round(0) drops the monotonic reading
		t.Fatal("clockStart lost its monotonic reading; nowMS would follow the wall clock")
	}
	a := nowMS()
	time.Sleep(15 * time.Millisecond)
	b := nowMS()
	if d := b - a; d < 10 || d > 2_000 {
		t.Fatalf("15 ms of sleep read as %d ms", d)
	}
	if wall := time.Now().UnixMilli(); b < wall-60_000 || b > wall+60_000 {
		t.Fatalf("nowMS %d is not near the wall time %d at a normal start", b, wall)
	}
}

// Connectivity is lost, the owner presses Roll back, and the time for the automatic rollback comes
// while that press is still at work. Asked for then, the automatic one was refused (one rollback at
// a time) and marked as begun; when the manual one failed nothing asked again, and the window closed
// on rollback_failed with the Test still partly on the router.
func TestRun_AManualRollbackThatFailsWhileTheAutomaticOneIsDueIsFollowedByIt(t *testing.T) {
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	m := New(Durations{Grace: time.Millisecond, Interval: 2 * time.Millisecond, RollbackAfter: 10 * time.Millisecond, RebootAfter: time.Hour, KeepWindow: time.Hour})
	var healthy atomic.Bool
	m.ArmHealth(func() Health {
		if healthy.Load() {
			return HealthUp
		}
		return HealthDown
	}, func() error {
		if calls.Add(1) == 1 {
			close(entered)
			<-release // the manual press, at work past the automatic rollback's time
			return errors.New("the manual rollback fails")
		}
		healthy.Store(true)
		return nil
	}, nil, false)
	defer m.Confirm()
	manual := make(chan error, 1)
	go func() { manual <- m.RollbackNow() }()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the manual rollback never started")
	}
	time.Sleep(60 * time.Millisecond) // several bad checks past RollbackAfter, the press still running
	if n := calls.Load(); n != 1 {
		t.Fatalf("the rollback ran %d times while the manual one was in flight, want 1", n)
	}
	if st := m.Status(); st.Phase == "rolled_back" {
		t.Fatalf("status %+v: no rollback has finished, the window must not say rolled back", st)
	}
	close(release)
	if err := <-manual; err == nil {
		t.Fatal("the manual rollback must report its failure")
	}
	deadline := time.Now().Add(3 * time.Second)
	for m.Status().Pending && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	st := m.Status()
	if calls.Load() != 2 || st.Pending || st.Phase != "rolled_back" || st.Reason != ReasonLost {
		t.Fatalf("rollback ran %d times, status %+v; want the automatic rollback after the failed press, closed as rolled back", calls.Load(), st)
	}
}
