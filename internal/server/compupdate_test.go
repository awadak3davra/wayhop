package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/health"
)

// compTestServer is a server with the component updater's seams set: a fixed clock in UTC+3, no
// sleeping, an install and a rollback that only count, and a health reading tests can steer.
type compHarness struct {
	s         *Server
	now       time.Time
	installs  int
	rollbacks int
	commits   int
	restarts  int
	// bridgeAfter is whether the bridge runs after the install.
	bridgeAfter bool
	installErr  error
}

var compZoneMSK = time.FixedZone("UTC+3", 3*3600)

func newCompHarness(t *testing.T) *compHarness {
	t.Helper()
	s, _ := sharehandlers_server(t)
	s.cfg.DataDir = t.TempDir()
	s.applyStateDir = s.cfg.DataDir // the state lives beside apply-state.json; never the default /opt/etc/wayhop
	s.monitor = health.NewMonitor(nil, s.store, nil, true)
	h := &compHarness{s: s, bridgeAfter: true}
	// 04:30 at the router (UTC+3) is 01:30 UTC: inside the default window.
	h.now = time.Date(2026, 12, 4, 1, 30, 0, 0, time.UTC)
	s.compAuto.now = func() time.Time { return h.now }
	s.compAuto.zone = func() *time.Location { return compZoneMSK }
	s.compAuto.sleep = func(context.Context, time.Duration) error { return nil }
	s.compAuto.install = func(context.Context, string, string) error { h.installs++; return h.installErr }
	s.compAuto.running = func(string) compRunning {
		if h.installs == 0 || h.rollbacks > 0 {
			return compRunning{Bridge: true}
		}
		return compRunning{Bridge: h.bridgeAfter}
	}
	s.compAuto.restart = func(string) { h.restarts++ }
	s.compAuto.rollback = func(string) (bool, error) { h.rollbacks++; return true, nil }
	s.compAuto.commit = func(string) { h.commits++ }
	s.compAuto.self = func(context.Context, string) (bool, string) { return false, "test: no self install" }
	s.compAuto.check = func(_ context.Context, id string) (compState, error) {
		if id == tgBridgeEngineID {
			return compState{Current: "v2.5.8", Latest: "v2.5.9", Available: true}, nil
		}
		return compState{Current: "1.0.0", Latest: "1.0.0"}, nil
	}
	s.compAuto.pending = func() (bool, string, string, bool) { return false, "", "", true }
	return h
}

func (h *compHarness) events(kind string) []health.Event {
	var out []health.Event
	for _, e := range h.s.monitor.Events(0) {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

func TestCompWindow(t *testing.T) {
	cases := []struct {
		window string
		hh, mm int // router time
		want   bool
	}{
		{"04:00-05:00", 4, 0, true},
		{"04:00-05:00", 4, 59, true},
		{"04:00-05:00", 5, 0, false},
		{"04:00-05:00", 3, 59, false},
		{"23:00-01:00", 23, 30, true},
		{"23:00-01:00", 0, 30, true},
		{"23:00-01:00", 1, 0, false},
		{"bad", 4, 30, false},
		{"04:00-04:00", 4, 0, false},
	}
	for _, c := range cases {
		// The router's clock, given in UTC as Go on a router sees it.
		now := time.Date(2026, 12, 4, c.hh, c.mm, 0, 0, compZoneMSK).UTC()
		if got := inWindow(c.window, now, compZoneMSK); got != c.want {
			t.Errorf("inWindow(%q, %02d:%02d) = %v, want %v", c.window, c.hh, c.mm, got, c.want)
		}
	}
	// 04:30 UTC is 07:30 at the router: outside, although UTC says inside.
	if inWindow("04:00-05:00", time.Date(2026, 12, 4, 4, 30, 0, 0, time.UTC), compZoneMSK) {
		t.Error("the window was read in UTC, not in the router's zone")
	}
}

// A router whose line was down when the daily check came heard of no update for a day.
func TestAFailedDailyCheckIsAskedAgainSooner(t *testing.T) {
	h := newCompHarness(t)
	asked, down := 0, true
	h.s.compAuto.check = func(_ context.Context, id string) (compState, error) {
		if id == "sing-box" {
			asked++
		}
		if down {
			return compState{}, errors.New("no route")
		}
		return compState{Current: "1", Latest: "2", Available: true}, nil
	}
	start := h.now
	at := func(after time.Duration, want int) {
		t.Helper()
		h.now = start.Add(after)
		h.s.compStep(context.Background())
		if asked != want {
			t.Fatalf("%v after the start: asked %d times, want %d", after, asked, want)
		}
	}
	at(0, 1)
	at(59*time.Minute, 1)
	at(time.Hour, 2)
	at(2*time.Hour, 2) // the wait doubles
	at(3*time.Hour, 3)
	at(7*time.Hour, 4)
	at(15*time.Hour, 5)
	at(31*time.Hour, 6)
	at(54*time.Hour, 6) // and stays at a day
	at(55*time.Hour, 7)
	at(78*time.Hour, 7)
	down = false
	at(79*time.Hour, 8)
	if st := h.s.compGet("sing-box"); !st.Available || st.CheckErr != "" || st.Fails != 0 {
		t.Fatalf("after a good check: %+v", st)
	}
	at(80*time.Hour, 8) // a good one stands for a day
	at(103*time.Hour, 9)
}

// An install waits outside the window and runs inside it.
func TestCompStepInstallsOnlyInWindow(t *testing.T) {
	h := newCompHarness(t)
	h.now = time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC) // 12:00 at the router
	h.s.compStep(context.Background())
	if h.installs != 0 {
		t.Fatalf("installed outside the window (%d)", h.installs)
	}
	if st := h.s.compGet(tgBridgeEngineID); !st.Available || st.Latest != "v2.5.9" {
		t.Fatalf("the check did not record the update: %+v", st)
	}
	if ev := h.events("component_update"); len(ev) != 1 || ev[0].From != compAvailable || ev[0].To != "v2.5.8 → v2.5.9" {
		t.Fatalf("available events %+v", ev)
	}
	h.now = time.Date(2026, 12, 5, 1, 30, 0, 0, time.UTC) // 04:30 at the router, a day later
	h.s.compStep(context.Background())
	if h.installs != 1 || h.commits != 1 {
		t.Fatalf("installs %d commits %d, want 1 and 1", h.installs, h.commits)
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Outcome != compInstalled || st.Available || st.Current != "v2.5.9" {
		t.Fatalf("outcome %+v", st)
	}
	// sing-box is checked but never installed by itself.
	h.s.compAuto.check = func(context.Context, string) (compState, error) {
		return compState{Current: "1.12.17", Latest: "1.12.18", Available: true}, nil
	}
	h.now = h.now.Add(24 * time.Hour)
	before := h.installs
	h.s.compStep(context.Background())
	if st := h.s.compGet("sing-box"); !st.Available {
		t.Fatal("sing-box update not recorded")
	}
	if h.installs != before+1 { // the bridge's newer "1.12.18"; amneziawg-go is off by default
		t.Fatalf("installs %d, want %d (the bridge only)", h.installs, before+1)
	}
	if st := h.s.compGet("sing-box"); st.Outcome != "" {
		t.Fatalf("sing-box got an automatic outcome: %+v", st)
	}
}

// Never while a Safe Test or an Apply runs: held with the reason, told once, then installed when free.
func TestCompHoldDuringSafeTestAndApply(t *testing.T) {
	h := newCompHarness(t)
	h.s.compRunCheck(context.Background(), tgBridgeEngineID)

	h.s.stateLocked().Live = &appliedRevision{Rev: "rev-test"}
	h.s.compAutoStep(context.Background())
	h.s.compAutoStep(context.Background())
	if h.installs != 0 {
		t.Fatal("installed during a Safe Test")
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Outcome != compHeld || st.Reason != compHoldTest {
		t.Fatalf("outcome %+v", st)
	}
	held := 0
	for _, e := range h.events("component_update") {
		if e.From == compHeld {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("held told %d times, want once", held)
	}
	h.s.stateLocked().Live = nil

	h.s.applyInProgress.Store(true)
	h.s.compAutoStep(context.Background())
	if h.installs != 0 {
		t.Fatal("installed during an Apply")
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Reason != compHoldApply {
		t.Fatalf("reason %q", st.Reason)
	}
	h.s.applyInProgress.Store(false)

	h.s.compAutoStep(context.Background())
	if h.installs != 1 {
		t.Fatalf("installs %d after the Apply ended, want 1", h.installs)
	}
}

// A failed health check puts the previous build back, and that version is not tried again.
func TestCompRollbackOnFailedHealthCheck(t *testing.T) {
	h := newCompHarness(t)
	h.bridgeAfter = false
	h.s.compRunCheck(context.Background(), tgBridgeEngineID)
	h.s.compAutoStep(context.Background())
	if h.installs != 1 || h.rollbacks != 1 || h.commits != 0 {
		t.Fatalf("installs %d rollbacks %d commits %d", h.installs, h.rollbacks, h.commits)
	}
	if h.restarts != 2 {
		t.Fatalf("restarts %d, want 2 (onto the new build, then back)", h.restarts)
	}
	st := h.s.compGet(tgBridgeEngineID)
	if st.Outcome != compRolledBack || !strings.Contains(st.Reason, "the Telegram bridge") || !st.Available {
		t.Fatalf("outcome %+v", st)
	}
	var rolled []health.Event
	for _, e := range h.events("component_update") {
		if e.From == compRolledBack {
			rolled = append(rolled, e)
		}
	}
	if len(rolled) != 1 || rolled[0].ID != "comp:"+tgBridgeEngineID {
		t.Fatalf("rolled back events %+v", rolled)
	}
	h.now = h.now.Add(30 * time.Minute)
	h.s.compAutoStep(context.Background())
	if h.installs != 1 {
		t.Fatal("a rolled-back version was installed again")
	}
	// The state file holds the outcome, so a restart does not retry it either.
	b, err := os.ReadFile(h.s.compStatePath())
	if err != nil || !strings.Contains(string(b), compRolledBack) {
		t.Fatalf("state file: %v %s", err, b)
	}
}

// A failed download is held with the reason and not retried at every tick.
func TestCompInstallFailureNotRetriedEveryTick(t *testing.T) {
	h := newCompHarness(t)
	h.installErr = errors.New("no space left")
	h.s.compRunCheck(context.Background(), tgBridgeEngineID)
	h.s.compAutoStep(context.Background())
	h.now = h.now.Add(5 * time.Minute)
	h.s.compAutoStep(context.Background())
	if h.installs != 1 {
		t.Fatalf("installs %d, want 1", h.installs)
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Outcome != compHeld || !strings.Contains(st.Reason, "no space left") {
		t.Fatalf("outcome %+v", st)
	}
}

// The state file is written only when what it says changes.
func TestCompStateWrittenOnlyOnChange(t *testing.T) {
	h := newCompHarness(t)
	p := h.s.compStatePath()
	h.s.compRunCheck(context.Background(), "sing-box")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, time.Unix(1, 0), time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	h.s.compRunCheck(context.Background(), "sing-box")
	if fi2, _ := os.Stat(p); fi2.ModTime().Unix() != 1 {
		t.Fatalf("an unchanged check rewrote the state file (%v → %v)", fi.ModTime(), fi2.ModTime())
	}
}

// Saved changes that wait unapplied for a day are told once per saved revision.
func TestPendingChangesReminderOnce(t *testing.T) {
	h := newCompHarness(t)
	pending, applied, saved := true, "rev-a", "rev-b"
	h.s.compAuto.pending = func() (bool, string, string, bool) { return pending, applied, saved, true }
	start := h.now
	told := func() int { return len(h.events("pending_changes")) }

	h.s.compPendingStep()
	h.now = start.Add(23 * time.Hour)
	h.s.compPendingStep()
	if told() != 0 {
		t.Fatal("told before a day")
	}
	h.now = start.Add(25 * time.Hour)
	h.s.compPendingStep()
	h.now = start.Add(26 * time.Hour)
	h.s.compPendingStep()
	h.now = start.Add(60 * time.Hour)
	h.s.compPendingStep()
	if told() != 1 {
		t.Fatalf("told %d times for one revision, want once", told())
	}
	if ev := h.events("pending_changes"); ev[0].To != "25 h" || ev[0].ID != "pending:rev-b" {
		t.Fatalf("event %+v", ev[0])
	}
	// Another edit, still unapplied: a new revision is told again, a day after the last one.
	saved = "rev-c"
	h.now = start.Add(61 * time.Hour)
	h.s.compPendingStep()
	if told() != 2 {
		t.Fatalf("told %d, want 2 after a new revision", told())
	}
	// Applied: the wait ends; the next one counts from zero.
	pending, applied = false, "rev-c"
	h.s.compPendingStep()
	pending, saved = true, "rev-d"
	h.now = start.Add(70 * time.Hour)
	h.s.compPendingStep()
	h.now = start.Add(80 * time.Hour)
	h.s.compPendingStep()
	if told() != 2 {
		t.Fatalf("told %d, want 2: the new wait is only 10 h old", told())
	}
}

// An automatic source update commits a new revision while the user's edits wait; the one-day count
// carries over instead of starting again (review finding: Antifilter twice a day kept it from firing).
func TestPendingWatch_RebaseKeepsTheWait(t *testing.T) {
	var pw pendingWatch
	t0 := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	pw.step(t0, true, "a1", "s1")
	pw.rebase("a1", "a2") // feed swap at +12 h
	if fire, _ := pw.step(t0.Add(12*time.Hour), true, "a2", "s2"); fire {
		t.Fatal("fired before a day")
	}
	pw.rebase("a2", "a3")
	if fire, waited := pw.step(t0.Add(25*time.Hour), true, "a3", "s3"); !fire || waited < 24*time.Hour {
		t.Fatalf("after a day with two feed swaps: fire=%v waited=%v", fire, waited)
	}
	// A real Apply (no rebase) still starts a new wait.
	if fire, waited := pw.step(t0.Add(26*time.Hour), true, "a4", "s4"); fire || waited != 0 {
		t.Fatalf("an Apply must start a new wait: fire=%v waited=%v", fire, waited)
	}
}

// An Apply or a Safe Test that started after compBusy() looked is still seen: the install holds
// applyMu for its whole run, so with the lock taken nothing is downloaded or restarted, and the
// attempt does not use up the day.
func TestCompInstallWaitsForApplyLock(t *testing.T) {
	h := newCompHarness(t)
	h.s.compRunCheck(context.Background(), tgBridgeEngineID)
	h.now = time.Date(2026, 12, 5, 1, 30, 0, 0, time.UTC) // inside the window
	h.s.applyMu.Lock()
	h.s.compAutoStep(context.Background())
	h.s.applyMu.Unlock()
	if h.installs != 0 {
		t.Fatal("installed while an Apply held the lock")
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Outcome != compHeld || st.Reason != compHoldApply {
		t.Fatalf("outcome %+v", st)
	}
	h.s.compAutoStep(context.Background())
	if h.installs != 1 {
		t.Fatalf("installs %d once the lock was free, want 1", h.installs)
	}
}

// The state moved beside apply-state.json (flash): an earlier build's file in DataDir is read once.
func TestCompStateLegacyRead(t *testing.T) {
	h := newCompHarness(t)
	legacyDir := t.TempDir()
	h.s.cfg.DataDir = legacyDir
	if err := os.WriteFile(filepath.Join(legacyDir, compStateFile), []byte(`{"components":{"tg-ws-proxy":{"outcome":"rolled_back","version":"v2.5.9"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if st := h.s.compGet(tgBridgeEngineID); st.Outcome != compRolledBack || st.Version != "v2.5.9" {
		t.Fatalf("legacy state not read: %+v", st)
	}
	if filepath.Dir(h.s.compStatePath()) == legacyDir {
		t.Fatal("the state still goes to DataDir")
	}
}
