// Package failsafe implements the "Apply (until reboot) vs Apply & Save" safety
// net. After a non-committed Apply it watches connectivity; if the router loses
// internet it auto-rolls-back the previous config, and if internet stays down it
// can auto-reboot (guarded). The decision logic lives in tick() so it can be
// unit-tested without real time, network or reboots.
package failsafe

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Action is what the run loop should do after a tick.
type Action int

const (
	ActNone     Action = iota
	ActRollback        // restore the previous config + reload
	ActReboot          // last resort: reboot the router
	ActDone            // stop watching (kept live, or recovered)
)

// Durations controls the state machine timings.
type Durations struct {
	Grace         time.Duration // wait after apply before first check
	Interval      time.Duration // between connectivity checks
	RollbackAfter time.Duration // bad-for this long -> rollback
	RebootAfter   time.Duration // bad-for this long -> reboot
	// KeepWindow is how long a Test runs before it must be confirmed. When it ends without Keep the
	// window rolls back, healthy or not (Junos "commit confirmed"): an unattended change must not stay
	// live until the next reboot (review cycle 2, B-A7; decided 04.12).
	KeepWindow time.Duration
}

// Why a window rolled back (Status.Reason).
const (
	ReasonTimeout = "timeout"           // the keep window ended without Keep
	ReasonLost    = "lost_connectivity" // connectivity stayed down past RollbackAfter
	ReasonManual  = "manual"            // Roll back was pressed
)

// MaxWindowFactor bounds Extend: the time left can never exceed this many keep windows, so repeated
// presses cannot turn a Test into a permanent unsaved configuration.
const MaxWindowFactor = 3

// DefaultDurations are sensible production defaults.
func DefaultDurations() Durations {
	return Durations{
		Grace:         20 * time.Second,
		Interval:      15 * time.Second,
		RollbackAfter: 45 * time.Second,
		RebootAfter:   5 * time.Minute,
		KeepWindow:    3 * time.Minute,
	}
}

// Status is the JSON-facing fail-safe state.
type Status struct {
	Pending     bool   `json:"pending"`
	Phase       string `json:"phase"` // idle|armed|degraded|rolled_back|rollback_failed|committed|live_unsaved|reboot
	SecondsLeft int    `json:"seconds_left"`
	LastCheckOk bool   `json:"last_check_ok"`
	LastCheckAt int64  `json:"last_check_at"`
	LastError   string `json:"last_error,omitempty"` // why a rollback failed, if it did
	// Reason says why the window rolled back (Reason* constants); empty while nothing rolled back.
	Reason string `json:"reason,omitempty"`
	// ArmedAt (unix ms) identifies the window, so the panel can announce its outcome once.
	ArmedAt int64 `json:"armed_at,omitempty"`
	// WindowSeconds is one keep window, the step Extend adds.
	WindowSeconds int `json:"window_seconds,omitempty"`
	// Extendable says Extend would succeed now: a pending window that has not begun to roll back.
	Extendable bool `json:"extendable"`
}

// ErrSuperseded is what a rollback reports when a newer Apply, Keep or Disarm replaced its window
// before it could run. A rollback closure that skips for that reason returns it rather than nil: a
// skip is not a rollback, and RollbackNow must not report one.
var ErrSuperseded = errors.New("a newer Apply, Keep or routing switch replaced this fail-safe window before the rollback ran — nothing was rolled back")

// Manager runs at most one pending fail-safe window at a time.
type Manager struct {
	mu             sync.Mutex
	d              Durations
	pending        bool
	phase          string
	armedAt        int64 // unix ms
	deadline       int64
	bad            bool
	badSince       int64
	rolledBack     bool
	dispatched     bool  // rb() has been (or is being) invoked for this window — gates fire-once
	rollbackDone   bool  // the last dispatched rb() RETURNED NIL — distinguishes completed-success from IN-FLIGHT
	rollbackFailed bool  // the last dispatched rb() ERRORED — a manual retry must not report false success
	epoch          int64 // bumped on every Arm; identifies the current window so a superseded run() can't fire
	lastOk         bool
	lastAt         int64
	lastErr        string
	reason         string // why the window rolled back (Reason*)
	// blindSince is when the probe stopped answering at all (HealthUnknown) after the rollback ran,
	// 0 while it measures. See the Unknown branch of tickHealthLocked.
	blindSince int64

	rollback    func() error
	reboot      func()
	allowReboot bool
	cancel      context.CancelFunc // cancels the currently-armed run() goroutine
}

// New builds a Manager.
func New(d Durations) *Manager { return &Manager{d: d, phase: "idle"} }

// clockStart anchors the manager's clock. It keeps its monotonic reading, which time.Since uses.
var clockStart = time.Now()

// nowMS is the manager's clock, in milliseconds: the wall time this process started plus the
// monotonic time since. A window is a set of intervals (the keep window, how long connectivity has
// been bad), and measured on the wall clock they moved with it: NTP setting the time forward, which
// is how every router without a battery clock starts its day, ended a Test at once as timed out and
// brought the reboot of last resort to one check after the rollback; set backward, it stretched the
// window and held the lost-connectivity rollback off by the size of the step. The values still read
// as unix milliseconds for what shows them (Status.ArmedAt, LastCheckAt).
func nowMS() int64 { return clockStart.UnixMilli() + time.Since(clockStart).Milliseconds() }

// Arm starts a fail-safe window: check() reports connectivity, rollback()
// restores the previous config, reboot() reboots (only called if allowReboot).
// Re-arming supersedes any prior window so exactly one run() goroutine is ever
// live (a repeated un-saved Apply must not leak a goroutine that double-drives
// the state machine and could double-fire rollback/reboot).
//
// Returns the new window's EPOCH. A caller whose rollback/reboot closure takes a
// lock that serializes it against the next Apply (e.g. the server's applyMu) should
// capture this and skip the side effect when !IsCurrent(epoch): that closes the race
// where a prior window's run() already CLAIMED its rollback (passing claimRollback)
// just before this Arm, then fires it after the new config is live — clobbering it.
// Arm deliberately does NOT wait for an in-flight prior rollback: the production
// rollback holds applyMu while handleApply holds applyMu across this call, so waiting
// here would deadlock (see server/failsafe.go).
// Arm keeps the two-valued form. Callers whose probe can FAIL TO RUN should use ArmHealth: a bool
// cannot express that, and this manager's escalation ends in a reboot.
func (m *Manager) Arm(check func() bool, rollback func() error, reboot func(), allowReboot bool) int64 {
	return m.ArmHealth(func() Health {
		if check() {
			return HealthUp
		}
		return HealthDown
	}, rollback, reboot, allowReboot)
}

// ArmHealth arms the window with a probe that can say it has no answer.
func (m *Manager) ArmHealth(check func() Health, rollback func() error, reboot func(), allowReboot bool) int64 {
	now := nowMS()
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.cancel != nil {
		m.cancel() // stop the previous window's goroutine
	}
	m.cancel = cancel
	m.epoch++ // supersede any prior window
	myEpoch := m.epoch
	m.pending = true
	m.phase = "armed"
	m.rolledBack = false
	m.dispatched = false
	m.rollbackDone = false
	m.rollbackFailed = false
	m.bad = false
	m.badSince = 0
	m.lastErr = ""
	m.reason = ""
	m.blindSince = 0
	m.armedAt = now
	m.deadline = now + int64(m.d.KeepWindow/time.Millisecond)
	m.rollback = rollback // kept for RollbackNow() (read under the lock)
	m.reboot = reboot
	m.allowReboot = allowReboot
	m.mu.Unlock()
	// Pass the callbacks to run() so its loop uses local copies instead of reading
	// the shared m.rollback/m.reboot/m.allowReboot fields lock-free (which would
	// race a concurrent re-Arm writing them).
	go m.run(ctx, myEpoch, check, rollback, reboot, allowReboot)
	return myEpoch
}

// IsCurrent reports whether epoch is still the current (non-superseded) window. A
// rollback/reboot closure calls this AFTER taking the lock that serializes it against
// the next Apply, so the answer is authoritative: if a newer Apply has run, its Arm
// already bumped the epoch under m.mu, so a stale closure observes !IsCurrent and skips.
func (m *Manager) IsCurrent(epoch int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epoch == epoch
}

func (m *Manager) run(ctx context.Context, myEpoch int64, check func() Health, rollback func() error, reboot func(), allowReboot bool) {
	grace := time.NewTimer(m.d.Grace)
	select {
	case <-grace.C:
	case <-ctx.Done():
		grace.Stop()
		return
	}
	grace.Stop() // drain in case both channels are ready
	for {
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		pending := m.pending
		m.mu.Unlock()
		if !pending {
			return
		}
		// The keep window's end is decided without a probe: it rolls back whatever a check would say,
		// so waiting up to 8 s for a ping first would only delay the rollback past the countdown.
		// Both are for this window only. check() can take seconds and nothing interrupts it: a Test
		// armed meanwhile got the verdict about the configuration before it, a failed one marking the
		// new window degraded from before it was armed, so it rolled back a check early.
		act := m.expireFor(myEpoch, nowMS())
		if act == ActNone {
			h := check()
			act = m.tickHealthFor(myEpoch, nowMS(), h)
		}
		switch act {
		case ActRollback:
			// Fire at most once per window: skip if a manual RollbackNow already
			// claimed (and is running/ran) the rollback for this window, OR if a newer
			// Apply has superseded this window (epoch bumped) — a stale rollback would
			// clobber the freshly-applied config. The closure SHOULD also re-check
			// IsCurrent(myEpoch) under its own serializing lock for the residual where
			// this claim wins just before the supersede (see Arm / server/failsafe.go).
			if rollback != nil && m.claimRollback(myEpoch) {
				if err := rollback(); errors.Is(err, ErrSuperseded) {
					// The closure found its window replaced before the epoch said so: Keep records the
					// Test as committed under the caller's lock and calls Confirm after releasing it.
					// A skip is not a failed rollback (rollbackNow makes the same exception): marked
					// as one, the status showed rollback_failed until Confirm landed.
				} else if err != nil {
					m.markRollbackFailed(myEpoch, err)
				} else {
					m.markRollbackDone(myEpoch)
				}
			}
		case ActReboot:
			// Only the current window may reboot: a superseded window rebooting moments
			// after a fresh Apply would be a spurious reboot.
			if allowReboot && reboot != nil && m.claimReboot(myEpoch) {
				reboot()
			}
			return
		case ActDone:
			return
		}
		// The next check, or the keep window's end when that comes first.
		wait := m.d.Interval
		m.mu.Lock()
		if !m.rolledBack && !m.dispatched {
			if until := time.Duration(m.deadline-nowMS()) * time.Millisecond; until < wait {
				wait = until
			}
		}
		m.mu.Unlock()
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// expire rolls the window back when its keep window has ended without Keep: ActRollback once, then
// ActNone. A window already rolling back, or whose rollback failed, is left to the rules it is under.
func (m *Manager) expire(now int64) Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.expireLocked(now)
}

// expireFor is expire for the window epoch names: ActDone, touching nothing, once a newer window
// replaced it, so the run() of the old one ends.
func (m *Manager) expireFor(epoch, now int64) Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.epoch != epoch {
		return ActDone
	}
	return m.expireLocked(now)
}

func (m *Manager) expireLocked(now int64) Action {
	if !m.pending || now < m.deadline || m.rolledBack || m.rollbackFailed || m.dispatched {
		return ActNone
	}
	m.rolledBack = true
	m.phase = "rolled_back"
	m.reason = ReasonTimeout
	return ActRollback
}

// Extend pushes the end of the window identified by epoch out by one keep window (from now when the
// end has passed), up to MaxWindowFactor windows ahead. It is refused, touching nothing, when a newer
// window replaced that one (ErrSuperseded) or when there is nothing left to extend: the window closed,
// or its rollback has begun. Returns the seconds now left.
func (m *Manager) Extend(epoch int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.epoch != epoch {
		return 0, ErrSuperseded
	}
	if !m.extendableLocked() {
		return 0, ErrNotExtendable
	}
	now := nowMS()
	step := int64(m.d.KeepWindow / time.Millisecond)
	from := m.deadline
	if from < now {
		from = now
	}
	next := from + step
	if limit := now + int64(MaxWindowFactor)*step; next > limit {
		next = limit
	}
	if next > m.deadline {
		m.deadline = next
	}
	return int((m.deadline - now) / 1000), nil
}

// ErrNotExtendable is Extend's answer for a window that has closed or begun to roll back.
var ErrNotExtendable = errors.New("the test window has closed or is rolling back, so it cannot be extended")

func (m *Manager) extendableLocked() bool {
	return m.pending && !m.rolledBack && !m.rollbackFailed && !m.dispatched
}

// claimRollback atomically claims the right to invoke rb() for the fail-safe window
// identified by myEpoch. It returns true to exactly ONE caller and only while that
// window is still current; every later caller (a concurrent RollbackNow racing
// tick()'s auto path, or a second RollbackNow) and any SUPERSEDED window's run()
// gets false and must NOT call rb(). This makes the rollback fire at most once per
// window even though rb() is invoked unlocked. dispatched is reset on Arm(); the
// epoch check rejects a run() whose window a newer Arm already replaced.
func (m *Manager) claimRollback(myEpoch int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	// A dispatch that ended in failure may be claimed again: a manual Roll back that failed leaves
	// the Test partly on the router, and when connectivity then stays lost the automatic rollback is
	// due all the same. Refused, the window was relabelled "rolled back" with nothing run. The
	// closure is safe to run again (RollbackNow retries it too), and the automatic path asks at most
	// once more: its tick sets rolledBack before it asks.
	if m.epoch != myEpoch || (m.dispatched && !m.rollbackFailed) {
		return false
	}
	m.dispatched = true
	m.rollbackDone, m.rollbackFailed = false, false
	return true
}

// claimReboot reports whether the window identified by myEpoch may still reboot — i.e.
// it has not been superseded by a newer Apply. There is no fire-once flag because run()
// returns immediately after a reboot; the epoch check alone prevents a stale reboot.
func (m *Manager) claimReboot(myEpoch int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epoch == myEpoch
}

// markRollbackDone records that a dispatched rb() returned nil, so RollbackNow can tell a
// COMPLETED successful dispatch (finalize, nothing to redo) from one still IN FLIGHT (outcome
// unknown — must neither report success nor re-invoke the fire-once closure). Epoch-gated: a
// SUPERSEDED window's rb() also returns nil when its closure skips via IsCurrent, and marking
// the NEW window done would let a later RollbackNow finalize it as a success that never ran.
func (m *Manager) markRollbackDone(myEpoch int64) {
	m.mu.Lock()
	if m.epoch == myEpoch {
		m.rollbackDone = true
		if m.phase == "rollback_failed" { // a retry after a failed dispatch: the verdict is the retry's
			m.phase = "rolled_back"
		}
		m.lastErr = ""
	}
	m.mu.Unlock()
}

// markRollbackFailed records that the rollback could not restore the config, so
// Status reports the truth ("rollback_failed") instead of a false "rolled_back". Epoch-gated like
// markRollbackDone: a superseded window's closure reports ErrSuperseded, and marking the NEW window
// failed would show a rollback error for a configuration nobody tried to roll back.
func (m *Manager) markRollbackFailed(myEpoch int64, err error) {
	m.mu.Lock()
	if m.epoch != myEpoch {
		m.mu.Unlock()
		return
	}
	m.phase = "rollback_failed"
	m.rollbackFailed = true
	if err != nil {
		m.lastErr = err.Error()
	}
	m.mu.Unlock()
}

// tick advances the state machine. Pure w.r.t. its (now, ok) inputs so tests can
// drive it directly. It optimistically sets phase="rolled_back" when it triggers
// a rollback; run()/RollbackNow correct it to "rollback_failed" if the rollback
// actually errors.
// Health is what one connectivity observation established. Unknown is not a middle severity — it
// means nothing was established, which is a different thing from "bad" and must not escalate.
type Health int

const (
	HealthUnknown Health = iota // the probe could not run; nothing was learned
	HealthUp                    // measured reachable
	HealthDown                  // measured unreachable
)

// tick keeps the two-valued form for callers that genuinely have a yes/no.
func (m *Manager) tick(now int64, ok bool) Action {
	if ok {
		return m.tickHealth(now, HealthUp)
	}
	return m.tickHealth(now, HealthDown)
}

// tickHealth advances the window.
//
// The escalation — degrade, roll back, then REBOOT — must not be driven by a bool in which "the
// target did not answer" and "the probe never ran" are the same value: on a router with no ping
// binary on the init system's PATH, every Apply would then roll back and reboot a device whose
// connectivity was fine. An observation that established nothing must not move the machine toward
// rebooting the router: Unknown holds.
func (m *Manager) tickHealth(now int64, h Health) Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tickHealthLocked(now, h)
}

// tickHealthFor is tickHealth for the window epoch names: ActDone, touching nothing, once a newer
// window replaced it.
func (m *Manager) tickHealthFor(epoch, now int64, h Health) Action {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.epoch != epoch {
		return ActDone
	}
	return m.tickHealthLocked(now, h)
}

func (m *Manager) tickHealthLocked(now int64, h Health) Action {
	if !m.pending {
		return ActNone
	}
	prevAt := m.lastAt
	// The keep window ended without Keep: roll back whatever this observation says.
	if act := m.expireLocked(now); act != ActNone {
		m.lastAt = now
		if h != HealthUnknown {
			m.lastOk = h == HealthUp
		}
		return act
	}
	if h == HealthUnknown {
		// Hold. Do not confirm health (the keep window must not complete on no evidence), do not
		// begin or advance the bad timer. When already counting down, push badSince forward by the
		// blind interval so wall-clock time spent unable to measure cannot itself trigger a
		// rollback or a reboot.
		if m.bad && prevAt > 0 && now > prevAt {
			m.badSince += now - prevAt
			if m.badSince > now {
				m.badSince = now
			}
		}
		m.lastAt = now
		// After the rollback the phase is its verdict (rolled_back / rollback_failed), and the next
		// healthy tick closes the window without touching it. Relabelling it here closed windows as
		// "unverified": no rollback toast in the panel, a quiet "ended" in Telegram, and a failed
		// rollback hidden behind it. Mirrors the degraded branch below.
		if !m.rolledBack && !m.rollbackFailed {
			m.phase = "unverified"
		}
		// The rollback has run and the probe cannot say how the previous configuration fares.
		// Nothing more can follow from this window: it never reboots on no evidence, and it closes
		// as recovered only on a healthy check, which a router whose ping cannot run (the case
		// HealthUnknown exists for) never gives. Held open it stayed pending for good, with the
		// panel and the bot showing a window in progress and Roll back answering "done" to callers
		// that then skipped their own cleanup. It closes on its rollback verdict once it has been
		// blind for as long as a measured outage would have taken to move it: RollbackAfter with no
		// bad streak running, RebootAfter with one. A single check that could not run (a ping cut
		// short while the core restarts) closes nothing.
		if m.rolledBack && m.rollbackDone {
			if m.blindSince == 0 {
				m.blindSince = now
			}
			limit := m.d.RollbackAfter
			if m.bad {
				limit = m.d.RebootAfter
			}
			if now-m.blindSince >= int64(limit/time.Millisecond) {
				m.pending = false
				return ActDone
			}
		}
		return ActNone
	}
	m.blindSince = 0
	ok := h == HealthUp
	m.lastOk, m.lastAt = ok, now

	if ok {
		m.bad = false
		m.badSince = 0
		if m.rolledBack {
			m.pending = false // internet recovered after rollback
			return ActDone
		}
		// Past the keep window only a failed or running manual Roll back is left (expireLocked rolls
		// back everything else). A failed one leaves rolledBack false but its verdict in phase: the Test
		// is still partly on the router, so neither "armed" nor "live_unsaved" is true, and the window
		// closes on the failure it already reports. A running one finishes the window itself.
		if now >= m.deadline {
			if m.rollbackFailed {
				m.pending = false
				return ActDone
			}
			return ActNone
		}
		if !m.rollbackFailed {
			m.phase = "armed"
		}
		return ActNone
	}

	// connectivity is bad
	if !m.bad {
		m.bad = true
		m.badSince = now
	}
	badFor := now - m.badSince
	// Reboot is the LAST resort, and only after the rollback has been attempted. Testing the
	// reboot threshold first would let a single delayed tick that arrives past BOTH deadlines
	// — a hung probe, a suspended process, a clock jump — skip the rollback entirely and go
	// straight to rebooting the router. The escalation's whole value is its order: try the previous
	// configuration, and only reboot if that did not help. Gating on rolledBack costs one extra
	// interval in that rare case and cannot deadlock: the rollback branch below marks rolledBack
	// before the caller runs it, so the next tick is free to reboot whether or not it succeeded.
	if badFor >= int64(m.d.RebootAfter/time.Millisecond) && m.rolledBack {
		m.pending = false
		// "reboot" is announced as one (a critical Telegram alert, the panel's escalation toast), so it
		// is only the phase when run() will actually reboot — the same condition it checks. With
		// auto-reboot off, the default, the window closes on its rollback verdict instead, which also
		// keeps a rollback_failed visible rather than overwriting it with a reboot that never happens.
		if m.allowReboot && m.reboot != nil {
			m.phase = "reboot"
		}
		return ActReboot
	}
	if !m.rolledBack && badFor >= int64(m.d.RollbackAfter/time.Millisecond) {
		if m.dispatched && !m.rollbackDone && !m.rollbackFailed {
			// A Roll back pressed by hand is running, and its outcome decides: done, it closes the
			// window; failed, the next bad check comes back here and asks for the automatic one.
			// Asked for now it is refused (one rollback at a time) with rolledBack already set, so
			// when the manual one then failed nothing asked again: the Test stayed partly on the
			// router with connectivity lost, and the window closed on rollback_failed.
			if !m.rollbackFailed {
				m.phase = "degraded"
			}
			return ActNone
		}
		m.rolledBack = true
		m.phase = "rolled_back"
		m.reason = ReasonLost
		return ActRollback
	}
	if !m.rolledBack && !m.rollbackFailed {
		m.phase = "degraded"
	}
	return ActNone
}

// Confirm commits the live config (user said it works); cancels the window.
func (m *Manager) Confirm() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending = false
	m.phase = "committed"
	// Kept: nothing rolled back, whatever a rollback that lost the race to this Keep had written.
	m.reason, m.lastErr = "", ""
	// Bump the epoch to SUPERSEDE this window (exactly as Arm does). A rollback that run()/
	// claimRollback already DISPATCHED and that is now blocked acquiring applyMu will, once it
	// proceeds, observe !IsCurrent(myEpoch) and skip — otherwise it fires a SPURIOUS rollback
	// AFTER a successful confirm, leaving the live datapath on the OLD config while the committed
	// .good baseline is the NEW one (a torn reboot baseline). cancel(ctx) alone cannot stop a
	// rollback goroutine already past its ctx check and parked inside applyMu.Lock(); the epoch
	// gate is the only thing that catches it. This also disarms the reboot closure's IsCurrent check.
	m.epoch++
	if m.cancel != nil {
		m.cancel()
	}
}

// Disarm closes the window without a verdict: neither the tested configuration nor the previous one
// is declared good, and no rollback or reboot may follow. It is for a caller that has taken the
// router out of the window's hands altogether (WayHop's routing turned off), where a rollback would
// put back exactly what the operator just removed. Like Confirm it bumps the epoch, so a rollback
// already dispatched and parked on the caller's lock sees !IsCurrent and skips. Reports whether a
// window was pending.
func (m *Manager) Disarm() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	was := m.pending
	m.pending = false
	m.phase = "idle"
	m.epoch++
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	return was
}

// MarkRolledBack records that the caller rolled the window's configuration back itself: a failed Apply
// whose rollback restored the committed configuration while this window's own rollback was
// outstanding. A window left holding on rollback_failed would close later announcing a failed rollback
// (Telegram's loud "closed, but the rollback failed", the panel's error) for a router that runs the
// committed configuration, or reboot it. Like Confirm it bumps the epoch, so a rollback already
// dispatched and parked on the caller's lock skips. Only a pending window, or a closed one whose verdict
// is still the failed rollback, is touched.
func (m *Manager) MarkRolledBack() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pending && m.phase != "rollback_failed" {
		return
	}
	m.pending = false
	m.phase = "rolled_back"
	m.rolledBack, m.rollbackDone, m.rollbackFailed = true, true, false
	m.lastErr = ""
	m.epoch++
	if m.cancel != nil {
		m.cancel()
	}
}

// RollbackNow performs an immediate manual rollback. It only commits the "rolled_back" success state
// (and disarms the reboot fallback) on a GENUINE success:
//   - no prior dispatch: claim it and invoke rb().
//   - a prior dispatch that SUCCEEDED (returned nil): nothing to redo — finalize and return nil.
//   - a prior dispatch that FAILED: re-invoke the (idempotent) rb() to actually restore the config.
//   - a prior dispatch still IN FLIGHT (claimed, rb() not yet returned): its outcome is unknown, so
//     neither success can be reported NOR rb() re-invoked (fire-once). Refuse without touching the
//     window — pending stays true and ctx stays live, so if that in-flight rollback then fails the
//     reboot fallback still escalates. Treating in-flight as success was the residual bug: the multi-
//     second production rollback left a window where a manual click finalized+cancelled on top of a
//     dispatch that subsequently FAILED, reporting success and disarming the reboot last resort.
//
// Do NOT report false success or cancel the still-armed reboot fallback while the config is broken:
// setting phase="rolled_back" and returning nil after the auto path's rollback has errored would
// disarm the reboot last resort over a live-broken config.
func (m *Manager) RollbackNow() error { return m.rollbackNow(0, false) }

// Epoch is the current window's epoch, for RollbackNowAt. Read it under the lock that serializes the
// next Apply's Arm (the server's applyMu), together with what tells the caller which window it is.
func (m *Manager) Epoch() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.epoch
}

// RollbackNowAt is RollbackNow for the window epoch names: ErrSuperseded, touching nothing, when a
// newer Apply has armed its own window since. A Roll back the caller checked against one test Apply
// must not claim the next one's rollback: the closure RollbackNow runs is the current window's, so a
// Test armed between the caller's check and this call was rolled back in its place, untested.
func (m *Manager) RollbackNowAt(epoch int64) error { return m.rollbackNow(epoch, true) }

func (m *Manager) rollbackNow(epoch int64, only bool) error {
	m.mu.Lock()
	if only && m.epoch != epoch {
		m.mu.Unlock()
		return ErrSuperseded
	}
	rb := m.rollback
	if m.dispatched && !m.rollbackDone && !m.rollbackFailed {
		m.mu.Unlock()
		return errors.New("a rollback is already in progress — retry once it finishes (status will show rolled_back or rollback_failed)")
	}
	// A prior dispatch that COMPLETED without failing is a success (tick set phase/rolledBack);
	// nothing left to do but finalize. Anything else — no dispatch yet, or a FAILED prior
	// dispatch — runs rb() below.
	priorSucceeded := m.rollbackDone && !m.rollbackFailed
	m.dispatched = true // claim the fire-once dispatch (already true after an auto/failed dispatch)
	if !priorSucceeded {
		m.reason = ReasonManual
		// This call's rb() is now the one in flight. A retry after a failed dispatch left rollbackFailed
		// set, so a second press during it (two owners, a double tap in Telegram) passed the in-flight
		// check above and ran the rollback again: over the configuration the first one had just restored,
		// with a second webhook, and when that redundant run failed a false "FAILED" and rollback_failed
		// on a closed window. The outcome below sets one of the two again, so a retry after this one
		// fails still runs.
		m.rollbackDone, m.rollbackFailed = false, false
	}
	// The window this call claimed. rb() runs unlocked and the production closure waits for applyMu,
	// which a Test Apply holds while it arms its OWN window (or Keep/Disarm close this one); every
	// write below is only for this window.
	ep := m.epoch
	if priorSucceeded {
		m.pending = false
		m.phase = "rolled_back"
		m.rolledBack = true
		if m.cancel != nil {
			m.cancel()
		}
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	var rbErr error
	if rb != nil {
		rbErr = rb()
	}
	m.mu.Lock()
	// A closure can also find its window replaced before the epoch says so: Keep records the Test as
	// committed under the caller's lock and calls Confirm after releasing it. Marking that skip as a
	// failed rollback flashed rollback_failed (a loud alert) before Confirm's verdict.
	if m.epoch != ep || errors.Is(rbErr, ErrSuperseded) {
		// Superseded while rb() ran or waited. Running the success tail here would, on a closure that
		// skipped, close the NEW window and cancel its run() (no auto-rollback, no reboot for an
		// untested configuration) and report "rolled back"; after a Keep it would overwrite
		// "committed". The window that replaced this one owns the state now: touch nothing. What rb() reported
		// stands — ErrSuperseded when it skipped, nil only if it ran before the window was replaced.
		m.mu.Unlock()
		return rbErr
	}
	if rbErr != nil {
		m.mu.Unlock()
		// Leave the window ARMED (pending untouched, ctx not cancelled) so the reboot fallback
		// can still escalate, and surface the real error rather than a false success.
		m.markRollbackFailed(ep, rbErr)
		return rbErr
	}
	// Genuine success: commit the rolled-back state, clear the prior error, and stop the window.
	m.pending = false
	m.phase = "rolled_back"
	m.rolledBack = true
	m.rollbackDone = true
	m.rollbackFailed = false
	m.lastErr = ""
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
	return nil
}

// Status returns the current fail-safe state.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := Status{Pending: m.pending, Phase: m.phase, LastCheckOk: m.lastOk, LastCheckAt: m.lastAt, LastError: m.lastErr,
		Reason: m.reason, ArmedAt: m.armedAt, WindowSeconds: int(m.d.KeepWindow / time.Second), Extendable: m.extendableLocked()}
	if m.pending && !m.rolledBack {
		if left := (m.deadline - nowMS()) / 1000; left > 0 {
			s.SecondsLeft = int(left)
		}
	}
	return s
}
