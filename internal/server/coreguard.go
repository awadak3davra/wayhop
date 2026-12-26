package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// coreguard.go keeps the router working when the committed configuration hands traffic or DNS to a
// sing-box core that cannot run.
//
// Seen on OpenWrt: sing-box removed from the Components page. The removal stops the core and deletes
// the binary and re-applies nothing, so the applied plan kept letting the core-only lists' destinations
// through to the core (pbr CoreZones) and nothing took them: GitHub was in such a list, and the LAN
// and WayHop's own update check were refused within milliseconds.
//
// The guard judges "the committed plan needs the core, and the core cannot run": the binary is gone, or
// the core has stayed down for coreGuardGrace while the watchdog kept restarting it. It then derives
// the core-free form of the COMMITTED configuration (corefreeform.go), compiles it with the same
// predicate, capture and materialize an Apply uses, and executes it over the committed plane. While it
// stands in, the record's baselines name it (applystate.go committedRunningLocked), so the reconcile
// loop, the kill switch backstop, the resolver and the next Apply follow what is really installed. The
// committed revision itself is never changed: the guard lifts by putting it back (rollbackTo) once the
// core can run again.
//
// It does nothing in the demo, while routing is switched off, during an Apply, while a Test is live or
// its fail-safe window armed, or while a rollback is outstanding. Its state is in memory only: after a
// restart the same condition is judged again.

// coreGuardGrace is how long a desired core may stay down before the guard moves traffic off it. The
// watchdog restarts a dead core after a backoff of 1 s doubling to 60 s (equal jitter): in 3 minutes it
// makes 7-8 attempts, so a crash that one restart cures (seconds), or a short crash loop, never trips
// it, while a core that cannot start at all stops blocking the core-only lists after 3 minutes.
const coreGuardGrace = 3 * time.Minute

// coreGuardInterval is the guard's cadence; the Components removal kicks it at once.
const coreGuardInterval = 15 * time.Second

// coreGuardRetry is how long a refused or failed engage waits before the next attempt (the condition is
// unchanged, so retrying every tick would only repeat the same work and the same log line).
var coreGuardRetry = 5 * time.Minute

// coreGuardLiftFirst / coreGuardLiftMax bound the lift attempts for a core that was down: the guard
// stopped it, so only starting it tells whether it runs now. The wait doubles per failed attempt.
var (
	coreGuardLiftFirst = 10 * time.Minute
	coreGuardLiftMax   = time.Hour
)

// Why the guard is engaged.
const (
	coreGuardAbsent = "absent" // the sing-box binary is not installed
	coreGuardDown   = "down"   // the core did not stay up for coreGuardGrace
)

// coreGuardRecord is the guard engaged: the core-free form standing in for one committed revision.
// Published values are immutable.
type coreGuardRecord struct {
	// Committed is the committed revision the form stands in for, matched by Rev and At
	// (sameRevision): the record may replace it with a copy of the same Apply.
	Committed *appliedRevision
	// Form is the core-free form as installed: Desired is the committed revision's (so the review
	// shows no change nobody made), the materialization is the form's.
	Form    *appliedRevision
	Reason  string
	Since   time.Time
	Moved   []string
	Message string
}

// coreGuardForm is a built, not yet executed core-free form.
type coreGuardForm struct {
	Rev   *appliedRevision
	Moved []string
}

// coreObservation is what the guard reads about the core.
type coreObservation struct {
	Present bool          // the configured binary exists and is executable
	Desired bool          // WayHop wants it running
	Alive   bool          // it is running
	DownFor time.Duration // how long the watchdog has seen it down while desired
}

// coreGuardRuntime is the guard's own bookkeeping, apart from the record.
type coreGuardRuntime struct {
	mu        sync.Mutex
	kick      chan struct{}
	nextTry   time.Time // earliest next engage after a refusal or failure
	lastErr   string    // why the last engage or lift did not happen, "" = none
	lastAlert string    // the last refusal alerted, so one cause alerts once
	lifts     int       // failed lift attempts in a row
	nextLift  time.Time // earliest next lift of a guard engaged for a core that was down
	// downEngages counts engagements for a down core whose lift started it but which went down again:
	// each one doubles the wait before the next lift, so a core that starts and dies minutes later
	// does not swing the router between the two forms (and alert) every quarter of an hour. Reset once
	// the core has stayed up for coreGuardLiftMax after a lift.
	downEngages int
	liftedAt    time.Time
	// corelessFor is the committed revision a failed move left running without its core
	// (coreGuardUndoFailedMove); once the binary is back the guard converges it with the core. It
	// counts only while it is still the committed revision (sameRevision).
	corelessFor *appliedRevision
}

// liftWait is the wait before lift attempt n (0-based), doubling from coreGuardLiftFirst up to
// coreGuardLiftMax.
func liftWait(n int) time.Duration {
	wait := coreGuardLiftFirst << min(max(n, 0), 6)
	if wait > coreGuardLiftMax || wait <= 0 {
		wait = coreGuardLiftMax
	}
	return wait
}

func (r *coreGuardRuntime) kickChan() chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.kick == nil {
		r.kick = make(chan struct{}, 1)
	}
	return r.kick
}

// kickCoreGuard asks the guard to judge now (the Components removal, after the binary is gone).
func (s *Server) kickCoreGuard() {
	select {
	case s.coreGuard.kickChan() <- struct{}{}:
	default:
	}
}

// coreGuardLoop runs the guard until ctx ends.
func (s *Server) coreGuardLoop(ctx context.Context) {
	kick := s.coreGuard.kickChan()
	t := time.NewTicker(coreGuardInterval)
	defer t.Stop()
	for {
		s.coreGuardTick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

// observeCore reads the core's state for the guard.
func (s *Server) observeCore() coreObservation {
	if s.coreGuardObserveOf != nil {
		return s.coreGuardObserveOf()
	}
	var o coreObservation
	if s.singbox != nil {
		o.Present = s.singbox.Available()
		o.Desired = s.singbox.Desired()
		o.Alive = s.singbox.Alive()
	}
	if s.watchdog != nil {
		o.DownFor = s.watchdog.DownFor(time.Now())
	}
	return o
}

// coreGuardReason is why the core cannot run, "" when it can (or may still recover by itself).
func coreGuardReason(o coreObservation) string {
	switch {
	case !o.Present:
		return coreGuardAbsent
	case o.Desired && !o.Alive && o.DownFor >= coreGuardGrace:
		return coreGuardDown
	}
	return ""
}

// coreGuardRecordNow is the engaged guard for the current committed revision, nil when there is none.
func (s *Server) coreGuardRecordNow() *coreGuardRecord {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	g := s.applyState.guard
	// By Rev and At, not by pointer: the record replaces its committed revision with a copy that is the
	// same Apply (the engine check's build stamp), and that must not drop the guard.
	if g == nil || !sameRevision(g.Committed, rec.Committed) {
		return nil
	}
	return g
}

func (s *Server) publishCoreGuard(g *coreGuardRecord) {
	// The supervised baseline changed: the loops serving from it resync now, as after an Apply.
	defer s.kickNativeResolver()
	defer s.kickFakeIP()
	defer s.kickUnderlay()
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	s.applyState.guard = g
	s.syncGuardFormLiveLocked()
	s.guardBypass.Store(nil) // set again by an engage whose form refuses every name (setGuardBypass)
}

// coreGuardApplies reports a committed revision the guard can stand in for: a recorded, non-demo
// materialization that runs the core.
func coreGuardApplies(rev *appliedRevision) bool {
	return rev != nil && rev.Materialization.known() && !materializationIsDemo(&rev.Materialization) &&
		rev.Materialization.Core.Action == ExecutionEnsurePresent
}

// coreGuardQuiet reports the states the guard never acts in, read without applyMu (and again under it).
func (s *Server) coreGuardQuiet() bool {
	return s.config().Demo || s.routingIsOff() || s.applyInProgress.Load() ||
		(s.failsafe != nil && s.failsafe.Status().Pending) ||
		s.liveRevision() != nil || s.liveRollbackFailed() != nil
}

// coreGuardTick is one judgement: engage when the committed plan needs a core that cannot run, lift
// when an engaged guard's core can run again.
func (s *Server) coreGuardTick(ctx context.Context) {
	if s.coreGuardQuiet() {
		return
	}
	obs := s.observeCore()
	now := time.Now()
	if s.coreGuardCorelessDue(obs) {
		s.applyMu.Lock()
		defer s.applyMu.Unlock()
		if !s.coreGuardQuiet() && s.coreGuardRecordNow() == nil && s.coreGuardCorelessDue(s.observeCore()) {
			s.convergeCorelessFallbackLocked(ctx)
		}
		return
	}
	if g := s.coreGuardRecordNow(); g != nil {
		if !s.coreGuardLiftDue(g, obs, now) {
			return
		}
		s.applyMu.Lock()
		defer s.applyMu.Unlock()
		if s.coreGuardQuiet() {
			return
		}
		_ = s.liftCoreGuardLocked(ctx, "sing-box can run again")
		return
	}
	reason := coreGuardReason(obs)
	if reason == "" {
		s.coreGuard.mu.Lock()
		if obs.Alive && !s.coreGuard.liftedAt.IsZero() && now.Sub(s.coreGuard.liftedAt) > coreGuardLiftMax {
			s.coreGuard.downEngages, s.coreGuard.liftedAt = 0, time.Time{} // it stays up: a clean slate
		}
		s.coreGuard.mu.Unlock()
		return
	}
	if !coreGuardApplies(s.committedRevision()) {
		return
	}
	s.coreGuard.mu.Lock()
	wait := now.Before(s.coreGuard.nextTry)
	s.coreGuard.mu.Unlock()
	if wait {
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	// Re-read under the lock: an Apply, a Test, the routing switch or a removal that held it may have
	// changed what the router runs while this tick waited.
	if s.coreGuardQuiet() || s.coreGuardRecordNow() != nil {
		return
	}
	committed := s.committedRevision()
	if !coreGuardApplies(committed) {
		return
	}
	if reason = coreGuardReason(s.observeCore()); reason == "" {
		return
	}
	_ = s.engageCoreGuardLocked(ctx, committed, reason)
}

// coreGuardCorelessDue reports a committed revision put back without its core (coreGuardUndoFailedMove)
// whose binary is back: nothing else would start the core (the watchdog no longer wants it, and the
// guard sees no reason to engage), so the guard converges the committed revision with it.
func (s *Server) coreGuardCorelessDue(obs coreObservation) bool {
	if !obs.Present {
		return false
	}
	s.coreGuard.mu.Lock()
	rev := s.coreGuard.corelessFor
	s.coreGuard.mu.Unlock()
	return rev != nil && sameRevision(rev, s.committedRevision())
}

// convergeCorelessFallbackLocked converges the committed revision, core included, after a coreless
// fallback; on failure the next tick goes on as for any core that cannot run. Caller holds applyMu.
func (s *Server) convergeCorelessFallbackLocked(ctx context.Context) {
	s.coreGuard.mu.Lock()
	s.coreGuard.corelessFor = nil
	s.coreGuard.mu.Unlock()
	committed := s.committedRevision()
	if !coreGuardApplies(committed) {
		return
	}
	if err := s.convergeLocked(ctx, committed); err != nil {
		log.Printf("core guard: sing-box is back, converging the committed configuration failed: %v", err)
		return
	}
	log.Printf("core guard: sing-box is back: the committed configuration runs with its core again")
}

// coreGuardLiftDue reports an engaged guard whose core can run again: the binary is back for one that
// was absent; for one that was down, only an attempt tells, so it is tried on a growing interval.
func (s *Server) coreGuardLiftDue(g *coreGuardRecord, obs coreObservation, now time.Time) bool {
	if !obs.Present {
		return false
	}
	s.coreGuard.mu.Lock()
	defer s.coreGuard.mu.Unlock()
	if g.Reason == coreGuardAbsent && s.coreGuard.lifts == 0 {
		return true // the binary is back: try at once
	}
	// A core that was down, or a reinstalled one whose restore already failed (another version or
	// architecture, a configuration it refuses): only on the growing interval, or every tick would swap
	// the kernel plane to the committed one and back.
	return !now.Before(s.coreGuard.nextLift)
}

// engageCoreGuardLocked builds the core-free form of committed and runs it in place of committed. On
// a refusal (no core-free form exists) or a failure nothing stays changed: a failed execution is rolled
// back to the committed revision. Caller holds applyMu and has checked the guard's preconditions.
func (s *Server) engageCoreGuardLocked(ctx context.Context, committed *appliedRevision, reason string) error {
	return s.engageCoreGuard(ctx, committed, reason, false)
}

// engageCoreGuardQuietLocked is engageCoreGuardLocked for the paths that converge the committed
// revision when the guard has no form (boot, switching routing on): a refusal is theirs to report, so
// it is only logged here. Caller holds applyMu.
func (s *Server) engageCoreGuardQuietLocked(ctx context.Context, committed *appliedRevision, reason string) error {
	return s.engageCoreGuard(ctx, committed, reason, true)
}

func (s *Server) engageCoreGuard(ctx context.Context, committed *appliedRevision, reason string, quiet bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyDetachedTimeout)
	defer cancel()
	s.setStage("core_guard")
	defer s.setStage("")
	form, err := s.buildCoreGuardForm(ctx, committed)
	if err != nil {
		if quiet {
			log.Printf("core guard: no form without sing-box, converging the committed configuration as it is: %v", err)
			return err
		}
		s.coreGuardFailed(fmt.Errorf("the configuration cannot be moved off sing-box: %w", err))
		return err
	}
	ops := s.productionExecOps()
	res, err := executeMaterialization(ctx, ops, &form.Rev.Materialization, &committed.Materialization, s.setStage)
	if err != nil && res.Mutated {
		if retry := s.coreGuardUndoFailedMove(ctx, ops, committed, form, err); retry == nil {
			err = nil // the form went in on its second attempt
		} else {
			err = retry
		}
	}
	if err != nil {
		s.coreGuardFailed(fmt.Errorf("moving the configuration off sing-box failed: %w", err))
		return err
	}
	if form.Rev.Materialization.Kernel.Action == ExecutionEnsurePresent {
		s.markKernelPlane(kernelPlanePresent)
	} else {
		s.markKernelPlane(kernelPlaneUnknown)
	}
	// Flows the committed plane marked for the core would keep their marks until they end.
	s.flushStaleFlows(committed.Materialization.kernelPlan(), form.Rev.Materialization.kernelPlan())
	g := &coreGuardRecord{Committed: committed, Form: form.Rev, Reason: reason, Since: time.Now(),
		Moved: form.Moved, Message: coreGuardMessage(reason, form.Moved)}
	s.publishCoreGuard(g)
	s.setGuardBypass(g)
	s.coreGuard.mu.Lock()
	s.coreGuard.lastErr, s.coreGuard.lastAlert, s.coreGuard.nextTry = "", "", time.Time{}
	s.coreGuard.lifts, s.coreGuard.corelessFor = 0, nil
	if reason == coreGuardDown {
		s.coreGuard.nextLift = time.Now().Add(liftWait(s.coreGuard.downEngages))
		s.coreGuard.downEngages++
	} else {
		s.coreGuard.downEngages = 0
		s.coreGuard.nextLift = time.Now().Add(coreGuardLiftFirst)
	}
	s.coreGuard.mu.Unlock()
	log.Printf("core guard: engaged (%s): %s", reason, g.Message)
	s.alert("⚠️ WayHop: " + g.Message)
	return nil
}

// coreGuardUndoFailedMove handles a form whose execution failed after it changed the router (review
// F6), and returns nil when the form ended up installed after all, otherwise the error to report.
//
// The committed revision is put back first. That fails at its core step whenever the core cannot
// start, which is why the guard runs at all, and left the router in neither state until the next
// attempt (coreGuardRetry): the form's kernel plane under a record naming the committed one, the
// kernel plane marked unknown. So when the restore fails at the core step:
//  1. the form is executed once more: a step that failed on something passing (a dnsmasq restart, a
//     busy NDM) usually goes through the second time, and the guard then engages as usual;
//  2. failing that, with the binary absent, the committed revision is put back WITHOUT its core (its
//     native, plugin and kernel planes as committed, the core step "absent"). That is the state the
//     router was in before the guard tried: the core-only lists are refused (the incident), nothing
//     is sent anywhere a kill switch forbids, and the record and the installed planes agree. The guard
//     tries again after coreGuardRetry, and converges the committed revision with its core once the
//     binary is back (coreGuardTick, corelessFor). With the binary present (a core that stays
//     down) the core step is not made absent: that would stop the watchdog restarting it.
//
// Routing-off semantics (removing WayHop's planes) were rejected: a kill-switched list would then
// leave by the provider.
func (s *Server) coreGuardUndoFailedMove(ctx context.Context, ops applyExecOps, committed *appliedRevision, form *coreGuardForm, moveErr error) error {
	_, rbErr := s.rollbackTo(ctx, ops, committed, &form.Rev.Materialization)
	if rbErr == nil {
		return moveErr
	}
	var step *applyExecError
	if !errors.As(rbErr, &step) || step.Step != stepCore {
		log.Printf("core guard: putting the committed configuration back after a failed move: %v", rbErr)
		s.markKernelPlane(kernelPlaneUnknown)
		return moveErr
	}
	log.Printf("core guard: the committed configuration cannot come back without its core (%v); trying the form once more", rbErr)
	_, err := executeMaterialization(ctx, ops, &form.Rev.Materialization, &committed.Materialization, s.setStage)
	if err == nil {
		return nil
	}
	moveErr = fmt.Errorf("%w (and again: %v)", moveErr, err)
	if s.observeCore().Present {
		log.Printf("core guard: the form failed twice and sing-box is installed; the router keeps what the attempts left until the next try")
		s.markKernelPlane(kernelPlaneUnknown)
		return moveErr
	}
	coreless := *committed
	coreless.Materialization.Core.Action = ExecutionEnsureAbsent
	if _, err := s.rollbackTo(ctx, ops, &coreless, &form.Rev.Materialization); err != nil {
		log.Printf("core guard: putting the committed configuration back without its core: %v", err)
		s.markKernelPlane(kernelPlaneUnknown)
		return moveErr
	}
	s.coreGuard.mu.Lock()
	s.coreGuard.corelessFor = committed
	s.coreGuard.mu.Unlock()
	log.Printf("core guard: the committed configuration runs without its core (as before the guard tried) until the next try")
	return moveErr
}

// coreGuardFailed notes a refused or failed engage, retried after coreGuardRetry; one alert per cause.
func (s *Server) coreGuardFailed(err error) {
	msg := err.Error()
	log.Printf("core guard: %v", err)
	s.coreGuard.mu.Lock()
	s.coreGuard.lastErr = msg
	s.coreGuard.nextTry = time.Now().Add(coreGuardRetry)
	alert := s.coreGuard.lastAlert != msg
	s.coreGuard.lastAlert = msg
	s.coreGuard.mu.Unlock()
	if alert {
		s.alert("⚠️ WayHop: sing-box cannot run, and " + outputTail(msg, 400) +
			" — the lists and DNS sent to it get no answer until sing-box runs again or the configuration changes.")
	}
}

// liftCoreGuardLocked puts the committed revision back over the core-free form. On failure the form is
// executed again and the guard stays engaged. Caller holds applyMu.
func (s *Server) liftCoreGuardLocked(ctx context.Context, why string) error {
	g := s.coreGuardRecordNow()
	if g == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyDetachedTimeout)
	defer cancel()
	s.setStage("core_guard")
	defer s.setStage("")
	ops := s.productionExecOps()
	committed := s.committedRevision() // the record's copy of the same Apply (coreGuardRecordNow)
	if _, err := s.rollbackTo(ctx, ops, committed, &g.Form.Materialization); err != nil {
		// The committed revision did not come back whole: put the form back over what the attempt left,
		// so the core-only lists keep the router's own route instead of a core that is not there.
		if _, reErr := executeMaterialization(ctx, ops, &g.Form.Materialization, &committed.Materialization, s.setStage); reErr != nil {
			log.Printf("core guard: re-installing the core-free form after a failed restore: %v", reErr)
			s.markKernelPlane(kernelPlaneUnknown)
		} else if g.Form.Materialization.Kernel.Action == ExecutionEnsurePresent {
			s.markKernelPlane(kernelPlanePresent)
		}
		s.coreGuard.mu.Lock()
		s.coreGuard.lifts++
		wait := liftWait(s.coreGuard.lifts + s.coreGuard.downEngages - 1)
		s.coreGuard.nextLift = time.Now().Add(wait)
		s.coreGuard.lastErr = "restoring the full configuration failed: " + outputTail(err.Error(), 400)
		s.coreGuard.mu.Unlock()
		log.Printf("core guard: restoring the committed configuration failed (%v); the core-free form stays, next try in %s", err, wait)
		return err
	}
	s.publishCoreGuard(nil)
	s.coreGuard.mu.Lock()
	s.coreGuard.lastErr, s.coreGuard.lastAlert, s.coreGuard.lifts = "", "", 0
	s.coreGuard.liftedAt = time.Now()
	s.coreGuard.mu.Unlock()
	log.Printf("core guard: lifted (%s): the committed configuration runs again", why)
	s.alert("WayHop: " + why + " — the full configuration runs again, with everything that had been moved off sing-box back on it.")
	return nil
}

// coreGuardMessage is the sentence the panel and the alert show.
func coreGuardMessage(reason string, moved []string) string {
	var b strings.Builder
	switch reason {
	case coreGuardAbsent:
		b.WriteString("sing-box is not installed, so WayHop moved what needed it off the core")
	default:
		b.WriteString("sing-box has not stayed up for " + coreGuardGrace.String() + ", so WayHop moved what needed it off the core")
	}
	if len(moved) > 0 {
		b.WriteString(": " + strings.Join(moved, "; "))
	}
	b.WriteString(". ")
	switch reason {
	case coreGuardAbsent:
		b.WriteString("The full configuration comes back by itself once sing-box is installed again.")
	default:
		b.WriteString("WayHop tries sing-box again from time to time and brings the full configuration back once it runs.")
	}
	return b.String()
}

// coreGuardView is the guard as GET /api/state shows it.
type coreGuardView struct {
	Engaged bool     `json:"engaged"`
	Reason  string   `json:"reason,omitempty"`
	Since   int64    `json:"since,omitempty"`
	Message string   `json:"message,omitempty"`
	Moved   []string `json:"moved,omitempty"`
	// Error is why the guard could not engage, or could not lift, the last time it tried.
	Error string `json:"error,omitempty"`
}

// coreGuardStateView is the guard's view, nil when it has nothing to say.
func (s *Server) coreGuardStateView() *coreGuardView {
	s.coreGuard.mu.Lock()
	lastErr := s.coreGuard.lastErr
	s.coreGuard.mu.Unlock()
	g := s.coreGuardRecordNow()
	if g == nil && lastErr == "" {
		return nil
	}
	v := &coreGuardView{Error: lastErr}
	if g != nil {
		v.Engaged, v.Reason, v.Since, v.Message = true, g.Reason, g.Since.Unix(), g.Message
		v.Moved = append([]string(nil), g.Moved...)
	}
	return v
}

// coreGuardBootLocked is boot converge's question first: does the committed revision need a core whose
// binary is not there? Then converging it would fail at the core step, and the guard's form is what
// the router should run. Reports whether the guard engaged. Caller holds applyMu.
func (s *Server) coreGuardBootLocked(ctx context.Context, committed *appliedRevision) bool {
	if s.config().Demo || !coreGuardApplies(committed) || s.observeCore().Present {
		return false
	}
	return s.engageCoreGuardQuietLocked(ctx, committed, coreGuardAbsent) == nil
}

// buildCoreGuardForm derives and materializes the core-free form of committed.
func (s *Server) buildCoreGuardForm(ctx context.Context, committed *appliedRevision) (*coreGuardForm, error) {
	if s.coreGuardBuildOf != nil {
		return s.coreGuardBuildOf(ctx, committed)
	}
	if committed.Desired == nil {
		return nil, errors.New("the applied configuration does not record what was asked for, so no form without the core can be derived from it")
	}
	plat := s.detectedPlatform()
	if why := openwrtModeWithoutForm(plat, committed.Desired.Config); why != "" {
		return nil, errors.New(why)
	}
	if !nativeResolverHere(plat, committed.Desired.Config) {
		return s.coreGuardFormWith(ctx, committed, false)
	}
	form, err := s.coreGuardFormWith(ctx, committed, true)
	if err == nil {
		return form, nil
	}
	// WayHop's own resolver cannot carry what is left of the DNS plane (its server's tunnel has no
	// device, say): the form then leaves DNS to the router. Leak protection refuses that one.
	if plain, plainErr := s.coreGuardFormWith(ctx, committed, false); plainErr == nil {
		return plain, nil
	}
	return nil, err
}

// coreGuardFormWith is buildCoreGuardForm for one answer to who serves DNS without the core:
// nativeResolver says WayHop's own resolver does, otherwise the router's.
func (s *Server) coreGuardFormWith(ctx context.Context, committed *appliedRevision, nativeResolver bool) (*coreGuardForm, error) {
	capset := s.capabilitySet(ctx, false)
	caps := s.planCapabilities(capset)
	prof, cfg, moved, err := coreFreeProfile(committed.Desired.Profile, committed.Desired.Config, caps.SingboxRequired, nativeResolver)
	if err != nil {
		return nil, err
	}
	// With the lookups lists make of their own: what a kill switch kept in a tunnel stays out of the
	// router's resolver, whoever wrote the DNS rule.
	refusal, err := coreFreeRefusals(*committed.Desired.Profile.WithListDNS(), prof, s.guardRemoteContent)
	if err != nil {
		return nil, err
	}
	if err := prof.Validate(); err != nil {
		return nil, fmt.Errorf("its form without the core is not a valid configuration: %w", err)
	}
	if why := killSwitchedDefault(prof); why != "" {
		return nil, errors.New(why)
	}
	if s.datapathRequiresCore(cfg, prof) {
		why := ""
		if reasons := s.datapathCoreReasons(cfg, prof); len(reasons) > 0 {
			why = " (" + strings.Join(reasons, "; ") + ")"
		}
		mode := desiredRoutingMode(cfg)
		return nil, fmt.Errorf("even without the connections and DNS servers only sing-box carries, the %q routing mode still needs it%s", mode, why)
	}
	desired, err := newDesiredSnapshot(cfg, prof, 0)
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	host, native, err := s.captureForApply(ctx, desired)
	if err != nil {
		return nil, fmt.Errorf("the router state could not be read: %w", err)
	}
	ndm := applyNDMPolicies(desired.Config, native)
	if missing := missingNDMPolicies(&desired.Profile, ndm); len(missing) > 0 {
		return nil, fmt.Errorf("lists are sent to access policies this router does not have: %s", strings.Join(missing, ", "))
	}
	kernelOptions, _ := s.applyKernelOptions(desired, ndm, host)
	if kernelOptions != nil {
		kernelOptions.RefuseNames, kernelOptions.RefuseAllNames = refusal.Names, refusal.All
		kernelOptions.RefuseRemoteLists = refusal.RemoteLists
		if refusal.All {
			if except := s.guardRecoveryOptions(ctx); len(except) > 0 {
				kernelOptions.RefuseAllExcept = except
			}
		}
		kernelOptions.KillSwitchBlocks = killSwitchBlocks(committed.Desired.Profile, prof)
	}
	m, _, err := materialize(materializeInput{
		desired: desired, host: host, native: native, previous: &committed.Materialization,
		kernelOptions: kernelOptions, ndmPolicies: ndm, listNames: committedListNames(&committed.Materialization, &desired.Profile),
	})
	if err != nil {
		return nil, fmt.Errorf("its form without the core cannot be materialized: %w", err)
	}
	if m.Core.Action == ExecutionEnsurePresent {
		return nil, errors.New("its form without the core still materializes a core")
	}
	if !refusal.empty() {
		if why := formRefusesNames(&m, refusal); why != "" {
			return nil, fmt.Errorf("%s must have names refused while sing-box is away, and here they cannot be (%s), so the configuration is kept as it is (fail closed)",
				strings.Join(refusal.Subjects, ", "), why)
		}
		moved = append(moved, refusal.Moved...)
		if line := guardRecoveryLine(m.kernelPlan(), s.guardBypassApplies(m.kernelPlan())); line != "" {
			moved = append(moved, line)
		}
	}
	rev := &appliedRevision{Rev: committed.Rev, At: committed.At, Desired: committed.Desired,
		Materialization: m, Build: s.engineBuild(), form: &desired.Profile}
	return &coreGuardForm{Rev: rev, Moved: moved}, nil
}

// guardRecoveryLine says what keeps the router able to recover while plan refuses every name: the
// exceptions it keeps answered, and the bypass of WayHop's own lookups when setGuardBypass puts one in
// place for this form. The bypass reads dnsmasq's upstreams when a lookup needs them, so it is worded
// as working once dnsmasq has some. "" when the plan refuses only some names or nothing keeps it
// recoverable.
func guardRecoveryLine(plan *pbr.Plan, bypass bool) string {
	if plan == nil || !plan.RefuseAllNames {
		return ""
	}
	var keeps []string
	if len(plan.RefuseAllExcept) > 0 {
		keeps = append(keeps, "the router's NTP servers and package feeds still resolve")
	}
	if bypass {
		keeps = append(keeps, "WayHop's own downloads ask the upstream DNS servers in dnsmasq's configuration directly, once it has any")
	}
	if len(keeps) == 0 {
		return ""
	}
	return strings.Join(keeps, ", and ") + ", so the router can recover"
}

// guardRemoteContent is a remote list's content as WayHop decoded it (internal/srs) or read back from
// its copy on flash at boot (remotepersist.go): the RAM copy the fast plane's compile and its snippet
// use, of the list's current source.
func (s *Server) guardRemoteContent(rl model.RoutingList) (pbr.RemoteSet, bool) {
	s.fastDNS.mu.Lock()
	defer s.fastDNS.mu.Unlock()
	e, ok := s.fastDNS.remote[rl.ID]
	if !ok || e.fetched.IsZero() || rl.Source == "" || e.set.Source != rl.Source {
		return pbr.RemoteSet{}, false
	}
	return e.set, true
}

// openwrtModeWithoutForm says why the guard has no core-free form for an OpenWrt configuration in a
// routing mode other than fast ("" for fast, another platform, or the demo).
//
// Only the fast mode has a datapath without sing-box (generator DatapathNativeOnly): the kernel plane
// with the fast DNS plane (dnsmasq nftset) for the lists' names. The other modes hand the LAN, or what
// their kernel plane does not match, to the core. Their core-free equivalent would be the fast mode,
// but switching modes changes how every flow is routed and rewrites dnsmasq's configuration, which
// needs a dnsmasq built with nftset; an Apply's review checks that, the guard runs none. So the guard
// does not switch modes by itself and keeps the committed configuration, naming why and the remedy.
func openwrtModeWithoutForm(p platform.Platform, cfg config.Config) string {
	if p != platform.OpenWrt || cfg.Demo {
		return ""
	}
	const tail = " WayHop does not switch the routing mode by itself (that changes how every flow is routed and " +
		"rewrites dnsmasq's configuration, which only an Apply's review checks), so the configuration is kept as it is; " +
		"switch the routing mode to fast to run the router without sing-box."
	switch mode := desiredRoutingMode(cfg); mode {
	case "fast":
		return ""
	case "hybrid":
		return "in the hybrid routing mode sing-box's TUN carries the lists' names and whatever the kernel plane does not match, " +
			"and only the fast mode matches names without it." + tail
	case "tun":
		return "in the tun routing mode every LAN flow goes through sing-box's TUN and WayHop installs no kernel routing plane, " +
			"so there is nothing on the router to move the lists to." + tail
	default:
		return fmt.Sprintf("in the %q routing mode the LAN reaches the tunnels through sing-box's own proxy and WayHop installs "+
			"no kernel routing plane, so there is nothing on the router to move the lists to.", mode) + tail
	}
}

// killSwitchedDefault says why a form whose default route is blocked by a kill switch cannot stand in
// for the committed configuration ("" when the default is not blocked).
//
// The kernel plane has no catch-all: it routes the lists' and rules' destinations, and everything else
// takes the router's main table, the provider (pbr Compile skips a default rule; generator
// DatapathNativeOnly refuses one that is not direct). Blocking the default without the core would
// need a new fail-closed chain: drop every forwarded LAN flow that leaves by the provider's devices,
// except to private and link-local destinations and to the destinations of the lists that keep a
// direct or tunnel exit, for IPv4 and IPv6 and on both fw4 (nft) and fw3 (iptables). Packets to and
// from the router itself (the panel, ssh, DHCP, DNS) are never forwarded, so such a chain could not
// lock anyone out of the router; it is not built because it would be the plane's first rule that
// matches traffic by what NO list names, and getting its exceptions wrong cuts the LAN off the
// internet. Until it exists the guard keeps the committed configuration and says so.
func killSwitchedDefault(form model.Profile) string {
	for _, r := range form.Rules {
		if r.Default && !r.Disabled && r.Outbound == model.OutboundBlock {
			return "the default route is under a kill switch, and without sing-box the router has no way to block it: " +
				"the kernel routing plane carries only the lists' and rules' destinations and sends everything else to the provider, " +
				"so the configuration is kept as it is (fail closed)"
		}
	}
	return ""
}

// coreGuardOnBoot is coreGuardBootLocked under applyMu, for boot converge.
func (s *Server) coreGuardOnBoot(ctx context.Context, committed *appliedRevision) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.routingIsOff() || s.committedRevision() != committed || s.liveRevision() != nil {
		return false
	}
	return s.coreGuardBootLocked(ctx, committed)
}

// coreGuardWantedLocked reports a committed revision that needs a core whose binary is not there, for
// the paths that would otherwise converge it (switching routing on). Caller holds applyMu.
func (s *Server) coreGuardWantedLocked(committed *appliedRevision) bool {
	return !s.config().Demo && coreGuardApplies(committed) && !s.observeCore().Present
}
