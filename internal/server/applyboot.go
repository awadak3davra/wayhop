package server

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/rtwatch"
)

// Boot and supervision: converge to the committed record, keep the health monitor's native
// interface names current, and re-install the kernel plane when the router drops it.

// Kernel-plane observations from the last postcheck/reconcile.
const (
	kernelPlaneUnknown int32 = iota
	kernelPlanePresent
	kernelPlaneMissing
)

// applyReconcileInterval is the cadence of the kernel-plane reconcile loop.
const applyReconcileInterval = 30 * time.Second

// applyReconcileSettle is how long the reconcile loop waits before it believes a missing plane.
// KeeneticOS rebuilds its firewall every 150 s and its netfilter.d hook puts WayHop's rules back
// within a second. A tick that read the tables inside that gap took the plane for missing and
// reinstalled it while the hook was doing the same, the two interleaving: the router logged "the
// kernel routing plane is missing" five times in twenty minutes, each at a rebuild, with the hook's
// "No chain/target/match by that name" beside them. A second read after the settle tells a
// rebuild in progress from a plane that is really gone. A var so tests need not wait.
var applyReconcileSettle = 3 * time.Second

// applyConvergeRetry is how long boot converge waits before its one retry. A var so tests need not
// wait.
var applyConvergeRetry = 30 * time.Second

// applyConvergeBackoff is the wait before each further converge attempt once the two at boot have
// failed; the last value repeats for as long as the committed state is unchanged and routing is on.
// A var so tests need not wait.
var applyConvergeBackoff = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute}

func (s *Server) markKernelPlane(state int32) { s.kernelPlaneState.Store(state) }

func (s *Server) kernelPlaneObserved() int32 { return s.kernelPlaneState.Load() }

// installedKernelPlan is the kernel plan the reconcile loop keeps installed (nil = none).
func (s *Server) installedKernelPlan() *pbr.Plan {
	base := s.supervisedBaseline()
	if base == nil {
		return nil
	}
	return base.Materialization.kernelPlan()
}

// useApplyStateDir points the apply-state record at dir, the startup config's directory.
func (s *Server) useApplyStateDir(dir string) {
	s.applyState.mu.Lock()
	s.applyStateDir = dir
	if s.applyState.loaded && s.applyState.path != filepath.Join(dir, applyStateFileName) {
		s.applyState.loaded = false
	}
	s.applyState.mu.Unlock()
}

// StartApply wires the apply subsystem after server.New: it points the record at the startup config
// directory, discards a stale unsaved state, converges the router to the committed state (in the
// background, never fatal), feeds the health monitor the applied native interface names and starts
// the kernel-plane reconcile loop.
func (s *Server) StartApply(ctx context.Context, startupConfigPath string) {
	dir := filepath.Dir(startupConfigPath)
	before := s.stateDir()
	s.useApplyStateDir(dir)
	if before != dir {
		// The remote lists' copy on flash lives in the state directory, which the daemon's start read
		// (LoadFastDNSRemoteCache) before it was pointed here: read it from here, before the converge.
		s.LoadFastDNSRemoteCache()
	}
	if s.detectedPlatform() == platform.Keenetic && !s.config().Demo && s.nativeOperations == nil {
		s.nativeOperations = keeneticProductionNativeOperations()
	}
	s.adoptInFlightOnBoot()
	if live := s.liveRevision(); live != nil {
		// A daemon restart leaves the Test plane's flows behind. After a reboot the table holds only
		// flows the committed plane marked, which the flush judges consistent and keeps.
		s.bootDroppedPlan = live.Materialization.kernelPlan()
		if s.liveNeedsRollbackOnBoot(live) {
			s.bootLive = live
		}
	}
	s.discardLiveOnBoot(s.bootLive != nil)
	s.keepStateCopyAtStart()
	if base := s.appliedBaseline(); base != nil && base.Materialization.Core.Action == ExecutionEnsurePresent {
		// The rule-set files the applied core reads, for any start before converge writes them.
		s.noteCoreRuleSets(base.Materialization.Core.RuleSets)
	}
	if s.monitor != nil {
		s.monitor.SetNativeInterfaceResolver(s.currentNativeInterfaceBindings)
		s.monitor.SetKernelGroupResolver(s.selfSwitchingGroups)
		s.monitor.SetNameNotFound(s.tunnelNameMissing)
		s.monitor.SetRunsWithoutCore(s.runsWithoutCore)
		s.monitor.SetHandshakes(s.tunnelHandshake)
		s.monitor.SetTunnelOff(s.tunnelOff)
	}
	s.removeStaleCoreTemps()
	s.closeDataFiles()
	s.settlePanelFiles()
	s.noteCoreLeftoverRecord()
	s.reapStrayCore()
	s.reapStrayPlugins()
	go func() {
		// The kill switch backstop's first sync does not wait for converge: it works from
		// the committed record, bounded, and the mirror runs beside converge (which holds applyMu only
		// while an attempt runs, not through its retry waits).
		s.reportKillSwitchBoot()
		bootCtx, cancel := context.WithTimeout(ctx, 2*ksMirrorInterval)
		s.killSwitchMirrorTick(bootCtx)
		cancel()
		go s.killSwitchMirrorLoop(ctx)
		s.settleDNSSwap(ctx)
		s.convergeOnBoot(ctx)
		// After boot converge had its turn: the guard's first judgement must not race it.
		go s.coreGuardLoop(ctx)
		// Does this build generate the committed configuration differently? Once, after boot settled.
		s.enableEngineCheck(ctx)
		s.reconcileLoop(ctx)
	}()
	// The routing lists' own failover. Started after boot convergence has had its turn, in its own
	// goroutine: it re-points one routing table at another member of the same group and must not be
	// serialized behind the 30-second reconcile pass, which is where a dead tunnel would otherwise
	// wait out its first minute. See listfailover.go for why nothing else does this today.
	go s.listFailoverLoop(ctx)
	// Connections saved switched off for want of something this router has by now (heldon.go).
	go s.heldLoop(ctx)
	// The core's "in order" groups: selectors the daemon moves in order (coreorder.go).
	go s.coreOrderLoop(ctx)
	// The router's own firewall over the core's capture, after each fw4 reload (corefirewall.go).
	go s.coreFirewallLoop(ctx)
	// Carried tunnels' carrier failover (underlay.go): KeeneticOS only, idle without a carrier.
	go s.underlayLoop(ctx)
	go s.coreRestartLoop(ctx)
	// The servers of WireGuard connections inside the core that are called by name (tunnelnames.go).
	go s.tunnelNamesLoop(ctx)
	// The addresses of kill-switched names on the nft plane, on a faster timer than the reconcile
	// pass (killswitchlearn.go). Idle wherever there is no such plan.
	go s.learnNamesLoop(ctx)
	// The kill switch's hold while routing is switched off, kept current (routingoffkeep.go). Idle
	// while routing is on.
	go s.offKeepLoop(ctx)
	// The addresses of the devices in device groups, as DHCP gives them out (devicefollow.go). Idle
	// without a device group.
	go s.deviceFollowLoop(ctx)
	// Throughput measurements: the panel's queue, and the opt-in schedule (off by default).
	go s.throughputLoop(ctx)
}

// reapStrayPlugins ends a ciadpi an earlier daemon left running (a SIGKILL, a panic, the OOM killer):
// it still holds its SOCKS port, so the new daemon's ByeDPI exits at every start with "Address in use",
// and it keeps the old strategy flags nobody can change. ByeDPI runs as a uid nothing else on
// the router uses, so only WayHop's own ciadpi matches. amneziawg-go has its own per-interface cleanup
// (awgClearStale) and sing-box its own (reapStrayCore). It runs before converge starts any plugin. The
// demo leaves the host's processes alone.
func (s *Server) reapStrayPlugins() {
	if s.plugins == nil || s.config().Demo {
		return
	}
	s.plugins.ReapStrays("ciadpi", model.ByeDPIUID)
}

// reapStrayCore ends a sing-box an earlier daemon left running on this daemon's config. A
// core that outlives its daemon holds the cache-file lock, the Clash and mixed ports and the TUN, and
// keeps routing by the old config; the core this daemon starts then dies at every start with
// "initialize cache-file: timeout" and the watchdog restarts it in a loop. The core now dies with
// the daemon (core's dieWithDaemon), but one started by an older build, which had no such tie,
// survived an OOM kill, a kill -9 or a Go fatal error. core.SingBox.ReapStrays was written for this
// and lost its only caller with the old exact core adapter. Here it runs once, before converge, the
// watchdog and the update loop exist, so no core of this daemon is up yet and any process running
// this config is a stray. The demo leaves the host's processes alone.
func (s *Server) reapStrayCore() {
	if s.singbox == nil || s.config().Demo {
		return
	}
	s.singbox.ReapStrays()
}

// removeStaleCoreTemps deletes what a crash left beside the live core config: a half-written
// replacement of the config or of its fail-safe copies (.bak, .good), and the candidates `sing-box
// check` was validating, an Apply's and a connection check's. Each is a full config with endpoint keys that nothing else would ever remove.
// It runs before converge, the HTTP server, the watchdog and the update loop exist, so no write there
// is in flight.
func (s *Server) removeStaleCoreTemps() {
	live := s.config().SingBox.Config
	if live == "" {
		return
	}
	for _, p := range []string{live, live + ".bak", live + ".good"} {
		atomicfile.RemoveStale(p)
	}
	atomicfile.RemoveStaleMatching(filepath.Dir(live), coreCheckStagePrefix+"*")
	atomicfile.RemoveStaleMatching(os.TempDir(), endpointCheckPattern)
}

// convergeOnBoot re-executes the committed materialization: the adapters are idempotent (NDM blocks
// already present are skipped, UCI is diffed, the kernel plane reinstalled, the core started when
// the record says so). Failures are logged and retried once; they never stop the daemon. When both
// attempts fail it returns, so the reconcile loop starts as before, and convergeRetryLoop keeps
// trying in the background.
func (s *Server) convergeOnBoot(ctx context.Context) {
	// Routing switched off: boot must not put back what the operator removed. It re-asserts the off
	// state instead (a daemon that died half way through the switch finishes it here).
	if s.routingIsOff() {
		if !s.resumeAfterUninstall(ctx) {
			s.enforceRoutingOffOnBoot(ctx)
		}
		return
	}
	if s.bootLive != nil {
		s.rollbackLiveOnBoot(ctx, s.bootLive)
		return
	}
	committed := s.committedRevision()
	if committed == nil {
		log.Printf("apply: nothing applied before — nothing to converge")
		s.cleanupCoreLeftoversOnBoot(ctx)
		return
	}
	if !committed.Materialization.known() {
		log.Printf("apply: the committed state %s predates this record — nothing to converge", committed.Rev)
		s.cleanupCoreLeftoversOnBoot(ctx)
		return
	}
	if s.config().Demo || materializationIsDemo(&committed.Materialization) {
		return
	}
	// The committed revision needs a core whose binary is gone: converging it would fail at the core
	// step and leave the core-only lists handed to nothing. The core guard runs its core-free form
	// instead (coreguard.go); when it cannot, converge goes ahead as before.
	if s.coreGuardOnBoot(ctx, committed) {
		return
	}
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		if ctx.Err() != nil {
			return
		}
		done, err := s.convergeOnBootOnce(ctx, committed)
		if done {
			return
		}
		lastErr = err
		log.Printf("apply: converge to %s failed (attempt %d): %v", committed.Rev, attempt, err)
		if attempt == 1 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(applyConvergeRetry):
			}
		}
	}
	if ctx.Err() != nil {
		return
	}
	go s.convergeRetryLoop(ctx, committed, lastErr)
}

// cleanupCoreLeftoversOnBoot runs the leftover cleanup when boot starts no core and converge, whose
// core step would have run it, has nothing to execute. A previous daemon's sing-box that died
// uncleanly would otherwise keep its nft redirect in place across the daemon restart. A core-free
// committed plan gets it from the core step itself. Under applyMu, so an Apply cannot start a core
// half way through.
func (s *Server) cleanupCoreLeftoversOnBoot(ctx context.Context) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.singbox != nil && s.singbox.Desired() {
		return
	}
	s.cleanupCoreLeftovers(ctx, "no applied configuration runs a core")
}

// convergeRetryLoop keeps converging to the committed revision after boot gave up on it. Nothing else
// does: the reconcile loop re-asserts the kernel plane alone, and the watchdog restarts only a core
// that was started once, so a converge that failed before its core step (NDM still settling, a tunnel
// device not up, the network not there yet) left the router without sing-box and the plugins until
// somebody pressed Apply. Each attempt is convergeOnBootOnce, which re-reads the record under applyMu
// and stands down for good once routing is switched off or an Apply, Test or Roll back has replaced
// what boot was converging to. One alert says it is failing and one that it recovered.
func (s *Server) convergeRetryLoop(ctx context.Context, committed *appliedRevision, lastErr error) {
	detail := ""
	if lastErr != nil {
		detail = ": " + outputTail(lastErr.Error(), 300)
	}
	s.alert("⚠️ WayHop: the applied configuration could not be restored after the start" + detail +
		" — WayHop keeps retrying; until it succeeds the VPN routing may be down.")
	for attempt := 3; ; attempt++ {
		wait := applyConvergeBackoff[min(attempt-3, len(applyConvergeBackoff)-1)]
		if !s.waitConverge(ctx, wait) {
			return
		}
		converged := false // set under applyMu: a done attempt either converged or stood down
		done, err := s.convergeOnBootOnceNoting(ctx, committed, &converged)
		if done {
			if converged {
				s.alert("WayHop: the applied configuration was restored (attempt " + strconv.Itoa(attempt) + ").")
			}
			return
		}
		log.Printf("apply: converge to %s failed (attempt %d): %v", committed.Rev, attempt, err)
	}
}

// convergeOnBootOnce is one attempt of convergeOnBoot. Like rollbackLiveOnBootOnce it re-reads the
// record and the routing switch under applyMu: the retry used to re-execute the revision read before
// the first attempt, so routing switched off, or an Apply recorded, during the 30 s wait was undone by
// the retry, which put the core and the kernel plane back or ran the old core config under the new
// record.
func (s *Server) convergeOnBootOnce(ctx context.Context, committed *appliedRevision) (bool, error) {
	return s.convergeOnBootOnceNoting(ctx, committed, nil)
}

// convergeOnBootOnceNoting is convergeOnBootOnce that also sets *converged when the attempt really
// converged, which done alone does not say: it is true for an attempt that stood down as well.
func (s *Server) convergeOnBootOnceNoting(ctx context.Context, committed *appliedRevision, converged *bool) (bool, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.routingIsOff() || s.committedRevision() != committed || s.liveRevision() != nil {
		log.Printf("apply: converge to %s skipped: the applied state changed since this process started", committed.Rev)
		return true, nil
	}
	if s.coreGuardRecordNow() != nil {
		// The core guard runs the core-free form in its place; it puts this revision back itself once
		// the core can run.
		log.Printf("apply: converge to %s skipped: the core guard runs it without sing-box", committed.Rev)
		return true, nil
	}
	if err := s.convergeLocked(ctx, committed); err != nil {
		return false, err
	}
	if converged != nil {
		*converged = true
	}
	log.Printf("apply: converged to the committed configuration %s", committed.Rev)
	if s.bootDroppedPlan != nil {
		// A daemon restart, not a reboot, keeps the Test state's flows and their marks.
		s.flushStaleFlows(s.bootDroppedPlan, committed.Materialization.kernelPlan())
	}
	return true, nil
}

// liveNeedsRollbackOnBoot reports whether the Test state a previous process left is still on the
// router, so boot must undo it rather than forget it. The additive converge that follows a discard
// cannot: it re-executes the committed plan with its removals stripped. On OpenWrt every UCI write of
// the Test was committed to flash as it was made, so after a reboot the committed plan's preflight
// found the Test's values, refused at native prepare — before the core step, so no sing-box — and
// the Test's own interfaces stayed as unrecorded orphans. A daemon restart, on any platform, leaves
// all of the Test running. A Keenetic reboot loses the core and kernel plane, but NDM starts from
// startup-config, which the routing switch may have saved with the Test's native tunnels still in it.
// A native revision therefore rolls back even across that reboot; without one, the usual
// boot-id check decides, and without both ids the discard stays as it was.
func (s *Server) liveNeedsRollbackOnBoot(live *appliedRevision) bool {
	if live == nil || !live.Materialization.known() || materializationIsDemo(&live.Materialization) ||
		s.config().Demo || s.routingIsOff() {
		return false
	}
	keenetic := s.detectedPlatform() == platform.Keenetic
	target := live.Materialization.nativeTarget()
	if target != nil {
		keenetic = keenetic || target.Platform == platform.Keenetic
	}
	if !keenetic {
		return true
	}
	if target != nil {
		return true
	}
	now := s.bootID()
	return live.BootID != "" && now != "" && live.BootID == now
}

// rollbackLiveOnBoot ends the Test window the previous process left open the way the window's own
// rollback would have, retried once like converge. Only a rollback that worked drops the live state:
// after a failure the record still names what is left to undo, and Roll back retries it.
func (s *Server) rollbackLiveOnBoot(ctx context.Context, live *appliedRevision) {
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		if ctx.Err() != nil {
			return
		}
		done, err := s.rollbackLiveOnBootOnce(ctx, live)
		if done {
			return
		}
		lastErr = err
		log.Printf("apply: rolling back the unsaved state %s failed (attempt %d): %v", live.Rev, attempt, err)
		if attempt == 1 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(applyConvergeRetry):
			}
		}
	}
	if ctx.Err() != nil || lastErr == nil {
		return
	}
	// Not retried further on its own: a rollback removes things, and the record already names what is
	// left for Roll back to undo. But somebody has to be told that it is waiting.
	s.alert("⚠️ WayHop: the unsaved Test configuration left from before the restart could not be rolled back: " +
		outputTail(lastErr.Error(), 300) + " — open the panel and press Roll back.")
}

func (s *Server) rollbackLiveOnBootOnce(ctx context.Context, live *appliedRevision) (bool, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	// Re-read under the lock: an Apply, Roll back or the routing switch that ran since this process
	// started has replaced the record, and what it did is what the router runs now.
	if s.routingIsOff() {
		return true, nil
	}
	if s.liveRevision() != live {
		if s.committedRevision() != live {
			return true, nil
		}
		// Keep made this very revision the committed one before boot got to it. Keep only records
		// and persists: returning here left a Test cut short by an OpenWrt reboot with its UCI on
		// flash but no sing-box and no kernel plane, and nothing else converges after boot. The
		// committed revision is now the one to converge to, as boot does for any other.
		if err := s.convergeLocked(ctx, live); err != nil {
			return false, err
		}
		log.Printf("apply: converged to %s, kept since this process started", live.Rev)
		return true, nil
	}
	s.setStage("converge")
	defer s.setStage("")
	if mark := s.liveSwitchedOnFromOff(live); mark != nil {
		// The Test switched routing on from the off state: undoing it switches routing off again. A
		// removal that fails stays in the off record, which the switch retries; nothing is left here.
		if err := s.rollbackLiveToOffLocked(ctx, live, mark, routingByRollback); err != nil {
			log.Printf("apply: undoing the unsaved state %s: %v", live.Rev, err)
		}
		return true, nil
	}
	if plane, err := s.rollbackLiveLocked(ctx, live); err != nil {
		// Keep the record and mark it with how far it got: the reconcile loop must keep the plane the
		// rollback left rather than reinstall the Test's over a committed one, or the committed one
		// under the Test's core; and Keep must not save a half-undone Test.
		s.noteRollbackFailed(live, plane, err)
		return false, err
	}
	s.recordRollback()
	log.Printf("apply: rolled the unsaved state %s back to the committed configuration", live.Rev)
	return true, nil
}

// converge executes one revision's materialization as the boot/reconcile baseline: retire lists
// and native removals are cleared (they were applied when the revision went in) so the run is
// purely additive and idempotent.
func (s *Server) converge(ctx context.Context, rev *appliedRevision) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.convergeLocked(ctx, rev)
}

// convergeLocked is converge for a caller that already holds applyMu (the routing switch).
func (s *Server) convergeLocked(ctx context.Context, rev *appliedRevision) error {
	s.setStage("converge")
	defer s.setStage("")
	target := convergeMaterialization(&rev.Materialization)
	_, err := executeMaterialization(ctx, s.productionExecOps(), target, nil, s.setStage)
	if err == nil && target.Kernel.Action == ExecutionEnsurePresent {
		s.markKernelPlane(kernelPlanePresent)
	}
	return err
}

// convergeMaterialization is m without the parts that only make sense relative to a previous state.
func convergeMaterialization(m *executionMaterializationV1) *executionMaterializationV1 {
	target := *m
	target.Kernel.Retire = []string{}
	if target.Kernel.Action == ExecutionEnsureAbsent {
		target.Kernel.NFTTool, target.Kernel.IPTool = ExecutionToolIdentityV1{}, ExecutionToolIdentityV1{}
	}
	if m.Native != nil {
		native := *m.Native
		native.Delta.Reconcile.KeeneticTeardown = nil
		native.Delta.Reconcile.OpenWrtRemovals = nil
		target.Native = &native
	}
	return &target
}

// reconcileLoop re-runs the kernel-plane postcheck of the applied baseline every 30 s and reinstalls
// the plane when the router dropped it (an NDM firewall rebuild on Keenetic, a fw4 reload flushing
// the table on OpenWrt). It runs under applyMu and steps aside while an Apply is in flight.
//
// Where the network service drops every `ip rule` at its start (netifd, systemd-networkd), it does not wait
// for the tick: the kernel says so, and the passes of ruleLossPasses follow. On KeeneticOS NDM works on the
// rules all the time and its hook brings WayHop's back, so the tick alone looks there.
func (s *Server) reconcileLoop(ctx context.Context) {
	ticker := time.NewTicker(applyReconcileInterval)
	defer ticker.Stop()
	var removed <-chan struct{}
	if s.detectedPlatform() != platform.Keenetic && !s.config().Demo {
		removed = rulesRemoved(ctx)
	}
	wake := removed
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			s.reconcileRuleLoss(ctx)
			// What these passes took away themselves was announced as well. One round between two ticks:
			// something that takes the rules away again and again must not keep a small router busy.
			select {
			case <-removed:
			default:
			}
			wake = nil
		case <-ticker.C:
			wake = removed
			s.reconcileKernelPlane(ctx)
		}
	}
}

// rulesRemoved is where the loop hears of removed rules; a test puts its own in place.
var rulesRemoved = rtwatch.RulesRemoved

// ruleLossPasses are the waits before each look after rules were taken away: the first once the burst is
// over, the others for what a network service still coming up takes away or was not ready for.
var ruleLossPasses = []time.Duration{time.Second, 3 * time.Second, 6 * time.Second}

// reconcileRuleLoss is the round after rules were taken away. Nothing else brings them back here, so a pass
// does not wait to see whether something does.
func (s *Server) reconcileRuleLoss(ctx context.Context) {
	for _, wait := range ruleLossPasses {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		s.reconcilePlane(ctx, 0)
	}
}

// reconcileKernelPlane is one tick of the reconcile loop.
func (s *Server) reconcileKernelPlane(ctx context.Context) {
	s.reconcilePlane(ctx, applyReconcileSettle)
}

// reconcilePlane looks at the plane and puts back what is missing for longer than settle.
func (s *Server) reconcilePlane(ctx context.Context, settle time.Duration) {
	if s.applyInProgress.Load() || s.config().Demo || s.routingIsOff() {
		return
	}
	if !s.applyMu.TryLock() {
		return
	}
	defer s.applyMu.Unlock()
	// Re-read under the lock: the switch holds applyMu while it turns routing off, so a tick that
	// passed the check above just before it may only now get the lock.
	if s.routingIsOff() {
		return
	}
	// Also read under the lock: a rollback that failed while this tick waited marks the record before
	// it lets go of applyMu, and a baseline read before that still named the Test it was undoing.
	base := s.supervisedBaseline()
	if base == nil || !base.Materialization.known() {
		return
	}
	s.raiseTunnels(ctx, base.Materialization.nativeTarget())
	// Last, with the plane back in place, and before applyMu is let go.
	defer s.reconcileCoreRules(ctx, base.Materialization.Core, settle)
	if base.Materialization.Kernel.Action != ExecutionEnsurePresent {
		return
	}
	ops := s.productionExecOps()
	if ops.kernelPostcheck == nil || ops.kernel == nil {
		return
	}
	kernel := base.Materialization.Kernel
	kernel.Retire = []string{}
	tickCtx, cancel := context.WithTimeout(ctx, applyReconcileInterval)
	defer cancel()
	if err := ops.kernelPostcheck(tickCtx, kernel); err == nil {
		s.markKernelPlane(kernelPlanePresent)
		s.renewKernelNamesHold(tickCtx, kernel, ops.coreRunning != nil && ops.coreRunning())
		return
	}
	select {
	case <-tickCtx.Done():
		return
	case <-time.After(settle):
	}
	if err := ops.kernelPostcheck(tickCtx, kernel); err == nil {
		s.markKernelPlane(kernelPlanePresent) // a firmware rebuild in progress; its hook restored the plane
		return
	}
	s.markKernelPlane(kernelPlaneMissing)
	log.Printf("apply: the kernel routing plane is missing — reinstalling it")
	if err := ops.kernel(tickCtx, kernel, nil); err != nil {
		log.Printf("apply: kernel plane reinstall failed: %v", err)
		return
	}
	if err := ops.kernelPostcheck(tickCtx, kernel); err != nil {
		log.Printf("apply: kernel plane reinstalled but not verified: %v", err)
		return
	}
	if kernel.Ipset != nil {
		s.sweepLeakedFlows(tickCtx, kernel.Plan, *kernel.Ipset, true, "the reinstall")
	} else {
		// The nft plane classifies every packet by its destination, so a flow that left by the
		// provider while the plane was gone is marked again from its next packet. What keeps it on the
		// provider is its conntrack entry: the NAT binding made when it left that way (IPv4), and the
		// "direct" connmark the restore line re-adopts. The same flush an Apply runs, old plane = none.
		s.flushStaleFlows(nil, kernel.Plan)
	}
	s.markKernelPlane(kernelPlanePresent)
	log.Printf("apply: kernel routing plane reinstalled")
}

// currentNativeInterfaceBindings maps endpoint id → the device the applied plan runs it on (wr_* on
// OpenWrt; on Keenetic nwgN for a tunnel NDM created as WireguardN, the adopted link, the engine's
// wr_* or a compatibility wrtunN), so health and traffic attribution use the real names instead of
// guesses derived from the editable profile. The monitor pings through the device and reads its
// counters from sysfs, which know the kernel's name only: NDM's WireguardN is never a device.
// known=false means no native plan is applied, or the record cannot name a device; callers then keep
// the profile-derived behavior.
func (s *Server) currentNativeInterfaceBindings() (map[string]string, bool) {
	base := s.runningBaseline() // the devices the router runs, not a tested record being undone
	if base == nil {
		return nil, false
	}
	plan := base.Materialization.nativeTarget()
	if plan == nil {
		return nil, false
	}
	devices, err := nativeKernelDevices(plan)
	if err != nil {
		return nil, false
	}
	bindings := make(map[string]string)
	seenEndpoints := make(map[string]bool, len(plan.Decisions))
	seenInterfaces := make(map[string]bool)
	for _, decision := range plan.Decisions {
		if decision.EndpointID == "" || seenEndpoints[decision.EndpointID] {
			return nil, false
		}
		seenEndpoints[decision.EndpointID] = true
		if decision.Interface == "" {
			continue
		}
		device := decision.Interface
		if kernel := devices[decision.EndpointID]; kernel != "" {
			device = kernel
		}
		if seenInterfaces[device] {
			return nil, false
		}
		seenInterfaces[device] = true
		bindings[decision.EndpointID] = device
	}
	return bindings, true
}

// convergeAfterInstall re-executes the applied materialization once an engine the plan expects has
// arrived. It answers "the binary is here now — make the router match what was applied", which is the
// same question boot convergence answers, so it is the same code path.
//
// Reports false (with no error) when there is nothing to converge to: no applied revision, a record
// that predates the materialization, a demo instance, a Test whose rollback is outstanding, or a plan
// that does not run a core at all. In that last case the install genuinely changed nothing about the
// datapath, and saying so is better than re-executing a plan for effect.
func (s *Server) convergeAfterInstall(ctx context.Context) (bool, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	// Routing switched off: the binary is here, and it stays unused until routing is switched on.
	// Read under applyMu, which the switch holds while it turns routing off.
	if s.routingIsOff() {
		return false, nil
	}
	// What was applied is the Test while a window is open: converging the committed revision ran its
	// core and plane under a record and a panel that named the Test, and Keep then saved the Test.
	// A Test whose rollback failed part way runs as neither; Roll back finishes it.
	// The core guard stands in for the committed revision because the core could not run: the
	// install is what it waits for, and lifting it is this converge.
	if s.liveRevision() == nil && s.liveRollbackFailed() == nil && s.coreGuardRecordNow() != nil {
		if err := s.liftCoreGuardLocked(ctx, "sing-box was installed"); err != nil {
			return false, err
		}
		return true, nil
	}
	base := s.appliedBaseline()
	if base == nil || !base.Materialization.known() || s.liveRollbackFailed() != nil {
		return false, nil
	}
	if s.config().Demo || materializationIsDemo(&base.Materialization) {
		return false, nil
	}
	if base.Materialization.Core.Action != ExecutionEnsurePresent {
		return false, nil
	}
	if err := s.convergeLocked(ctx, base); err != nil {
		return false, err
	}
	return true, nil
}
