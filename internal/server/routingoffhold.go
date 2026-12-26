package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"

	"wayhop/internal/pbr"
)

// routingoffhold.go is the kill switch while WayHop's routing is switched off.
//
// The rule: with a kill switch on, traffic never goes to the provider directly, in any state, routing
// switched off included, whether from the panel, the Telegram bot, or a fail-safe rollback that
// switches it off again with nobody at the panel. Switching off is still the emergency switch it
// was for everything else: the core, the marks, the tunnels' routes and the DNS redirect go, and
// whatever is NOT kill-switched leaves straight through the provider. What the kill switch of the
// configuration that ran held stays held, by the part of it that does not depend on the plane:
//
//   - KeeneticOS: the backstop (pbr/backstop.go), its ip rules and its table of blackhole routes.
//     With the marks gone every forwarded LAN packet is unmarked, so the rules send each one bound for
//     a kill-switched destination into the table, where it is dropped. The plane's teardown runs
//     without the backstop's lines, so the hold never lapses; the install after it writes the rules
//     and the static prefixes again, which is also what puts them back after a reboot (boot re-asserts
//     the off state through the same removal). The addresses already learned for kill-switched names
//     stay in the table. The teardown writes them to the learned file first and keeps that file, so
//     the install after a reboot puts them back as well. Before WayHop starts, a hook with only the
//     backstop in it (syncOffHoldHook) holds the same from NDM's first firewall build.
//   - OpenWrt: the guard (pbr/guard_nft.go), a table of its own. The teardown leaves it, and the
//     install replaces it in one transaction with its off form: the kill-switched zones only (an
//     ordinary block list is released like any other list) and no broad names hold, which nothing
//     would renew and which would hold the whole LAN. Its boot copy says the same, so a reboot holds
//     from before WayHop starts.
//
// While the hold stands, routingoffkeep.go keeps it current: names resolved after routing went off
// are added, and on OpenWrt the learned addresses are renewed so their timeouts do not release them.
//
// Switching routing back on puts the plane back over the hold (the plane's own backstop or guard
// takes its place), then releases what the configuration now running does not own
// (releaseKillSwitchOffHold). Uninstall switches routing off without a hold: WayHop is leaving.

// killSwitchOffHold is how removeRouting keeps one plane's kill switch: teardown replaces the plain
// kernel teardown for every plane it takes down, sparing what holds; install (re)writes the hold once
// every plane is down.
type killSwitchOffHold struct {
	teardown func(context.Context, executionKernelArtifactV1) error
	install  func(context.Context) error
}

// killSwitchOffNote is what the panel's answer and the alerts say while the hold stands.
const killSwitchOffNote = "The kill-switched lists stay blocked while routing is off: their traffic is never sent to the provider."

// killSwitchOffAlertNote is killSwitchOffNote after a space when held, "" otherwise.
func killSwitchOffAlertNote(held bool) string {
	if !held {
		return ""
	}
	return " " + killSwitchOffNote
}

// withKillSwitchHeld is off with KillSwitchHeld replaced.
func withKillSwitchHeld(off *routingOffRecord, held bool) *routingOffRecord {
	if off == nil || off.KillSwitchHeld == held {
		return off
	}
	next := *off
	next.KillSwitchHeld = held
	return &next
}

type noKillSwitchOffHoldKey struct{}

// withoutKillSwitchOffHold marks ctx as a removal that keeps nothing (uninstall).
func withoutKillSwitchOffHold(ctx context.Context) context.Context {
	return context.WithValue(ctx, noKillSwitchOffHoldKey{}, true)
}

func killSwitchOffHoldWanted(ctx context.Context) bool {
	none, _ := ctx.Value(noKillSwitchOffHoldKey{}).(bool)
	return !none
}

// killSwitchOffHoldSource is the kernel plane of the configuration that ran: the first revision the
// removal is given that is known and not a demo (the Test left when routing went off, the core
// guard's form, then the committed one). nil when that revision has no kernel plane: its kill switch,
// if any, was the core's, and there is nothing without the core to hold it with.
func killSwitchOffHoldSource(revs ...*appliedRevision) *executionKernelArtifactV1 {
	if rev := killSwitchOffHoldRev(revs...); rev != nil {
		k := rev.Materialization.Kernel
		return &k
	}
	return nil
}

// killSwitchOffHoldRev is the revision killSwitchOffHoldSource takes the plane of, nil when it has none.
func killSwitchOffHoldRev(revs ...*appliedRevision) *appliedRevision {
	for _, rev := range revs {
		if rev == nil || materializationIsDemo(&rev.Materialization) || !rev.Materialization.known() {
			continue
		}
		k := rev.Materialization.Kernel
		if k.Action != ExecutionEnsurePresent || k.Plan == nil {
			return nil
		}
		return rev
	}
	return nil
}

// routingOffWouldHold reports whether switching routing off now would keep kill-switched lists
// blocked: the same source and hold routingOffLocked takes, asked ahead so the question and the
// status can say so.
func (s *Server) routingOffWouldHold() bool {
	var form *appliedRevision
	if g := s.coreGuardRecordNow(); g != nil {
		form = g.Form
	}
	src := killSwitchOffHoldSource(s.liveRevision(), form, s.committedRevision())
	return src != nil && s.killSwitchOffHoldFor(*src) != nil
}

// killSwitchOffHoldFor is the production hold for a plane, nil when it kill-switches nothing it can
// hold without the plane.
func (s *Server) killSwitchOffHoldFor(kernel executionKernelArtifactV1) *killSwitchOffHold {
	if s == nil || s.config().Demo || kernel.Action != ExecutionEnsurePresent || kernel.Plan == nil {
		return nil
	}
	plan := kernel.Plan
	if kernel.Ipset != nil {
		artifact := *kernel.Ipset
		io := keeneticKillSwitchOptions(artifact)
		if s.ksb.pref != 0 {
			io.BackstopPref = s.ksb.pref // where the backstop is now
		}
		ifaces := append(append([]string(nil), artifact.LANIfaces...), s.ksb.extra...)
		rules := plan.BackstopRulesFor(exactKernelOptions(), io, ifaces)
		if rules == "" {
			return nil // no backstop: nothing kill-switched that covers every device
		}
		return &killSwitchOffHold{
			teardown: s.kernelTeardownHolding,
			install: func(ctx context.Context) error {
				if err := s.runKSRules(ctx, artifact, rules); err != nil {
					return fmt.Errorf("the kill switch backstop's rules: %w", err)
				}
				// Added, never taken away: what the table holds beyond the static prefixes is the
				// addresses learned for kill-switched names, which must stay. The file the holding
				// teardown kept puts them back after a reboot.
				if err := s.ksb.sync(ctx, plan, io, s.learnedFileMembers(), ksBackstopMax(s.config()), true, true); err != nil {
					return fmt.Errorf("the kill switch backstop's routes: %w", err)
				}
				// A policy or an interface NDM has added since the Apply, then the same on flash for
				// the next boot. The hold stands already, so a failed write is only said.
				s.keepOffHoldRules(ctx, plan, artifact)
				if err := s.syncOffHoldHook(plan, artifact); err != nil {
					log.Printf("routing off: the kill switch hold is in place, but its boot hook was not written, so a reboot holds only once WayHop has started: %v", err)
				}
				return nil
			},
		}
	}
	off := plan.KillSwitchOffPlan()
	if off == nil {
		return nil
	}
	return &killSwitchOffHold{
		teardown: s.kernelTeardownHolding,
		install:  func(ctx context.Context) error { return s.loadOffGuard(ctx, kernel, off) },
	}
}

// offHoldHookMark is the line that tells the hold's hook from a plane's.
const offHoldHookMark = "# WayHop kill switch hold: routing is switched off, only the backstop is kept."

// isOffHoldHook reports whether the hook at path is the hold's.
func isOffHoldHook(path string) bool {
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), "\n"+offHoldHookMark+"\n")
}

// offHoldFiles is where the hold's hook and the restore file its boot fill reads are (tests: beside
// ksb.hookPath).
func (s *Server) offHoldFiles() (hook, restore string) {
	if s.ksb.hookPath != "" {
		return s.ksb.hookPath, s.ksb.hookPath + ".ipset"
	}
	return keeneticPBRHookPath, keeneticPBRRestorePath
}

// keepOffHoldRules is what the mirror does for the backstop's rules while routing is on
// (killswitchbackstop.go), for the hold: they stay ahead of a policy NDM adds and cover an interface that
// comes up. true when they changed. Caller holds applyMu.
func (s *Server) keepOffHoldRules(ctx context.Context, plan *pbr.Plan, artifact executionKernelIpsetArtifactV1) bool {
	pref, extra := s.ksb.pref, len(s.ksb.extra)
	s.keepBackstopAhead(ctx, plan, artifact)
	s.coverNewIfaces(ctx, plan, artifact)
	return s.ksb.pref != pref || len(s.ksb.extra) != extra
}

// syncOffHoldHook writes the hook that holds the kill-switched destinations from NDM's first firewall
// build after a reboot with routing off, and the restore file its boot fill reads the static ones from.
// Written only when changed. Caller holds applyMu.
func (s *Server) syncOffHoldHook(plan *pbr.Plan, artifact executionKernelIpsetArtifactV1) error {
	io := keeneticKillSwitchOptions(artifact)
	if s.ksb.pref != 0 {
		io.BackstopPref = s.ksb.pref
	}
	io.LANIfaces = append(append([]string(nil), artifact.LANIfaces...), s.ksb.extra...)
	body := plan.RenderKeeneticOffHold(exactKernelOptions(), io)
	if body == "" {
		return nil
	}
	preamble, err := keeneticPBRPreamble(artifact)
	if err != nil {
		return err
	}
	hook, err := renderKeeneticPBRHook([]byte(offHoldHookMark + "\n" + preamble + body))
	if err != nil {
		return err
	}
	hookPath, restorePath := s.offHoldFiles()
	if _, err := replaceFileIfChanged(restorePath, keeneticBootRestoreFile(artifact), keeneticPBRConfPerm); err != nil {
		return err
	}
	_, err = replaceFileIfChanged(hookPath, []byte(hook), keeneticPBRHookPerm)
	return err
}

// removeOffHoldHook takes the hold's hook and its restore file away; a plane's hook is not touched.
func (s *Server) removeOffHoldHook() {
	hookPath, restorePath := s.offHoldFiles()
	if !isOffHoldHook(hookPath) {
		return
	}
	for _, p := range []string{hookPath, restorePath} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			log.Printf("routing: switched on; the kill switch hold's file was not removed: %v", err)
		}
	}
}

// offGuardProgram is the guard routing off keeps for off (pbr.Plan.KillSwitchOffPlan): the plan's
// own, without the broad names hold.
func (s *Server) offGuardProgram(off *pbr.Plan) string {
	hold := s.namesHold(off)
	hold.Seconds = 0
	return off.RenderNftGuardWith(hold)
}

// loadOffGuard replaces the nft guard with its off form, in one transaction with the learned
// addresses of the kill-switched names, and makes its boot copy say the same.
func (s *Server) loadOffGuard(ctx context.Context, kernel executionKernelArtifactV1, off *pbr.Plan) error {
	guard := s.offGuardProgram(off)
	if guard == "" {
		return nil
	}
	adapter, err := newExactKernelAdapter(kernelTeardownRunner(kernel))
	if err != nil {
		return err
	}
	adapter.learned = s.learnedNamesProgram
	adapter.guardTx = &s.ksGuardTx
	if err := adapter.loadGuard(ctx, guard, off); err != nil {
		return fmt.Errorf("the kill switch guard: %w", err)
	}
	s.syncBootGuardProgram(off, guard+pbr.GuardProofProgram(guard))
	return nil
}

// releaseKillSwitchOffHold takes away, once routing is on again, what the off state's hold left and
// the configuration now running does not own. A plane of the same kind owns it already: on KeeneticOS
// its program rewrote the backstop's rules and its sync made the table its own (a rule of the hold
// for an interface it does not name looks into that table for unmarked traffic only, as its own
// do); on OpenWrt its load replaced the guard, or dropped it when it guards nothing. Without such a
// plane the table is emptied and the rules go (KeeneticOS), or the guard and its boot copy go
// (OpenWrt). Failures are logged: routing is on either way.
//
// A record that says "not held" is not proof: a hold that stood and could not be put in again at a later
// start is recorded so, with its hook, rules and routes (or its guard and the boot copy) still there.
func (s *Server) releaseKillSwitchOffHold(ctx context.Context, off *routingOffRecord, committed *appliedRevision) {
	if s == nil || off == nil || s.config().Demo {
		return
	}
	source := killSwitchOffHoldSource(off.runRevs(committed)...)
	if !off.KillSwitchHeld && (source == nil || s.killSwitchOffHoldFor(*source) == nil) {
		return
	}
	var running *executionKernelArtifactV1
	if base := s.supervisedBaseline(); base != nil && base.Materialization.known() &&
		base.Materialization.Kernel.Action == ExecutionEnsurePresent {
		k := base.Materialization.Kernel
		running = &k
	}
	if running == nil || running.Ipset == nil {
		s.removeOffHoldHook() // a KeeneticOS plane has written its own over it
	}
	switch {
	case source == nil:
		log.Printf("routing: switched on; the plane the kill switch was held for is no longer on record, so its hold was left to the configuration now running")
	case source.Ipset != nil:
		if running != nil && running.Ipset != nil {
			return
		}
		io := keeneticKillSwitchOptions(*source.Ipset)
		if s.ksb.pref != 0 {
			io.BackstopPref = s.ksb.pref
		}
		ifaces := append(append([]string(nil), source.Ipset.LANIfaces...), s.ksb.extra...)
		if program := source.Plan.BackstopRulesTeardownFor(exactKernelOptions(), io, ifaces); program != "" {
			if err := s.runKSRules(ctx, *source.Ipset, program); err != nil {
				log.Printf("routing: switched on; the kill switch hold's rules were not removed: %v", err)
			}
		}
		s.clearKillSwitchBackstop(ctx)
		s.removeLearnedFile()
	default:
		if running != nil && running.Ipset == nil {
			return
		}
		adapter, err := newExactKernelAdapter(kernelTeardownRunner(*source))
		if err == nil {
			err = adapter.dropGuard(ctx)
		}
		if err != nil {
			log.Printf("routing: switched on; the kill switch hold's guard was not removed: %v", err)
		}
		s.syncBootGuard(nil)
	}
}
