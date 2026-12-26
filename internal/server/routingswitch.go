package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"time"

	"wayhop/internal/nativedns"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// The routing switch turns WayHop's routing off and back on without touching its configuration.
//
// Off means the router routes as if WayHop were not installed: everything WayHop CAPTURES or
// STEERS traffic with is removed, so every LAN client goes out through the router's own WAN.
//
//   - sing-box is stopped. It is the capture engine: its TUN, the auto_route rules and the
//     auto_redirect table it installs, its DNS hijack and every proxy outbound go with it (a
//     Keenetic compatibility TUN, wrtun0, is a capture device in the same sense).
//   - The kernel plane is torn down: the nftables table, the fwmark ip rules and per-egress tables
//     on OpenWrt; the ipset/iptables marks, the DNS REDIRECT and the DoT/DoH refusals, the
//     netfilter.d re-assert hook and the dnsmasq ipset= file on KeeneticOS (whose resolver is then
//     restarted). The redirect and the refusals sit in chains NDM owns, so the teardown deletes
//     them by name whatever the plane's own switches were; for a plane recorded before it did
// the executor adds those deletes from the plane's own program
//     (keeneticTeardownProgram).
//   - The DNS page's dnsmasq upstream chain on KeeneticOS, whose rows are bound to the tunnels: the
//     router's own upstreams go back and the rows are kept in the record (routingswitchdns.go).
//   - A native plan's routing is removed and its tunnels are kept: on KeeneticOS its `ip route`s go
//     and the `ip global` ladder is lowered below the router's own connections, then saved so a
//     reboot does not bring them back from flash; OpenWrt tunnels carry no routes of their own.
//
// Kept, deliberately: the tunnels WayHop owns (native WireguardN / wr_* interfaces and the
// AmneziaWG engine plugin). They stay up and carry nothing, so switching on is a commit rather
// than a reconnect. Nothing WayHop does not own is touched — the only router-owned settings edited
// are the `ip global` numbers WayHop itself raised. The panel, the bot, health checks and the
// engine supervisor keep running.
//
// On restores exactly the COMMITTED configuration: the materialization recorded in apply-state.json,
// re-executed the way boot does (converge). Saved-but-unapplied edits stay pending, and a plain Apply
// is refused while routing is off (it would switch routing back on as a side effect). The other way on
// is an Apply that asks for it ({"switch_on": true}, applyoff.go): the SAVED configuration is applied
// from the off state, for a committed one that can no longer run (an engine removed since). It clears
// the switch only when it worked; a Test made that way is undone by switching routing off again.
//
// The state is persisted in apply-state.json (see applyStateRecord.RoutingOff) BEFORE anything is
// removed, so a daemon that dies half way boots into the off state and finishes the job, and every
// loop that would "repair" routing reads it: boot converge, the kernel-plane reconcile, the routing
// lists' failover, the post-install converge, the package manager's core restore, and the fail-safe
// (whose window is disarmed). Turning routing off works with a crashed core or a broken saved
// configuration: it never generates anything, it only removes what the record says was installed,
// and each part is removed whatever happened to the one before. Every failure is reported and kept
// in the record (the panel's banner shows it); switching on that fails removes what it restored, so
// the router is never left half way.

// Who switched routing; recorded and shown.
const (
	routingByPanel    = "panel"
	routingByTelegram = "telegram"
	// routingByRollback: a Test that switched routing on was undone, which switches it off again.
	routingByRollback = "rollback"
)

// routingSwitchTimeout bounds one switch. The switch runs detached from the request that asked for
// it: a closed browser tab must not leave the router half way through.
const routingSwitchTimeout = 2 * time.Minute

// routingBootRetry is how long the boot re-assertion waits before its one retry (NDM's CLI can be
// unreachable for a while after KeeneticOS starts).
const routingBootRetry = 30 * time.Second

// Routing switch codes.
const (
	routingCodeOff        = "ROUTING_OFF"
	routingCodeIncomplete = "ROUTING_INCOMPLETE"
)

// routingOffRecord is the persisted off state. Published values are immutable: changes replace it.
type routingOffRecord struct {
	At int64  `json:"at"`
	By string `json:"by"`
	// Rev is the committed revision switching on restores, for display; switching on always reads
	// the record's committed revision at that moment.
	Rev string `json:"rev,omitempty"`
	// Leftover is the unsaved (Test) state that ran when routing was switched off. Its routing was
	// removed with the rest and its window closed; switching on reconciles it away (as a rollback
	// would) so the tunnels only it created do not outlive it.
	Leftover *appliedRevision `json:"leftover,omitempty"`
	// LeftoverUndone: Leftover is a Test that switched routing on from the off state and was undone. The
	// kill switch's hold is the saved configuration's again, as before that Test (runRevs).
	LeftoverUndone bool `json:"leftover_undone,omitempty"`
	// DNSChain is the DNS page's dnsmasq upstream chain (KeeneticOS) that was in force when routing
	// was switched off; the router's own upstreams replace it while off and switching on writes it
	// again. Empty: there was none.
	DNSChain []nativedns.ChainRow `json:"dns_chain,omitempty"`
	// DNSForward is OpenWrt dnsmasq's forward to WayHop's resolver, set aside while routing is off
	// (routingswitchdns.go) and put back by switching on. nil: there was none.
	DNSForward *nativedns.OpenWrtForward `json:"dns_forward,omitempty"`
	// Error is why the last attempt to remove or restore routing did not fully succeed; "" = clean.
	Error string `json:"error,omitempty"`
	// KillSwitchHeld says the kill-switched lists of the configuration that ran stay blocked while
	// routing is off (routingoffhold.go): their traffic is never sent to the provider. Absent in a
	// record written by an earlier build, which kept nothing.
	KillSwitchHeld bool `json:"kill_switch_held,omitempty"`
}

// runRevs are the revisions the router may carry while off, the one the kill switch's hold is taken from
// first: the Test that ran when routing went off, or the saved ones where that Test was undone.
func (off *routingOffRecord) runRevs(saved ...*appliedRevision) []*appliedRevision {
	if off.LeftoverUndone {
		return append(append([]*appliedRevision{}, saved...), off.Leftover)
	}
	return append([]*appliedRevision{off.Leftover}, saved...)
}

// routingSwitchView is the switch as the panel and the bot see it.
type routingSwitchView struct {
	Enabled bool   `json:"enabled"`
	Since   int64  `json:"since,omitempty"`
	By      string `json:"by,omitempty"`
	Error   string `json:"error,omitempty"`
	// KillSwitchHeld and Note: routing is off and the kill-switched lists stay blocked.
	KillSwitchHeld bool   `json:"kill_switch_held,omitempty"`
	Note           string `json:"note,omitempty"`
	// KillSwitchWouldHold: routing is on, and switching it off would keep the kill-switched lists
	// blocked, so the question before it can say so.
	KillSwitchWouldHold bool `json:"kill_switch_would_hold,omitempty"`
	// Restorable says a committed configuration exists for switching on to restore.
	Restorable bool `json:"restorable"`
	// ProxyOnly: on this router the routing mode only offers a proxy, so a device that is not set to use
	// it goes straight out, whatever the default rule says. On OpenWrt that is mixed, which "auto" picks
	// when the gateway setting is off; on KeeneticOS mixed and tun, with a list the router's own routes
	// cannot express (keeneticListsMiss).
	ProxyOnly bool `json:"proxy_only,omitempty"`
	// SuggestMode goes with ProxyOnly: the routing mode this router can take to send every device's lists
	// through their tunnels. fast where the router's dnsmasq can fill the kernel's sets, else hybrid.
	SuggestMode string `json:"suggest_mode,omitempty"`
	// SuggestCore says SuggestMode sends all traffic through the proxy core, so it needs sing-box whatever
	// the connections are. KeeneticOS's hybrid does not.
	SuggestCore bool `json:"suggest_core,omitempty"`
	// MixedMisses says on KeeneticOS, in any mode: these lists would reach no device in mixed (or tun).
	MixedMisses bool `json:"mixed_misses,omitempty"`
}

func (s *Server) routingOffRecord() *routingOffRecord {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	return s.stateLocked().RoutingOff
}

// routingIsOff reports whether WayHop's routing is switched off.
func (s *Server) routingIsOff() bool { return s.routingOffRecord() != nil }

func (s *Server) routingSwitchView() routingSwitchView {
	v := s.routingSwitchViewLocked()
	if v.Enabled {
		v.KillSwitchWouldHold = s.routingOffWouldHold() // reads the revisions under the same lock: after it
	}
	return v
}

func (s *Server) routingSwitchViewLocked() routingSwitchView {
	cfg := s.config()
	var v routingSwitchView
	switch mode, plat := desiredRoutingMode(cfg), s.detectedPlatform(); {
	case cfg.Demo:
	case plat == platform.OpenWrt && mode == "mixed":
		v.ProxyOnly, v.SuggestMode, v.SuggestCore = true, "hybrid", true
		if s.dnsmasqNftset(context.Background()) > 0 {
			v.SuggestMode, v.SuggestCore = "fast", false
		}
	case plat == platform.Keenetic:
		prof, routes := s.store.Profile(), mode == "mixed" || mode == "tun"
		if !routes {
			mode = "mixed"
		}
		if v.MixedMisses = s.keeneticListsMiss(cfg, &prof, mode); v.MixedMisses && routes {
			v.ProxyOnly, v.SuggestMode = true, "hybrid"
		}
	}
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	v.Enabled, v.Restorable = rec.RoutingOff == nil, rec.Committed != nil && rec.Committed.Materialization.known()
	if off := rec.RoutingOff; off != nil {
		v.Since, v.By, v.Error = off.At, off.By, off.Error
		if off.KillSwitchHeld {
			v.KillSwitchHeld, v.Note = true, killSwitchOffNote
		}
	}
	return v
}

// publishRoutingOff records off as the switch's state. dropLive also takes the unsaved (Test) state
// out of the record — the caller has moved it into off.Leftover. Returns the persistence failure,
// "" when the record reached the disk.
func (s *Server) publishRoutingOff(off *routingOffRecord, dropLive bool) string {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	rec.RoutingOff = off
	if dropLive {
		rec.Live = nil
		rec.RollbackOutstanding = nil
		rec.LiveFromOff = nil
		if rec.InFlight != nil && rec.InFlight.Target == nil {
			rec.InFlight = nil // one that says what to undo stays until removeForOffLocked has undone it
		}
	}
	s.persistLocked()
	return s.applyState.saveErr
}

// publishRoutingOn clears the switch. Returns the persistence failure, "" when it reached the disk.
func (s *Server) publishRoutingOn() string {
	defer s.kickEngineCheck() // skipped while routing was off
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	s.stateLocked().RoutingOff = nil
	s.persistLocked()
	return s.applyState.saveErr
}

// withRoutingError is off with its Error replaced.
func withRoutingError(off *routingOffRecord, msg string) *routingOffRecord {
	next := *off
	next.Error = msg
	return &next
}

// setRouting switches WayHop's routing on (enabled) or off, for the panel and the bot alike. It
// answers with the switch's state afterwards, and an error the caller reports as it stands.
func (s *Server) setRouting(ctx context.Context, enabled bool, by string) (routingSwitchView, *applyError) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), routingSwitchTimeout)
	defer cancel()
	if !s.lockApply(ctx) {
		return s.routingSwitchView(), &applyError{Status: http.StatusServiceUnavailable, Code: applyCodeBusy,
			Message: "an Apply is still running", Remedy: "Wait for it to finish and try again."}
	}
	defer s.applyMu.Unlock()
	defer s.setStage("")
	var err *applyError
	if enabled {
		err = s.routingOnLocked(ctx, by)
	} else {
		err = s.routingOffLocked(ctx, by)
	}
	return s.routingSwitchView(), err
}

// routingOffLocked switches routing off. Switching off what is already off runs the removal again,
// which is how a removal that failed part way is retried. Caller holds applyMu.
func (s *Server) routingOffLocked(ctx context.Context, by string) *applyError {
	s.setStage("routing_off")
	// No fail-safe window may outlive this. Its rollback would re-install the committed configuration
	// — what is being removed — and its check, armed for a core this stops, would read the stop as
	// an outage and escalate towards a reboot. Disarm supersedes its epoch, so a rollback already
	// dispatched and waiting for applyMu skips when it gets it.
	if s.failsafe != nil && s.failsafe.Disarm() {
		log.Printf("routing: the fail-safe window was closed — routing is being switched off")
	}
	prev := s.routingOffRecord()
	live := s.liveRevision()
	committed := s.committedRevision()
	off := &routingOffRecord{At: time.Now().Unix(), By: by}
	var keptChain []nativedns.ChainRow
	var keptForward *nativedns.OpenWrtForward
	if prev != nil {
		off.At, off.By, off.Leftover, keptChain, keptForward = prev.At, prev.By, prev.Leftover, prev.DNSChain, prev.DNSForward
		off.LeftoverUndone = prev.LeftoverUndone
		off.KillSwitchHeld = prev.KillSwitchHeld // it stands until the removal below says otherwise
	}
	if live != nil {
		off.Leftover, off.LeftoverUndone = live, false
	}
	if committed != nil {
		off.Rev = committed.Rev
	}
	// What switching on writes back goes into the record with it.
	chain, keepErr := s.keepDNSChain(keptChain)
	off.DNSChain = chain
	forward, fwdErr := s.keepDNSForward(keptForward)
	off.DNSForward = forward
	keepErr = errors.Join(keepErr, fwdErr)
	// The intent goes to disk before anything is removed (see the file comment).
	saveErr := s.publishRoutingOff(off, true)
	if by == routingByUninstall {
		// WayHop is leaving: nothing of it may stay behind, the kill switch's hold included.
		ctx = withoutKillSwitchOffHold(ctx)
	}
	if !s.config().Demo {
		// The core guard's core-free form is what runs in the committed revision's place: its plane goes
		// too. The guard is dropped once that removal worked (switching on judges the core afresh); a
		// removal that failed keeps it, so the retry removes the form again.
		var form *appliedRevision
		if g := s.coreGuardRecordNow(); g != nil {
			form = g.Form
		}
		held, rmErr := s.removeForOffLocked(ctx, s.productionExecOps(), off, off.runRevs(form, committed)...)
		err := errors.Join(rmErr, keepErr)
		off = withKillSwitchHeld(off, held)
		if err == nil {
			s.publishCoreGuard(nil)
		}
		s.markKernelPlane(kernelPlaneUnknown)
		if err != nil {
			msg := err.Error()
			s.publishRoutingOff(withRoutingError(off, msg), false)
			log.Printf("routing: switched off by %s, but part of WayHop's routing could not be removed: %v", by, err)
			s.alert("⚠️ WayHop: routing was switched off (" + by + "), but part of it could not be removed: " + outputTail(msg, 300) + killSwitchOffAlertNote(held))
			return &applyError{Status: http.StatusInternalServerError, Code: routingCodeIncomplete,
				Message: "routing is switched off, but part of WayHop's routing could not be removed",
				Detail:  outputTail(msg, 2048),
				Remedy:  "Read the detail, then switch routing off again to retry; until it succeeds some traffic may still follow WayHop's routes."}
		}
		if (prev != nil && prev.Error != "") || off.KillSwitchHeld != (prev != nil && prev.KillSwitchHeld) {
			saveErr = s.publishRoutingOff(off, false)
		}
		// With the plane gone a tunnel-marked flow would leave by the WAN under its tunnel's NAT
		// binding, dead but kept alive by its own retries; drop it so it reconnects.
		was := off.Leftover
		if was == nil {
			was = form // the plane the router ran in the committed revision's place
		}
		if was == nil {
			was = committed
		}
		if was != nil {
			s.flushStaleFlows(was.Materialization.kernelPlan(), nil)
		}
	}
	if off.KillSwitchHeld {
		log.Printf("routing: switched off by %s — the router routes on its own; the kill-switched lists stay blocked", by)
	} else {
		log.Printf("routing: switched off by %s — the router routes on its own", by)
	}
	if prev == nil {
		if off.KillSwitchHeld {
			s.alert("WayHop: routing was switched off (" + by + ") — traffic goes straight out through the WAN, except the kill-switched lists, which stay blocked: their traffic is never sent to the provider.")
		} else {
			s.alert("WayHop: routing was switched off (" + by + ") — all traffic goes straight out through the WAN.")
		}
	}
	if saveErr != "" {
		return &applyError{Status: http.StatusInternalServerError, Code: routingCodeIncomplete,
			Message: "routing is switched off, but the switch could not be recorded — a restart would switch it back on",
			Detail:  saveErr, Remedy: "Free space in the configuration directory, then switch routing off again."}
	}
	return nil
}

// routingOnLocked switches routing back on: the committed configuration is re-executed and the
// switch is cleared. On failure everything the attempt restored is removed again and the switch
// stays off with the reason. Caller holds applyMu.
func (s *Server) routingOnLocked(ctx context.Context, by string) *applyError {
	off := s.routingOffRecord()
	if off == nil {
		return nil // already on
	}
	s.setStage("routing_on")
	committed := s.committedRevision()
	ops := s.productionExecOps()
	committedRuns := committed != nil && committed.Materialization.known() &&
		!materializationIsDemo(&committed.Materialization)
	leftover := off.Leftover != nil && off.Leftover.Materialization.known() &&
		!materializationIsDemo(&off.Leftover.Materialization)
	chain := len(off.DNSChain) > 0
	forward := off.DNSForward != nil
	var leftoverErr error
	var stays *appliedRevision // whose tunnels leftoverErr says are still there
	unfinished := s.unfinishedApply()
	if !s.config().Demo && (committedRuns || leftover || chain || forward || unfinished != nil) {
		var err error
		if unfinished != nil {
			// What an earlier attempt to switch on left goes first: over it the committed configuration
			// may not go in at all (on OpenWrt its plan refuses the values that attempt wrote).
			if _, err = s.removeForOffLocked(ctx, ops, off, off.runRevs(committed)...); err != nil && onlyNativeLeftover(err) {
				leftoverErr, stays, err = err, unfinished, nil // as the leftover Test's below
			}
		}
		if err != nil {
			// reported below; routing stays off
		} else if leftover {
			// A Test state was running when routing went off: the committed configuration goes back
			// over it the way a rollback does, so the tunnels only the tested one created are retired
			// (with no committed configuration at all, that is all of them).
			if _, err = s.rollbackTo(ctx, ops, committed, &off.Leftover.Materialization); err != nil && onlyNativeLeftover(err) {
				// The committed configuration runs; only the Test's own router-native objects could not
				// be removed. Keeping routing off for that left no way out: an Apply is refused while
				// it is off, and every switch-on retried the same removal. Routing goes on and the
				// leftover stays on record as an outstanding rollback, which Roll back retries.
				leftoverErr, stays, err = err, off.Leftover, nil
			}
		} else if committedRuns && s.coreGuardWantedLocked(committed) &&
			s.engageCoreGuardQuietLocked(ctx, committed, coreGuardAbsent) == nil {
			// The committed revision needs a core that cannot run: switching on ran its core-free form
			// (the core guard) rather than failing at the core step and staying off. When there is no
			// such form, the converge below goes ahead as before.
		} else if committedRuns {
			if err = s.convergeLocked(ctx, committed); err == nil {
				s.flushStaleFlows(nil, committed.Materialization.kernelPlan())
			}
		}
		// The DNS chain last: a row may name WayHop's own resolver, which only the restored
		// configuration runs.
		if err == nil && chain {
			err = s.restoreDNSChain(ctx, off.DNSChain)
		}
		if err == nil && forward {
			err = s.restoreDNSForwardFor(ctx, off.DNSForward, nil)
		}
		if err != nil {
			msg := "routing could not be switched back on: " + err.Error()
			if chain || forward {
				s.stopNativeResolver() // started for the chain's trial; routing stays off
			}
			var form *appliedRevision
			if g := s.coreGuardRecordNow(); g != nil {
				form = g.Form // switching on ran the core guard's form: it goes again too
			}
			held, rmErr := s.removeRoutingAndDNS(ctx, ops, off.runRevs(form, committed)...)
			off = withKillSwitchHeld(off, held)
			if rmErr == nil {
				s.publishCoreGuard(nil)
			}
			if rmErr != nil {
				msg += "; removing what was restored failed as well: " + rmErr.Error()
			} else {
				msg += " — WayHop's routing was removed again, so the router keeps routing on its own"
			}
			s.markKernelPlane(kernelPlaneUnknown)
			s.publishRoutingOff(withRoutingError(off, msg), false)
			log.Printf("routing: %s (asked by %s)", msg, by)
			return &applyError{Status: http.StatusInternalServerError, Code: applyCodeApplyFailed,
				Message: "routing could not be switched back on; it stays off",
				Detail:  outputTail(err.Error(), 2048),
				Remedy:  "Fix the cause named in the detail (a missing engine can be reinstalled from Components) and switch routing on again."}
		}
		// The native state the commit just put back becomes the startup configuration again. A failure
		// here leaves routing on and working; a reboot would only boot into the off state's native
		// config, which the next boot converge then corrects.
		var target *nativeplan.Plan
		if committedRuns {
			target = committed.Materialization.nativeTarget()
		}
		if target != nil && ops.nativeRoutingSave != nil {
			if err := ops.nativeRoutingSave(ctx, *target); err != nil {
				log.Printf("routing: switched on, but the router-native configuration could not be saved: %v", err)
			}
		}
	}
	// The configuration runs again with its own kill switch: what the off state's hold left that it
	// does not own goes.
	s.releaseKillSwitchOffHold(ctx, off, committed)
	saveErr := s.publishRoutingOn()
	note := ""
	if leftoverErr != nil {
		// Status and the bot show the mark, and Keep is refused, as after any rollback that failed part way.
		if stays == unfinished {
			s.clearInFlight() // it becomes the live state instead
		}
		s.noteLiveRollbackOutstanding(stays, rollbackPlaneCommitted, leftoverErr)
		note = " Part of the test configuration left from before could not be removed (" +
			outputTail(leftoverErr.Error(), 300) + "); Roll back retries it."
	}
	if saveErr != "" {
		log.Printf("routing: switched on, but the switch could not be recorded (%s) — a restart would switch it off again", saveErr)
		return &applyError{Status: http.StatusInternalServerError, Code: routingCodeIncomplete,
			Message: "routing is switched on, but the switch could not be recorded — a restart would switch it off again",
			Detail:  saveErr, Remedy: "Free space in the configuration directory, then switch routing on again."}
	}
	log.Printf("routing: switched on by %s%s", by, note)
	s.alert("WayHop: routing was switched back on (" + by + ")." + note)
	return nil
}

// removeRouting takes WayHop's capture and policy routing off the router: the core (and with it
// its TUN), then, for each revision that may have left routing behind (the leftover Test state
// first, then the committed one), its kernel plane and its native routing. Plugins and native
// interfaces are left running. Every part is removed whatever happened to the one before — a
// crashed core or an unreadable plane does not keep the rest in place — and the failures are joined.
//
// With a kill switch on in the plane that ran (the first known revision), what holds its destinations
// without the plane is kept and then (re)installed (routingoffhold.go); held reports that it was.
func removeRouting(ctx context.Context, ops applyExecOps, revs ...*appliedRevision) (held bool, err error) {
	var errs []error
	var hold *killSwitchOffHold
	if ops.killSwitchOffHold != nil && killSwitchOffHoldWanted(ctx) {
		if source := killSwitchOffHoldSource(revs...); source != nil {
			hold = ops.killSwitchOffHold(*source)
		}
	}
	kernelTeardown := ops.kernelTeardown
	if hold != nil && hold.teardown != nil {
		kernelTeardown = hold.teardown
	}
	if ops.core == nil {
		errs = append(errs, errors.New("stop sing-box: the core adapter is unavailable"))
	} else if err := ops.core(ctx, executionCoreArtifactV1{Action: ExecutionEnsureAbsent}); err != nil {
		errs = append(errs, fmt.Errorf("stop sing-box: %w", err))
	}
	for _, rev := range revs {
		if rev == nil {
			continue
		}
		m := &rev.Materialization
		if materializationIsDemo(m) {
			continue
		}
		if !m.known() {
			errs = append(errs, fmt.Errorf("the applied configuration %s predates WayHop's apply record, so the kernel routing it may have installed is not known and was not removed — apply once with routing on to bring the record up to date", rev.Rev))
			continue
		}
		if m.Kernel.Action == ExecutionEnsurePresent {
			if kernelTeardown == nil {
				errs = append(errs, errors.New("kernel routing plane: the kernel adapter is unavailable"))
			} else {
				if err := kernelTeardown(ctx, m.Kernel); err != nil {
					errs = append(errs, fmt.Errorf("kernel routing plane: %w", err))
				}
				// The Keenetic teardown removes the plane's dnsmasq file before its program runs, so
				// the resolver is restarted even when the program failed: left running, it would keep
				// the removed file's forwards and set fills until its next restart.
				if ops.resolverReload != nil {
					if err := ops.resolverReload(ctx, m.Kernel); err != nil {
						errs = append(errs, fmt.Errorf("restart the resolver: %w", err))
					}
				}
			}
		}
		if target := m.nativeTarget(); target != nil {
			if ops.nativeRoutingOff == nil {
				errs = append(errs, errors.New("router-native routing: this daemon has no native (UCI/NDM) adapter"))
				continue
			}
			changed, err := ops.nativeRoutingOff(ctx, *target)
			if err != nil {
				errs = append(errs, fmt.Errorf("router-native routing: %w", err))
			}
			if changed && ops.nativeRoutingSave != nil {
				if err := ops.nativeRoutingSave(ctx, *target); err != nil {
					errs = append(errs, fmt.Errorf("save the router-native configuration: %w", err))
				}
			}
		}
	}
	// Last, once every plane is down: a teardown of another revision's plane must not take it away.
	if hold != nil && hold.install != nil {
		if err := hold.install(ctx); err != nil {
			errs = append(errs, fmt.Errorf("keep the kill-switched lists blocked: %w", err))
		} else {
			held = true
		}
	}
	if ops.coreRunning != nil && ops.coreRunning() {
		errs = append(errs, errors.New("sing-box is still running"))
	}
	return held, errors.Join(errs...)
}

// enforceRoutingOffOnBoot re-asserts the off state when the daemon starts with routing switched off:
// nothing is converged, and whatever of WayHop's routing the router still carries (a plane a crash
// left half removed, a native state a reboot brought back from flash) is removed. Idempotent: on a
// router already in the off state it changes nothing. Retried once; never fatal.
func (s *Server) enforceRoutingOffOnBoot(ctx context.Context) {
	if s.config().Demo {
		log.Printf("routing: switched off — not converging (demo: nothing to remove)")
		return
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if ctx.Err() != nil {
			return
		}
		err := s.reassertRoutingOff(ctx)
		if err == nil {
			log.Printf("routing: switched off — not converging; the router routes on its own")
			return
		}
		log.Printf("routing: switched off, but re-asserting it failed (attempt %d): %v", attempt, err)
		if attempt == 1 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(routingBootRetry):
			}
		}
	}
}

// reassertRoutingOff is one pass of enforceRoutingOffOnBoot, under applyMu.
func (s *Server) reassertRoutingOff(ctx context.Context) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	off := s.routingOffRecord()
	if off == nil {
		return nil // switched on meanwhile
	}
	tctx, cancel := context.WithTimeout(ctx, routingSwitchTimeout)
	defer cancel()
	// A chain in force now (written back by hand, or a restore that failed) is kept before it goes.
	chain, keepErr := s.keepDNSChain(off.DNSChain)
	forward, fwdErr := s.keepDNSForward(off.DNSForward)
	keepErr = errors.Join(keepErr, fwdErr)
	if !slices.Equal(chain, off.DNSChain) || forward != off.DNSForward {
		off = withDNSForward(withDNSChain(off, chain), forward)
		s.publishRoutingOff(off, false)
	}
	held, rmErr := s.removeForOffLocked(tctx, s.productionExecOps(), off, off.runRevs(s.committedRevision())...)
	err := errors.Join(rmErr, keepErr)
	s.markKernelPlane(kernelPlaneUnknown)
	changed := held != off.KillSwitchHeld
	off = withKillSwitchHeld(off, held)
	switch {
	case err != nil:
		s.publishRoutingOff(withRoutingError(off, err.Error()), false)
	case off.Error != "" || changed:
		s.publishRoutingOff(withRoutingError(off, ""), false)
	}
	return err
}

// handleRoutingSwitchGet is GET /api/routing/switch.
func (s *Server) handleRoutingSwitchGet(w http.ResponseWriter, _ *http.Request) {
	writeJSONNoStore(w, http.StatusOK, map[string]any{"routing": s.routingSwitchView()})
}

// handleRoutingSwitchSet is POST /api/routing/switch with {"enabled": true|false}. Session and CSRF
// are enforced by the route table and the middleware like every other mutation.
func (s *Server) handleRoutingSwitchSet(w http.ResponseWriter, r *http.Request) {
	var body enabledBody
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.Enabled == nil {
		writeJSONNoStore(w, http.StatusBadRequest, map[string]any{"code": applyCodeInvalidRequest,
			"error": enabledBodyWanted})
		return
	}
	view, err := s.setRouting(r.Context(), *body.Enabled, routingByPanel)
	if err != nil {
		resp := err.body()
		resp["routing"] = view
		writeJSONNoStore(w, err.Status, resp)
		return
	}
	writeJSONNoStore(w, http.StatusOK, map[string]any{"routing": view})
}
