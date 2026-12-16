package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"
)

// Applying the saved configuration while WayHop's routing is switched off ({"switch_on": true}).
//
// Switching on re-executes the COMMITTED configuration. When that can no longer run (an engine it
// needs was removed since), switching on fails every time, and a plain Apply is refused while routing
// is off, so a saved configuration corrected for it had no way onto the router. An Apply that asks for
// it applies the saved configuration from the off state instead: the same pipeline (review, one
// capture, `sing-box check`, execution, postcheck, Save or Test), with three differences.
//
//   - The base it diffs against is the off state, not the committed configuration: what the router
//     carries while off is the committed revision's router-native tunnels (and those of a Test that
//     ran when routing went off, off.Leftover), its plugins, no core and no kernel plane. So the
//     native delta retires the kept tunnels the saved configuration no longer has, and the kernel
//     plane and the core are installed fresh, never as a change to a plane that is not there.
//   - It switches routing on only when it worked: the DNS page's chain is written again (as switching
//     on does, after the configuration is in), and the same record write that names the new revision
//     clears the switch. A failure removes whatever the attempt installed and leaves routing off with
//     the reason, the committed revision untouched.
//   - A Test made this way is undone by switching routing off again, not by restoring the committed
//     configuration, which was not running before it (liveFromOff).

// routingOffBaseline is the materialization the router carries while routing is off: the native
// ownership of the committed revision and of the leftover Test (both kept their tunnels), their
// plugins, and neither a core nor a kernel plane. nil when neither revision is known.
func routingOffBaseline(off *routingOffRecord, committed *appliedRevision, capture *executionNativeCaptureV1) *executionMaterializationV1 {
	var c *executionMaterializationV1
	if committed != nil && committed.Materialization.known() {
		c = &committed.Materialization
	}
	owned := c
	if off != nil && off.Leftover != nil && off.Leftover.Materialization.known() {
		owned = &off.Leftover.Materialization
		if c != nil {
			owned = ownershipBaseline(owned, c, capture)
		}
	}
	if owned == nil {
		return nil
	}
	base := *owned
	base.Core = executionCoreArtifactV1{Action: ExecutionEnsureAbsent}
	base.Kernel = executionKernelArtifactV1{Action: ExecutionEnsureAbsent, Retire: []string{}}
	return &base
}

// routingOffRemedy is the 409's remedy while routing is off: both ways back on.
const routingOffRemedy = "Switch routing on first (it restores the last applied configuration), then apply this change; " +
	"or apply the saved configuration as the switch-on (\"Apply and switch routing on\", " +
	"{\"switch_on\": true}): routing comes back with this configuration, and stays off if it fails."

// failApplyFromOff undoes a failed Apply that was to switch routing on from the off state: the
// attempt's planes go (its native objects back to what the off state kept, its core stopped, its kernel
// plane torn down), the routing of every revision the router may carry is removed as switching off
// does, and the switch stays off with the reason. The committed revision is not touched. Caller holds
// applyMu.
func (s *Server) failApplyFromOff(ctx context.Context, ops applyExecOps, off *routingOffRecord,
	base, m *executionMaterializationV1, rev string, mutated bool, stage string, cause error) *applyError {
	s.recordFailure(rev, cause)
	msg := "the saved configuration could not be applied to switch routing on: " + cause.Error()
	removed := true
	if mutated && !s.config().Demo {
		s.setStage("rollback")
		var errs []error
		var baseRev *appliedRevision
		if base != nil {
			baseRev = &appliedRevision{Rev: off.Rev, Materialization: *base}
		}
		// The attempt's native objects back to the kept set (and plugins, core and plane with them);
		// the routes that brings back for the kept tunnels go with the removal below.
		if _, err := s.rollbackTo(ctx, ops, baseRev, m); err != nil {
			errs = append(errs, fmt.Errorf("undo the attempt: %w", err))
		}
		attempt := &appliedRevision{Rev: rev, Materialization: *m}
		held, err := s.removeRoutingAndDNS(ctx, ops, attempt, off.Leftover, s.committedRevision())
		if err != nil {
			errs = append(errs, err)
		}
		off = withKillSwitchHeld(off, held)
		if err := errors.Join(errs...); err != nil {
			removed = false
			msg += "; removing what it installed failed as well: " + err.Error()
		} else {
			msg += " — what it installed was removed, so the router keeps routing on its own"
		}
		s.markKernelPlane(kernelPlaneUnknown)
	}
	s.publishRoutingOff(withRoutingError(off, msg), false)
	log.Printf("routing: %s", msg)
	rolledBack := removed
	remedy := "Read the detail, fix the cause and apply again; routing stays off until an Apply or the switch succeeds."
	if !removed {
		remedy = "Switch routing off again to retry the removal, then fix the cause named in the detail and apply again."
	}
	var stepErr *applyExecError
	detail := cause.Error()
	if errors.As(cause, &stepErr) {
		stage, detail = stepErr.Step, stepErr.Err.Error()
	}
	return &applyError{Status: http.StatusInternalServerError, Code: applyCodeApplyFailed, Stage: stage,
		Message:    "the " + stageLabel(stage) + " could not be applied; routing stays off",
		Detail:     outputTail(detail, 2048),
		RolledBack: &rolledBack, Remedy: remedy}
}

// rollbackLiveToOffLocked undoes live, a Test that switched routing on from the off state, by switching
// routing off again: the Test becomes the off state's leftover (its tunnels kept, retired by the next
// switch-on as any leftover Test's are) and the DNS chain in force is kept for that switch-on. It is
// routingOffLocked without closing the fail-safe window, whose own rollback this may be. The removal
// failing leaves routing off with the reason, as switching off does. Caller holds applyMu.
func (s *Server) rollbackLiveToOffLocked(ctx context.Context, live *appliedRevision, mark *liveFromOff, by string) error {
	s.setStage("routing_off")
	committed := s.committedRevision()
	off := &routingOffRecord{At: time.Now().Unix(), By: by, Leftover: live}
	if committed != nil {
		off.Rev = committed.Rev
	}
	chain, keepErr := s.keepDNSChain(mark.DNSChain)
	off.DNSChain = chain
	forward, fwdErr := s.keepDNSForward(mark.DNSForward)
	off.DNSForward = forward
	keepErr = errors.Join(keepErr, fwdErr)
	saveErr := s.publishRoutingOff(off, true)
	defer s.kickNativeResolver()
	defer s.kickFakeIP()
	if !s.config().Demo {
		held, rmErr := s.removeRoutingAndDNS(ctx, s.productionExecOps(), live, committed)
		err := errors.Join(rmErr, keepErr)
		s.markKernelPlane(kernelPlaneUnknown)
		if held {
			off = withKillSwitchHeld(off, held)
			saveErr = s.publishRoutingOff(off, false)
		}
		if err != nil {
			s.publishRoutingOff(withRoutingError(off, err.Error()), false)
			log.Printf("routing: the test that switched routing on was undone (%s), but part of its routing could not be removed: %v", by, err)
			return fmt.Errorf("routing is switched off again, but part of the tested routing could not be removed (switch routing off again to retry): %w", err)
		}
		s.flushStaleFlows(live.Materialization.kernelPlan(), nil)
	}
	log.Printf("routing: the test that switched routing on was undone (%s) — routing is off again", by)
	if saveErr != "" {
		return fmt.Errorf("routing is switched off again, but the switch could not be recorded: %s", saveErr)
	}
	return nil
}
