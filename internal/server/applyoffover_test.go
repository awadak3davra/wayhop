package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
)

// An Apply that is to switch routing on goes ahead over an earlier one that could not be undone, and then
// fails too: refused before it changed anything, or part way. What the earlier one left was forgotten with
// it, so its tunnel and routes stayed in force for good, with routing reported off.
func TestApplyWhileOff_AFailureOverAnUnfinishedOneForgetsNothing(t *testing.T) {
	for _, refused := range []bool{true, false} {
		t.Run(map[bool]string{true: "refused", false: "failed part way"}[refused], func(t *testing.T) {
			s, ndm, _ := keeneticrollback_server(t)
			saved := s.committedRevision()
			off := func() string {
				return keeneticrollback_ifaces(ndm) + "\nroutes " + strings.Join(ndm.routes, ", ")
			}
			if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
				t.Fatalf("switch off: %v", err)
			}
			was, record := off(), s.routingOffRecord()
			if err := keeneticrollback_edits["add"](s); err != nil {
				t.Fatal(err)
			}
			if _, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true}); aerr != nil {
				t.Fatalf("apply: %v", aerr.body())
			}
			cut := s.committedRevision()
			s.recordApplied(true, saved) // as if power had gone before the record of that Apply
			s.publishRoutingOff(record, true)
			s.setInFlightTarget(true, cut.Rev, cut)
			if off() == was || s.store.DeleteEndpoint("wg4") != nil {
				t.Fatal("the Apply left nothing; this test lost its trigger")
			}

			// The undo before the next Apply cannot read the router; the Apply itself is refused the same
			// way, or gets as far as its native commit.
			ndm.unreadableConfig = true
			ops := *s.execOps
			prepare, commit := ops.prepareNative, ops.commitNative
			ops.prepareNative = func(ctx context.Context, p nativeplan.Plan) error {
				if strictNativePrepare(ctx) && !refused {
					ndm.unreadableConfig = false
				}
				return prepare(ctx, p)
			}
			ops.commitNative = func(ctx context.Context, r nativeplan.Reconciliation) error {
				if strictNativePrepare(ctx) {
					return errors.New("the router refused a route")
				}
				return commit(ctx, r)
			}
			s.execOps = &ops
			_, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true})
			if aerr == nil || !s.routingIsOff() {
				t.Fatalf("the Apply worked: %v", aerr)
			}
			ndm.unreadableConfig = false
			t.Logf("answer: %v", aerr.body())
			if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
				t.Fatalf("switching off again: %v", err.body())
			}
			if got := off(); got != was || s.unfinishedApply() != nil {
				t.Errorf("the router has\n%s\nwant routing off as before\n%s\nstill on record: %v", got, was, s.unfinishedApply() != nil)
			}
		})
	}
}

// Routing is switched on although the tunnel an unfinished Apply had made could not be removed. That stays
// a rollback to finish, as a Test's leftover does: nothing said so, and the next list update that went in by
// itself dropped the only record of the tunnel.
func TestSwitchOn_WhatAnUnfinishedApplyLeftIsStillToBeRolledBack(t *testing.T) {
	s, fake := applytest_server(t)
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)})
	s.publishRoutingOff(&routingOffRecord{At: 2, By: routingByPanel, Rev: "committed"}, false)
	cut := &appliedRevision{Rev: "cut", At: 3,
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, true)}
	s.setInFlightTarget(true, cut.Rev, cut)
	ops, stuck, removed := *s.execOps, true, 0
	ops.nativeRoutingOff = func(context.Context, nativeplan.Plan) (bool, error) { return false, nil }
	ops.abortNative = func(context.Context, nativeplan.Plan) error {
		if stuck {
			return errors.New("the router does not answer")
		}
		removed++
		return nil
	}
	s.execOps = &ops

	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err.body())
	}
	if lastCoreCall(fake.snapshot()) != "core:ensure_present" {
		t.Fatalf("the saved configuration does not run: %v", fake.snapshot())
	}
	if out := s.liveRollbackFailed(); out == nil || s.liveRevision().Rev != "cut" {
		t.Fatalf("the tunnel left behind is on no record the panel shows: %+v", out)
	}
	stuck = false
	if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK || removed == 0 {
		t.Fatalf("Roll back = %d %v, tunnels removed %d", code, resp, removed)
	}
	if rec, _ := s.applyStateSnapshot(); rec.Live != nil || rec.InFlight != nil || rec.RollbackOutstanding != nil {
		t.Fatalf("record after the rollback: %+v", rec)
	}
}

// The earlier attempt is undone, and then sing-box refuses the saved configuration, so nothing else
// changes. The switch does not go on showing that attempt's failure, and says that the hold is back.
func TestApplyWhileOff_ARefusalAfterTheUndoLeavesTheRecordRight(t *testing.T) {
	s, _ := applyofftest_server(t)
	committed := *s.committedRevision()
	committed.Materialization.Kernel.Plan = &pbr.Plan{}
	s.recordApplied(true, &committed)
	ops := *s.execOps
	ops.checkCore = func(context.Context, executionCoreArtifactV1) error { return errors.New("FATAL[0000] decode config") }
	ops.killSwitchOffHold = func(executionKernelArtifactV1) *killSwitchOffHold {
		return &killSwitchOffHold{
			teardown: func(context.Context, executionKernelArtifactV1) error { return nil },
			install:  func(context.Context) error { return nil },
		}
	}
	s.execOps = &ops
	s.setInFlightTarget(true, "cut", &appliedRevision{Rev: "cut", At: 3,
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)})
	s.publishRoutingOff(withRoutingError(s.routingOffRecord(), "the core could not be stopped"), false)
	_, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true})
	if aerr == nil || aerr.Stage != "check" || s.unfinishedApply() != nil {
		t.Fatalf("apply = %+v, still unfinished %v", aerr, s.unfinishedApply() != nil)
	}
	if v := s.routingSwitchView(); v.Enabled || v.Error != "" || !v.KillSwitchHeld {
		t.Fatalf("the switch shows %+v", v)
	}
}
