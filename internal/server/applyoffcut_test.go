package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
)

// An Apply that was to switch routing on left its UCI on flash when power went. Boot kept routing off and
// left that there, and the committed plan then refused it: routing could not be switched on again.
func TestBoot_UndoesAnOpenWrtSwitchOnCutShort(t *testing.T) {
	for _, undoAt := range []string{"boot", "switching on"} {
		t.Run(undoAt, func(t *testing.T) {
			s, fake, runner, iface := applyboot_openWrtRouter(t)
			ops := *s.execOps
			native, _ := newExactNativePlatformAdapter(&exactOpenWrtNativeAdapter{}, nil)
			ops.nativeRoutingOff, ops.nativeRoutingSave = native.routingOff, native.routingSave
			s.execOps = &ops
			cut := s.liveRevision()
			s.recordRollback()
			s.publishRoutingOff(&routingOffRecord{At: 3, By: routingByPanel, Rev: "committed"}, false)
			s.setInFlightTarget(true, cut.Rev, cut)

			applycut_restart(t, s)
			fake.reset()
			if undoAt == "boot" {
				s.convergeOnBoot(context.Background())
				if got := applyboot_endpointHost(runner, iface); got != "198.51.100.9" {
					t.Errorf("UCI holds %q, not the committed endpoint", got)
				}
				if rec, _ := s.applyStateSnapshot(); rec.RoutingOff == nil || rec.RoutingOff.Error != "" || rec.InFlight != nil || rec.Live != nil {
					t.Errorf("record after boot: %+v off %+v", rec, rec.RoutingOff)
				}
				if calls := fake.snapshot(); slices.Contains(calls, "core:ensure_present") {
					t.Errorf("boot started the core with routing off: %v", calls)
				}
			}
			if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
				t.Fatalf("switch on: %v", err.body())
			}
			if got := applyboot_endpointHost(runner, iface); got != "198.51.100.9" || lastCoreCall(fake.snapshot()) != "core:ensure_present" {
				t.Errorf("switched on: endpoint %q, calls %v", got, fake.snapshot())
			}
			if rec, _ := s.applyStateSnapshot(); rec.RoutingOff != nil || rec.InFlight != nil {
				t.Errorf("record after switching on: %+v", rec)
			}
		})
	}
}

// The record says what an Apply with switch_on installs, as it does for any other, and a failed one whose
// removal failed as well is still there for the retry.
func TestApplyWhileOff_WhatItInstallsIsOnRecordUntilItIsGone(t *testing.T) {
	s, fake := applyofftest_server(t)
	ops := *s.execOps
	core, during := ops.core, (*appliedRevision)(nil)
	ops.core = func(ctx context.Context, a executionCoreArtifactV1) error {
		if a.Action == ExecutionEnsurePresent {
			during = s.unfinishedApply()
			return errors.New("no core")
		}
		return core(ctx, a)
	}
	off := ops.nativeRoutingOff
	stuck := true
	ops.nativeRoutingOff = func(ctx context.Context, p nativeplan.Plan) (bool, error) {
		if stuck {
			return false, errors.New("the router does not answer")
		}
		return off(ctx, p)
	}
	s.execOps = &ops
	_, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true})
	if aerr == nil || aerr.RolledBack == nil || *aerr.RolledBack {
		t.Fatalf("apply = %+v", aerr)
	}
	left := s.unfinishedApply()
	if during == nil || left == nil || left.Rev != during.Rev {
		t.Fatalf("on record during the Apply: %v, after its removal failed: %v", during != nil, left != nil)
	}
	stuck = false
	fake.reset()
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switching off again: %v", err.body())
	}
	if s.unfinishedApply() != nil || !s.routingIsOff() || s.routingSwitchView().Error != "" {
		t.Fatalf("after the retry: unfinished %v, %+v", s.unfinishedApply() != nil, s.routingSwitchView())
	}
}

// Routing is off with the kill switch held, and an Apply of a saved configuration that is to switch it on
// fails. The committed configuration's lists stay held all the while: the attempt's plane goes with the
// holding teardown only, and the hold put back is the committed plan's, whatever the attempt's says.
func TestApplyWhileOff_AFailureKeepsTheKillSwitchHeld(t *testing.T) {
	s, fake, _ := routingtest_server(t)
	committed := *s.committedRevision()
	held := &pbr.Plan{}
	committed.Materialization.Kernel.Plan = held
	s.recordApplied(true, &committed)
	apply_seedVLESS(t, s)
	ops := *s.execOps
	ops.killSwitchOffHold = func(k executionKernelArtifactV1) *killSwitchOffHold {
		if k.Plan != held {
			return nil // the saved configuration has no kill switch
		}
		return &killSwitchOffHold{
			teardown: func(context.Context, executionKernelArtifactV1) error { fake.record("teardown:holding"); return nil },
			install:  func(context.Context) error { fake.record("hold:install"); return nil },
		}
	}
	kernel := ops.kernel
	ops.kernel = func(ctx context.Context, target executionKernelArtifactV1, previous *executionKernelArtifactV1) error {
		if target.Action == ExecutionEnsureAbsent && (previous != nil || len(target.Retire) != 0) {
			fake.record("teardown:not holding")
		}
		return kernel(ctx, target, previous)
	}
	plain := ops.kernelTeardown
	ops.kernelTeardown = func(ctx context.Context, k executionKernelArtifactV1) error {
		fake.record("teardown:not holding")
		return plain(ctx, k)
	}
	s.execOps = &ops
	if view, err := s.setRouting(context.Background(), false, routingByPanel); err != nil || !view.KillSwitchHeld {
		t.Fatalf("switch off: %+v %v", view, err)
	}
	fake.reset()
	fake.coreErr, fake.failOnce = errors.New("core: no such file"), true
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true}); aerr == nil {
		t.Fatal("the Apply worked")
	}
	calls := strings.Join(fake.snapshot(), " ")
	if strings.Contains(calls, "teardown:not holding") || !strings.Contains(calls, "hold:install") {
		t.Errorf("the kill-switched lists were let go: %s", calls)
	}
	if !s.routingSwitchView().KillSwitchHeld {
		t.Errorf("the hold is gone after a failed Apply: %+v", s.routingSwitchView())
	}
}

// The same where the attempt got its own kernel plane in: undoing its tunnels does not take that plane
// down without the hold, whether something native is kept while routing is off or not.
func TestUndoSwitchOn_ThePlaneGoesOnlyWithTheHold(t *testing.T) {
	for _, kept := range []bool{false, true} {
		s, fake, _ := routingtest_server(t)
		attempt := &appliedRevision{Rev: "attempt", Materialization: applyboot_kernelMaterialization()}
		attempt.Materialization.Kernel.Plan = &pbr.Plan{}
		ops := *s.execOps
		ops.killSwitchOffHold = func(executionKernelArtifactV1) *killSwitchOffHold {
			return &killSwitchOffHold{
				teardown: func(context.Context, executionKernelArtifactV1) error { fake.record("teardown:holding"); return nil },
				install:  func(context.Context) error { fake.record("hold:install"); return nil },
			}
		}
		ops.kernel = func(_ context.Context, target executionKernelArtifactV1, previous *executionKernelArtifactV1) error {
			if target.Action == ExecutionEnsurePresent || previous != nil || len(target.Retire) != 0 {
				fake.record("kernel:touched")
			}
			return nil
		}
		ops.kernelTeardown = func(context.Context, executionKernelArtifactV1) error {
			fake.record("teardown:not holding")
			return nil
		}
		var base *executionMaterializationV1
		if kept {
			base = applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)
		}
		held, err := s.undoSwitchOnLocked(context.Background(), ops, &routingOffRecord{Rev: "committed"}, base, attempt)
		if err != nil || !held {
			t.Fatalf("kept %v: held %v, %v", kept, held, err)
		}
		calls := strings.Join(fake.snapshot(), " ")
		if strings.Contains(calls, "teardown:not holding") || strings.Contains(calls, "kernel:touched") ||
			!strings.Contains(calls, "teardown:holding") || !strings.Contains(calls, "hold:install") {
			t.Errorf("kept %v: %s", kept, calls)
		}
	}
}
