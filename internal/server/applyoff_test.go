package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/failsafe"
	"wayhop/internal/nativedns"
)

// applyofftest_server is routingtest_server with routing switched off and a saved configuration that
// differs from the committed one.
func applyofftest_server(t *testing.T) (*Server, *applytest_ops) {
	t.Helper()
	s, fake, _ := routingtest_server(t)
	apply_seedVLESS(t, s)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	fake.reset()
	return s, fake
}

// A plain Apply stays refused while routing is off, and its remedy names the other way on.
func TestApplyWhileOff_RefusedWithoutSwitchOn(t *testing.T) {
	s, fake := applyofftest_server(t)
	_, aerr := s.runApply(context.Background(), applyRequest{Save: true})
	if aerr == nil || aerr.Status != http.StatusConflict || aerr.Code != routingCodeOff {
		t.Fatalf("Apply while off = %+v", aerr)
	}
	if !strings.Contains(aerr.Remedy, "switch_on") || !strings.Contains(aerr.Remedy, "Apply and switch routing on") {
		t.Fatalf("the remedy does not name the switch-on Apply: %q", aerr.Remedy)
	}
	if calls := fake.snapshot(); len(calls) != 0 {
		t.Fatalf("a refused Apply touched the router: %v", calls)
	}
}

// switch_on applies the SAVED configuration from the off state and clears the switch in the same
// record write that commits it.
func TestApplyWhileOff_SwitchOnSaveAppliesTheSavedConfiguration(t *testing.T) {
	s, fake := applyofftest_server(t)
	res, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true})
	if aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if !res.Saved || s.routingIsOff() {
		t.Fatalf("saved=%v off=%v, want saved and routing on", res.Saved, s.routingIsOff())
	}
	committed := s.committedRevision()
	if committed == nil || committed.Rev != res.Rev || committed.Rev == "committed-rev" {
		t.Fatalf("committed = %+v, want the saved configuration", committed)
	}
	calls := fake.snapshot()
	if !routingtest_has(calls, "core:ensure_present") {
		t.Fatalf("the saved configuration's core was not started: %v", calls)
	}
	// The old committed revision's plugin is retired: the off state kept it running.
	if syncs := fake.pluginSyncs; len(syncs) < 2 || len(syncs[0]) != 1 || syncs[0][0] != "awg1" || len(syncs[len(syncs)-1]) != 0 {
		t.Fatalf("plugin syncs = %v, want the kept awg1 carried make-before-break, then retired", syncs)
	}
	raw, err := os.ReadFile(filepath.Join(s.applyStateDir, applyStateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "routing_off") || strings.Contains(string(raw), "live_from_off") {
		t.Fatalf("the record still carries the switch: %s", raw)
	}
}

// A failure leaves routing off with the reason, removes what the attempt installed, and leaves the
// committed revision as it was.
func TestApplyWhileOff_FailureStaysOffAndKeepsTheCommittedRevision(t *testing.T) {
	s, fake := applyofftest_server(t)
	fake.coreErr = errors.New("core: sing-box binary not found")
	fake.failOnce = true
	_, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true})
	if aerr == nil || aerr.Code != applyCodeApplyFailed || !strings.Contains(aerr.Message, "routing stays off") {
		t.Fatalf("failed switch-on Apply = %+v", aerr)
	}
	if aerr.RolledBack == nil || !*aerr.RolledBack {
		t.Fatalf("rolled_back = %v, want true", aerr.RolledBack)
	}
	if !s.routingIsOff() || !strings.Contains(s.routingSwitchView().Error, "sing-box binary not found") {
		t.Fatalf("routing must stay off with the reason: %+v", s.routingSwitchView())
	}
	if c := s.committedRevision(); c == nil || c.Rev != "committed-rev" {
		t.Fatalf("the committed revision moved: %+v", c)
	}
	calls := fake.snapshot()
	if last := lastCoreCall(calls); last != "core:ensure_absent" {
		t.Fatalf("the core is not left stopped: %v", calls)
	}
	if !routingtest_has(calls, "nativeRoutingOff") {
		t.Fatalf("the kept tunnels' routing was not removed again: %v", calls)
	}
	if rec, _ := s.applyStateSnapshot(); rec.InFlight != nil || rec.Last.OK || rec.Live != nil {
		t.Fatalf("record after the failure = %+v", rec)
	}
	// Still refused without switch_on; a second switch_on attempt runs again.
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr == nil || aerr.Code != routingCodeOff {
		t.Fatalf("after the failure a plain Apply = %+v", aerr)
	}
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true, SwitchOn: true}); aerr != nil {
		t.Fatalf("the retry: %v", aerr.body())
	}
	if s.routingIsOff() {
		t.Fatal("a successful retry left routing off")
	}
}

func lastCoreCall(calls []string) string {
	last := ""
	for _, c := range calls {
		if strings.HasPrefix(c, "core:") {
			last = c
		}
	}
	return last
}

// A Test made from the off state is undone by switching routing off again, never by restoring the
// committed configuration (which could not run).
func TestApplyWhileOff_TestRollbackGoesBackToOff(t *testing.T) {
	s, fake := applyofftest_server(t)
	res, aerr := s.runApply(context.Background(), applyRequest{SwitchOn: true})
	if aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if res.Saved || !res.Failsafe.Pending || s.routingIsOff() {
		t.Fatalf("a Test from off: saved=%v failsafe=%+v off=%v", res.Saved, res.Failsafe, s.routingIsOff())
	}
	live := s.liveRevision()
	if live == nil || s.liveSwitchedOnFromOff(live) == nil {
		t.Fatalf("the Test is not marked as switched on from off: %+v", live)
	}
	// The mark survives a restart.
	if fresh := (&Server{cfg: s.cfg, applyStateDir: s.applyStateDir}); fresh.liveSwitchedOnFromOff(fresh.liveRevision()) == nil {
		t.Fatal("a restarted daemon lost the mark")
	}
	fake.reset()
	if err := s.failsafe.RollbackNow(); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	calls := fake.snapshot()
	if routingtest_has(calls, "core:ensure_present") || routingtest_has(calls, "kernel:ensure_present") || routingtest_has(calls, "prepareNative") {
		t.Fatalf("the rollback re-installed the committed configuration: %v", calls)
	}
	if !routingtest_has(calls, "core:ensure_absent") {
		t.Fatalf("the rollback did not stop the tested core: %v", calls)
	}
	off := s.routingOffRecord()
	if off == nil || off.By != routingByRollback || off.Leftover == nil || off.Leftover.Rev != live.Rev || off.Error != "" {
		t.Fatalf("off record after the rollback = %+v", off)
	}
	if s.liveRevision() != nil || s.committedRevision().Rev != "committed-rev" {
		t.Fatalf("live=%+v committed=%+v", s.liveRevision(), s.committedRevision())
	}
	if st := s.failsafe.Status(); st.Pending || st.Phase != "rolled_back" {
		t.Fatalf("window after the rollback = %+v", st)
	}
}

// Roll back after the window, and the boot rollback, switch routing off as well.
func TestApplyWhileOff_RollBackPastTheWindowAndOnBoot(t *testing.T) {
	for _, path := range []string{"manual", "boot"} {
		t.Run(path, func(t *testing.T) {
			s, fake := applyofftest_server(t)
			if _, aerr := s.runApply(context.Background(), applyRequest{SwitchOn: true}); aerr != nil {
				t.Fatalf("apply: %v", aerr.body())
			}
			live := s.liveRevision()
			s.failsafe.Disarm() // the window passed; the Test runs unsaved
			fake.reset()
			if path == "manual" {
				code, resp := s.applyRollback(context.Background(), "")
				if code != http.StatusOK || resp["rolled_back"] != true || resp["routing_off"] != true {
					t.Fatalf("Roll back = %d %v", code, resp)
				}
			} else if done, err := s.rollbackLiveOnBootOnce(context.Background(), live); !done || err != nil {
				t.Fatalf("boot rollback = %v %v", done, err)
			}
			if routingtest_has(fake.snapshot(), "core:ensure_present") {
				t.Fatalf("the committed configuration was re-installed: %v", fake.snapshot())
			}
			if off := s.routingOffRecord(); off == nil || off.Leftover == nil || off.Leftover.Rev != live.Rev {
				t.Fatalf("off record = %+v", off)
			}
		})
	}
}

// Keep makes the Test the committed configuration and drops the mark; a Test over a Test from off
// inherits it.
func TestApplyWhileOff_MarkFollowsTestsAndKeepClearsIt(t *testing.T) {
	s, _ := applyofftest_server(t)
	if _, aerr := s.runApply(context.Background(), applyRequest{SwitchOn: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if err := s.store.UpsertEndpoint(profilehandlers_endpoint("v2", "DE")); err != nil {
		t.Fatal(err)
	}
	if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
		t.Fatalf("second Test: %v", aerr.body())
	}
	second := s.liveRevision()
	if s.liveSwitchedOnFromOff(second) == nil {
		t.Fatal("a Test over a Test from off lost the mark: its rollback would restore the committed configuration")
	}
	s.recordCommit()
	if rec, _ := s.applyStateSnapshot(); rec.LiveFromOff != nil || rec.Committed == nil || rec.Committed.Rev != second.Rev {
		t.Fatalf("after Keep: %+v", rec)
	}
}

// The off-state base: the committed (and leftover) native ownership and plugins, no core, no plane.
func TestRoutingOffBaseline(t *testing.T) {
	committed := &appliedRevision{Rev: "c", Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsurePresent, true)}
	committed.Materialization.Kernel.Teardown = []string{"nft delete table inet wayhop"}
	base := routingOffBaseline(&routingOffRecord{}, committed, nil)
	if base == nil || base.Core.Action != ExecutionEnsureAbsent || base.Kernel.Action != ExecutionEnsureAbsent ||
		len(base.Kernel.Teardown) != 0 || base.nativeTarget() == nil || len(base.Plugins) != 1 {
		t.Fatalf("base = %+v", base)
	}
	if committed.Materialization.Core.Action != ExecutionEnsurePresent || committed.Materialization.Kernel.Action != ExecutionEnsurePresent {
		t.Fatal("the committed revision was modified")
	}
	leftover := &appliedRevision{Rev: "l", Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)}
	if got := routingOffBaseline(&routingOffRecord{Leftover: leftover}, nil, nil); got == nil || len(got.Plugins) != 0 || got.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("leftover-only base = %+v", got)
	}
	if routingOffBaseline(&routingOffRecord{}, nil, nil) != nil {
		t.Fatal("nothing known must give no base")
	}
}

// The failsafe's check expects no core once routing went off again.
func TestApplyWhileOff_WindowExpectsNoCoreWhileOff(t *testing.T) {
	s, _ := applyofftest_server(t)
	s.failsafe = failsafe.New(failsafe.Durations{Grace: 1 << 62, Interval: 1 << 62, RollbackAfter: 1 << 62, RebootAfter: 1 << 62, KeepWindow: 1 << 62})
	if _, aerr := s.runApply(context.Background(), applyRequest{SwitchOn: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if err := s.failsafe.RollbackNow(); err != nil {
		t.Fatal(err)
	}
	if !s.routingIsOff() {
		t.Fatal("routing is on after the rollback")
	}
	s.failsafe.Confirm()
}

// The DNS chain kept by the off state is carried in the mark, so the rollback keeps it again.
func TestLiveFromOffCarriesTheDNSChain(t *testing.T) {
	s, _ := applytest_server(t)
	rows := []nativedns.ChainRow{{Address: "127.0.0.1", Port: 5353}}
	rev := &appliedRevision{Rev: "t", At: 9, Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsureAbsent, ExecutionEnsureAbsent, false)}
	s.recordAppliedFrom(false, rev, &routingOffRecord{DNSChain: rows})
	mark := s.liveSwitchedOnFromOff(s.liveRevision())
	if mark == nil || len(mark.DNSChain) != 1 || mark.DNSChain[0] != rows[0] {
		t.Fatalf("mark = %+v", mark)
	}
}
