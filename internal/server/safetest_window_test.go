package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/changeset"
	"wayhop/internal/failsafe"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
)

// safetest_unconfirmedWindow arms a Safe Test whose checks stay healthy and lets its keep window end
// without Keep. Since wave 5 (commit confirmed, decided 04.12) that rolls the Test back; it used to
// close as live_unsaved and leave it running unattended until the next reboot (review cycle 2, B-A7).
func safetest_unconfirmedWindow(t *testing.T) *Server {
	t.Helper()
	s, _ := applytest_server(t)
	s.failSafePingOf = func(context.Context, string, int) netdiag.PingResult {
		return netdiag.PingResult{Ran: true, Ok: true}
	}
	s.failSafeReachOf = func(string) (bool, bool) { return true, true }
	s.failsafe = failsafe.New(failsafe.Durations{Grace: 5 * time.Millisecond, Interval: 10 * time.Millisecond,
		RollbackAfter: time.Minute, RebootAfter: 2 * time.Minute, KeepWindow: 40 * time.Millisecond})
	t.Cleanup(func() { s.failsafe.Confirm() })
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	tested := &appliedRevision{Rev: "tested", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, tested)
	s.applyMu.Lock()
	s.armFailSafe(tested)
	s.applyMu.Unlock()
	if !s.failsafe.Status().Pending {
		t.Fatal("a Test must arm the fail-safe window")
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.failsafe.Status().Pending && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	return s
}

// safetest_liveWithoutWindow is the one state left with a Test running and no window watching it:
// the daemon restarted during the Test, so the new process has no window (a reboot reverts the Test).
func safetest_liveWithoutWindow(t *testing.T) (*Server, *appliedRevision) {
	t.Helper()
	s, _ := applytest_server(t)
	s.failsafe = failsafe.New(failsafe.DefaultDurations())
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	tested := &appliedRevision{Rev: "tested", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, tested)
	return s, tested
}

// A healthy window that ends without Keep rolls the Test back, and the status says it was the timeout
// so the panel can say "Тест истёк, изменения откачены" once.
func TestSafeTest_UnconfirmedWindowRollsBack(t *testing.T) {
	s := safetest_unconfirmedWindow(t)
	if st := s.failsafe.Status(); st.Pending || st.Phase != "rolled_back" || st.Reason != failsafe.ReasonTimeout {
		t.Fatalf("window = %+v, want closed rolled_back by timeout", st)
	}
	if s.liveRevision() != nil || s.committedRevision().Rev != "committed" {
		t.Fatalf("live %+v committed %+v: want the committed configuration back", s.liveRevision(), s.committedRevision())
	}
	st := safetest_get(t, s.handleApplyStatus, "/api/apply/status")
	if st["window_open"] != false || st["phase"] != "rolled_back" || st["reason"] != failsafe.ReasonTimeout {
		t.Fatalf("/api/apply/status = %v, want window_open=false phase=rolled_back reason=timeout", st)
	}
	if a, _ := st["armed_at"].(float64); a <= 0 {
		t.Errorf("armed_at = %v, want the window's identity for a one-time notice", st["armed_at"])
	}
}

func safetest_get(t *testing.T, h http.HandlerFunc, path string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body.String())
	}
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return m
}

// The panel decides on /api/apply/status and /api/state. A Test running with no window (a daemon
// restart during it) must still say that it runs unsaved and offer Keep and Roll back, and must not
// claim an automatic rollback (issue #1).
func TestSafeTest_LiveWithoutWindow_StillOffersKeepAndRollBack(t *testing.T) {
	s, _ := safetest_liveWithoutWindow(t)

	st := safetest_get(t, s.handleApplyStatus, "/api/apply/status")
	if st["pending"] != false || st["window_open"] != true || st["extendable"] != false {
		t.Fatalf("/api/apply/status = %v, want pending=false window_open=true extendable=false", st)
	}
	if w, _ := st["window"].(string); w == "" {
		t.Errorf("/api/apply/status must still name the Test for Keep / Roll back, got %v", st["window"])
	}

	life, _ := safetest_get(t, s.handleState, "/api/state")["lifecycle"].(map[string]any)
	if life == nil || life["state"] != string(changeset.StateLiveNotCommitted) {
		t.Fatalf("lifecycle = %v, want live_not_committed while live != committed", life)
	}
	detail, _ := life["detail"].(string)
	if detail != changeset.LiveUnsavedDetail || strings.Contains(detail, "will roll back automatically") {
		t.Errorf("lifecycle detail = %q: with no window armed it must say there is no automatic rollback", detail)
	}
	acts, _ := life["actions"].([]any)
	has := map[string]bool{}
	for _, a := range acts {
		has[a.(string)] = true
	}
	if !has["apply_permanently"] || !has["rollback_now"] {
		t.Errorf("lifecycle actions = %v, want Keep (apply_permanently) and Roll back (rollback_now)", acts)
	}
}

// While the window is armed the lifecycle keeps its countdown wording.
func TestSafeTest_ArmedWindowSaysItRollsBack(t *testing.T) {
	s, _ := applytest_server(t)
	s.failSafePingOf = func(context.Context, string, int) netdiag.PingResult {
		return netdiag.PingResult{Ran: true, Ok: true}
	}
	s.failSafeReachOf = func(string) (bool, bool) { return true, true }
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	tested := &appliedRevision{Rev: "tested", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, tested)
	s.applyMu.Lock()
	s.armFailSafe(tested)
	s.applyMu.Unlock()
	life, _ := safetest_get(t, s.handleState, "/api/state")["lifecycle"].(map[string]any)
	if life == nil || life["state"] != string(changeset.StateLiveNotCommitted) || life["detail"] == changeset.LiveUnsavedDetail {
		t.Fatalf("armed window lifecycle = %v, want live_not_committed with the auto-rollback wording", life)
	}
}

// Keep of a Test with no window commits it, as the reporter's manual POST did.
func TestSafeTest_LiveWithoutWindow_KeepCommits(t *testing.T) {
	s, tested := safetest_liveWithoutWindow(t)
	code, resp := s.applyConfirm(context.Background(), applyWindow(tested))
	if code != http.StatusOK || resp["committed"] != true {
		t.Fatalf("Keep = %d %v, want committed", code, resp)
	}
	if s.liveRevision() != nil || s.committedRevision().Rev != "tested" {
		t.Fatalf("live %+v committed %+v: want the Test committed", s.liveRevision(), s.committedRevision())
	}
	life, _ := safetest_get(t, s.handleState, "/api/state")["lifecycle"].(map[string]any)
	if life["state"] == string(changeset.StateLiveNotCommitted) {
		t.Errorf("after Keep the lifecycle must leave live_not_committed, got %v", life)
	}
	if st := safetest_get(t, s.handleApplyStatus, "/api/apply/status"); st["window_open"] != false {
		t.Errorf("after Keep window_open = %v, want false", st["window_open"])
	}
}

// Roll back of a Test with no window restores the committed configuration.
func TestSafeTest_LiveWithoutWindow_RollBackRestores(t *testing.T) {
	s, tested := safetest_liveWithoutWindow(t)
	code, resp := s.applyRollback(context.Background(), applyWindow(tested))
	if code != http.StatusOK || resp["rolled_back"] != true {
		t.Fatalf("Roll back = %d %v, want rolled_back", code, resp)
	}
	if s.liveRevision() != nil || s.committedRevision().Rev != "committed" {
		t.Fatalf("live %+v committed %+v: want the committed configuration back", s.liveRevision(), s.committedRevision())
	}
	if st := safetest_get(t, s.handleApplyStatus, "/api/apply/status"); st["window_open"] != false {
		t.Errorf("after Roll back window_open = %v, want false", st["window_open"])
	}
}

// Extend pushes the end of the running window out by one keep window; a decision for another Test,
// or with no window to extend, changes nothing.
func TestSafeTest_Extend(t *testing.T) {
	s, _ := applytest_server(t)
	s.failSafePingOf = func(context.Context, string, int) netdiag.PingResult {
		return netdiag.PingResult{Ran: true, Ok: true}
	}
	s.failSafeReachOf = func(string) (bool, bool) { return true, true }
	s.failsafe = failsafe.New(failsafe.Durations{Grace: time.Hour, Interval: time.Hour,
		RollbackAfter: time.Hour, RebootAfter: 2 * time.Hour, KeepWindow: 100 * time.Second})
	t.Cleanup(func() { s.failsafe.Confirm() })
	if code, _ := s.applyExtend(""); code != http.StatusConflict {
		t.Fatalf("Extend with no window = %d, want 409", code)
	}
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	tested := &appliedRevision{Rev: "tested", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, tested)
	s.applyMu.Lock()
	s.armFailSafe(tested)
	s.applyMu.Unlock()

	if code, _ := s.applyExtend("some-other-test"); code != http.StatusConflict {
		t.Errorf("Extend for another Test = %d, want 409 WINDOW_CHANGED", code)
	}
	code, resp := s.applyExtend(applyWindow(tested))
	if code != http.StatusOK || resp["extended"] != true {
		t.Fatalf("Extend = %d %v, want extended", code, resp)
	}
	if left, _ := resp["seconds_left"].(int); left < 195 {
		t.Errorf("seconds_left = %v, want about two windows", resp["seconds_left"])
	}
	// The route is registered behind the same protection as Keep and Roll back.
	rec := httptest.NewRecorder()
	s.handleApplyExtend(rec, httptest.NewRequest(http.MethodPost, "/api/apply/extend", strings.NewReader(`{"window":`)))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed body = %d, want 400", rec.Code)
	}
}

// After the window's rollback the committed configuration runs, and its default exit is the one a
// device's request leaves through. The check kept asking through the Test's default exit: a dead
// tunnel the committed configuration also holds (for a list) failed every later check, so the window
// never closed as recovered and, with auto-reboot on, rebooted a router whose internet worked.
func TestSafeTest_AfterTheRollbackTheCheckAsksThroughTheCommittedExit(t *testing.T) {
	s, _ := applytest_server(t)
	s.failSafePingOf = func(context.Context, string, int) netdiag.PingResult {
		return netdiag.PingResult{Ran: true, Ok: true}
	}
	var mu sync.Mutex
	var asked []string
	s.failSafeReachOf = func(tag string) (bool, bool) {
		mu.Lock()
		asked = append(asked, tag)
		mu.Unlock()
		return tag != "dead", true // the tested default exit answers nothing; it exists in both configurations
	}
	s.failsafe = failsafe.New(failsafe.Durations{Grace: 5 * time.Millisecond, Interval: 10 * time.Millisecond,
		RollbackAfter: 30 * time.Millisecond, RebootAfter: time.Minute, KeepWindow: time.Minute})
	t.Cleanup(func() { s.failsafe.Confirm() })
	// Both exits exist in both configurations; only the default rule differs.
	profileVia := func(exit string) *appliedDesired {
		return &appliedDesired{Profile: model.Profile{
			Endpoints: []model.Endpoint{executionAWGEndpoint("works"), executionAWGEndpoint("dead")},
			Rules:     []model.Rule{{ID: "final", Default: true, Outbound: exit}}}}
	}
	// The store holds what the Test applied, as it does on a router.
	if err := s.store.Replace(profileVia("dead").Profile); err != nil {
		t.Fatalf("store: %v", err)
	}
	// Both configurations run the core: a request through an exit is part of the check.
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Desired: profileVia("works"),
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	tested := &appliedRevision{Rev: "tested", At: 2, Desired: profileVia("dead"),
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)}
	s.recordApplied(false, tested)
	s.applyMu.Lock()
	s.armFailSafe(tested)
	s.applyMu.Unlock()

	deadline := time.Now().Add(5 * time.Second)
	for s.failsafe.Status().Pending && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	st := s.failsafe.Status()
	mu.Lock()
	defer mu.Unlock()
	if st.Pending || st.Phase != "rolled_back" || st.Reason != failsafe.ReasonLost {
		t.Fatalf("window = %+v (asked through %v), want closed as rolled back for lost connectivity: the committed exit works", st, asked)
	}
	if s.liveRevision() != nil || s.committedRevision().Rev != "committed" {
		t.Fatalf("live %+v, want the committed configuration back", s.liveRevision())
	}
	if len(asked) < 2 || asked[0] != "dead" || asked[len(asked)-1] != "works" {
		t.Fatalf("asked through %v, want the Test's exit during the Test and the committed one after the rollback", asked)
	}
}
