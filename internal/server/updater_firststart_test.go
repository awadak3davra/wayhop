package server

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The binary an install replaced is kept until the core has started on the new one. With the core
// stopped before the install (what the space refusal asks for on a tight flash) the copy was dropped
// before that first start, so a release that did not start left nothing to go back to.
func TestEngineFirstStart(t *testing.T) {
	bad := &applyExecError{Step: stepCore, Err: errors.New("the core refused the configuration")}
	type calls struct{ converge, rollback int }
	run := func(convergeErrs []error, convergeOK bool, rolled bool, rollbackErr error) (engineFirstStartResult, calls) {
		var c calls
		res := engineFirstStart(
			func() (bool, error) {
				err := convergeErrs[c.converge]
				c.converge++
				return err == nil && convergeOK, err
			},
			func() (bool, error) {
				c.rollback++
				return rolled, rollbackErr
			},
			coreStepFailed)
		return res, c
	}

	if res, c := run([]error{nil}, true, true, nil); !res.converged || res.rolled || res.err != nil || c.rollback != 0 {
		t.Errorf("a core that starts: %+v, %d rollbacks; want converged and the copy left for the commit", res, c.rollback)
	}
	if res, c := run([]error{nil}, false, true, nil); res.converged || res.rolled || res.err != nil || c.rollback != 0 {
		t.Errorf("nothing applied runs a core: %+v, %d rollbacks", res, c.rollback)
	}
	res, c := run([]error{bad, nil}, true, true, nil)
	if !res.rolled || res.converged || !errors.Is(res.err, bad) || c.converge != 2 || c.rollback != 1 {
		t.Errorf("a core that does not start: %+v after %d starts and %d rollbacks; want the previous binary back and started", res, c.converge, c.rollback)
	}
	if !strings.Contains(res.back, "running on it again") {
		t.Errorf("back = %q", res.back)
	}
	if res, _ := run([]error{bad, bad}, true, true, nil); !res.rolled || !strings.Contains(res.back, "did not start with it either") {
		t.Errorf("neither binary starts: %+v", res)
	}
	if res, c := run([]error{bad}, true, false, nil); res.rolled || !errors.Is(res.err, bad) || c.converge != 1 {
		t.Errorf("no copy was kept: %+v after %d starts; want the start's error and no second start", res, c.converge)
	}
	gone := errors.New("rename failed")
	if res, c := run([]error{bad}, true, false, gone); res.rolled || !errors.Is(res.rollbackErr, gone) || c.converge != 1 {
		t.Errorf("the copy could not be put back: %+v", res)
	}
}

// Only a core that did not start speaks against the new binary. A converge that failed in another
// step (the core may be running on the new binary by then) or because its time ran out must not put
// the old file back: that discarded a good binary and reported a core that was not the one running.
func TestEngineFirstStart_OnlyAFailedCoreStartRollsBack(t *testing.T) {
	for name, err := range map[string]error{
		"kernel plane":     &applyExecError{Step: stepKernel, Err: errors.New("nft refused")},
		"native commit":    &applyExecError{Step: stepNativeCommit, Err: errors.New("ndm refused")},
		"time ran out":     &applyExecError{Step: stepCore, Err: context.DeadlineExceeded},
		"request gone":     &applyExecError{Step: stepCore, Err: context.Canceled},
		"not a step error": errors.New("something else"),
	} {
		rollbacks, converges := 0, 0
		res := engineFirstStart(
			func() (bool, error) { converges++; return false, err },
			func() (bool, error) { rollbacks++; return true, nil },
			coreStepFailed)
		if rollbacks != 0 || converges != 1 || res.rolled || !errors.Is(res.err, err) {
			t.Errorf("%s: %d rollbacks, %d starts, %+v; want the new binary left in place and the error reported", name, rollbacks, converges, res)
		}
	}
	// A failed core step with the core running all the same (the caller's own check) is no evidence either.
	bad := &applyExecError{Step: stepCore, Err: errors.New("the clash api did not answer")}
	rollbacks := 0
	engineFirstStart(func() (bool, error) { return false, bad }, func() (bool, error) { rollbacks++; return true, nil },
		func(error) bool { return false }) // what the caller answers with the core found running
	if rollbacks != 0 {
		t.Error("rolled back although the core runs on the new binary")
	}
}

// A manual install of the fork ends the offer of that release and shows the build the way the check
// shows it. The install used to report the upstream version the fork is built on, which matched
// nothing: the row kept offering the update just installed, under the wrong version.
func TestCompNoteManual_AForkInstallEndsItsOffer(t *testing.T) {
	h := newCompHarness(t)
	s := h.s
	s.compUpdate("sing-box", func(st *compState) {
		*st = compState{Current: "sing-box-extended 2.7.3 (sing-box 1.14.3)", Latest: "v1.14.3-extended-2.7.4", Available: true}
	})
	s.compNoteManual("sing-box", "1.14.3-extended-2.7.4")
	st := s.compGet("sing-box")
	if st.Available {
		t.Errorf("the release just installed is still on offer: %+v", st)
	}
	if want := "sing-box-extended 2.7.4 (sing-box 1.14.3)"; st.Current != want {
		t.Errorf("current = %q, want %q", st.Current, want)
	}
	// Upstream, and any other engine, keep the version as it is reported.
	s.compUpdate("sing-box", func(st *compState) { *st = compState{Current: "1.14.5", Latest: "v1.14.9", Available: true} })
	s.compNoteManual("sing-box", "1.14.9")
	if st := s.compGet("sing-box"); st.Available || st.Current != "1.14.9" {
		t.Errorf("upstream install: %+v", st)
	}
}
