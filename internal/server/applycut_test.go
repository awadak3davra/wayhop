package server

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// applycut_fullDisk makes every later write of the record fail, and returns what makes it work again.
func applycut_fullDisk(t *testing.T, s *Server) (restore func()) {
	t.Helper()
	s.committedRevision() // loads the record, which sets its path
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := func(path string) {
		s.applyState.mu.Lock()
		s.applyState.path = path
		s.applyState.mu.Unlock()
	}
	good := s.applyStateFile()
	set(filepath.Join(blocker, "sub", applyStateFileName))
	return func() { set(good) }
}

// applycut_restart forgets what is in RAM and starts the apply subsystem from the files, as a new
// process does. Only the synchronous part: the caller drives the boot pass.
func applycut_restart(t *testing.T, s *Server) {
	t.Helper()
	s.applyState.mu.Lock()
	s.applyState.loaded, s.applyState.rec, s.applyState.blobMemo = false, applyStateRecord{}, nil
	s.applyState.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.StartApply(ctx, filepath.Join(s.applyStateDir, "config.json"))
}

// Keep answered "committed" when the record could not be written, and the next boot rolled the kept
// configuration back.
func TestKeep_RefusesWhenTheRecordCannotBeWritten(t *testing.T) {
	s, _ := applytest_server(t)
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: applyboot_kernelMaterialization()})
	s.recordApplied(false, &appliedRevision{Rev: "tested", At: 2, Materialization: applyboot_kernelMaterialization()})

	restore := applycut_fullDisk(t, s)
	code, resp := s.applyConfirm(context.Background(), "")
	if code != http.StatusInternalServerError || resp["committed"] == true || resp["error"] == nil {
		t.Fatalf("Keep on a full disk = %d %v", code, resp)
	}
	if live, c := s.liveRevision(), s.committedRevision(); live == nil || live.Rev != "tested" || c.Rev != "committed" {
		t.Fatalf("a Keep that failed must leave the test as it was: live %+v, committed %+v", live, c)
	}

	restore()
	if code, resp := s.applyConfirm(context.Background(), ""); code != http.StatusOK {
		t.Fatalf("Keep again = %d %v", code, resp)
	}
	again := &Server{cfg: s.cfg, store: s.store, applyStateDir: s.applyStateDir}
	if c := again.committedRevision(); c == nil || c.Rev != "tested" || again.liveRevision() != nil {
		t.Fatalf("after a restart: committed %+v", c)
	}
}

// Apply & Save said saved, with nothing wrong. The configuration runs, so no window rolls it back, but
// the answer names what a restart does.
func TestRunApply_SaveIsNotClaimedWhenTheRecordCannotBeWritten(t *testing.T) {
	s, _ := applytest_server(t)
	apply_seedVLESS(t, s)
	defer applycut_fullDisk(t, s)()
	res, aerr := s.runApply(context.Background(), applyRequest{Save: true})
	if aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if !res.Applied || res.OK || res.Saved || len(res.Problems) != 1 || res.Problems[0]["id"] != "record_persist" {
		t.Fatalf("result = %+v", res)
	}
	if s.failsafe.Status().Pending || s.liveRevision() != nil {
		t.Fatal("a configuration that runs well must not be rolled back because the disk is full")
	}
}

// The same for a commit without a window.
func TestRecordApplied_ReportsAFailedWrite(t *testing.T) {
	s, _ := applytest_server(t)
	restore := applycut_fullDisk(t, s)
	rev := &appliedRevision{Rev: "saved", At: 1, Materialization: applyboot_kernelMaterialization()}
	if err := s.recordAppliedFrom(true, rev, nil); err == nil {
		t.Fatal("a record that was not written must be reported")
	}
	if c := s.committedRevision(); c == nil || c.Rev != "saved" {
		t.Fatalf("the router runs it, so the record in RAM must name it: %+v", c)
	}
	restore()
	if err := s.recordAppliedFrom(true, rev, nil); err != nil {
		t.Fatal(err)
	}
}

// Power lost in the middle of an Apply: its UCI is on flash, the record names only the committed
// revision. The committed plan refused the new values before the core step, at every attempt.
func TestBoot_UndoesAnOpenWrtApplyCutShort(t *testing.T) {
	s, fake, runner, iface := applyboot_openWrtRouter(t)
	cut := s.liveRevision()
	s.recordRollback() // no Test: the router ran the committed configuration when Apply was pressed
	s.setInFlightTarget(true, cut.Rev, cut)

	applycut_restart(t, s)
	fake.reset()
	s.convergeOnBoot(context.Background())

	if got := applyboot_endpointHost(runner, iface); got != "198.51.100.9" {
		t.Errorf("UCI holds %q, not the committed endpoint", got)
	}
	if calls := strings.Join(fake.snapshot(), ","); !strings.Contains(calls, "core:ensure_present") {
		t.Errorf("boot never reached the core step: %v", calls)
	}
	rec, _ := s.applyStateSnapshot()
	if rec.Live != nil || rec.InFlight != nil || rec.RollbackOutstanding != nil || rec.Committed == nil || rec.Committed.Rev != "committed" {
		t.Errorf("record after boot: %+v", rec)
	}
}

// What an Apply installs is on flash before it starts, and an Apply that works must not write it twice.
func TestRunApply_RecordsWhatItInstallsOnce(t *testing.T) {
	s, fake := applytest_server(t)
	apply_seedVLESS(t, s)
	blobs := func() map[string]os.FileInfo {
		out := map[string]os.FileInfo{}
		entries, _ := os.ReadDir(filepath.Join(s.applyStateDir, applyBlobDirName))
		for _, e := range entries {
			if fi, err := e.Info(); err == nil {
				out[e.Name()] = fi
			}
		}
		return out
	}
	var during map[string]os.FileInfo
	ops := fake.ops()
	core := ops.core
	ops.core = func(ctx context.Context, a executionCoreArtifactV1) error {
		during = blobs()
		return core(ctx, a)
	}
	s.execOps = &ops
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	after := blobs()
	if len(during) == 0 || len(after) == 0 {
		t.Fatalf("blobs during %d, after %d", len(during), len(after))
	}
	for name, fi := range after {
		if strings.HasSuffix(name, safeCopyExt) { // the second copy is made once the Apply is settled, not before
			if during[name] != nil {
				t.Errorf("%s was written while the Apply ran", name)
			}
			continue
		}
		if was := during[name]; was == nil || !os.SameFile(was, fi) {
			t.Errorf("blob %s was written again when the Apply finished", name)
		}
	}
}

// Cut short while a Test ran: the interface holds what the Test wrote or what the Apply did, by when
// the power went.
func TestBoot_UndoesAnApplyCutShortOverATest(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wrote bool
	}{{"before its first write", false}, {"after it", true}} {
		t.Run(tc.name, func(t *testing.T) {
			s, fake, runner, iface := applyboot_openWrtRouter(t)
			live := s.liveRevision()
			desired, _, capture := executionNativeTestTuple(t)
			profile := desired.Profile
			profile.Endpoints = append(profile.Endpoints[:0:0], profile.Endpoints...)
			profile.Endpoints[0].Server = "198.51.100.88"
			plan := applycut_plan(t, desired, profile, capture, runner, live.Materialization.nativeTarget())
			if tc.wrote {
				adapter, err := newExactOpenWrtNativeAdapter(runner)
				if err != nil {
					t.Fatal(err)
				}
				if err := adapter.prepare(context.Background(), plan); err != nil {
					t.Fatal(err)
				}
			}
			m := live.Materialization
			native := *m.Native
			native.Delta.Reconcile = nativeplan.Reconciliation{Platform: platform.OpenWrt, Target: &plan}
			m.Native = &native
			s.setInFlightTarget(true, "cut", &appliedRevision{Rev: "cut", At: 3, Materialization: m})

			applycut_restart(t, s)
			if code, resp := s.applyConfirm(context.Background(), ""); code == http.StatusOK {
				t.Fatalf("a Test an Apply was cut short over does not run as tested, yet Keep = %v", resp)
			}
			fake.reset()
			s.convergeOnBoot(context.Background())

			if got := applyboot_endpointHost(runner, iface); got != "198.51.100.9" {
				t.Errorf("UCI holds %q, not the committed endpoint", got)
			}
			if calls := strings.Join(fake.snapshot(), ","); !strings.Contains(calls, "core:ensure_present") {
				t.Errorf("boot never reached the core step: %v", calls)
			}
			if rec, _ := s.applyStateSnapshot(); rec.Live != nil || rec.InFlight != nil {
				t.Errorf("record after boot: %+v", rec)
			}
		})
	}
}

func applycut_plan(t *testing.T, desired DesiredSnapshot, profile model.Profile, capture executionNativeCaptureV1, runner *exactOpenWrtRunner, previous *nativeplan.Plan) nativeplan.Plan {
	t.Helper()
	next, err := newDesiredSnapshot(desired.Config, profile, desired.ProfileGen+2)
	if err != nil {
		t.Fatal(err)
	}
	probe := hostTestProbe(next)
	probe.RawCapabilities.Native["amneziawg"] = true
	delete(probe.RawCapabilities.Installable, "amneziawg")
	probe.RawCapabilities.NetifdProtos["amneziawg"] = true
	host, err := newHostSnapshot(next, probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	capture.NetworkUCI, capture.FirewallUCI = runner.network, runner.firewall
	art, err := buildExecutionNativeArtifactV1(next, host, capture, previous)
	if err != nil {
		t.Fatal(err)
	}
	return art.Plan
}

// A Test that deleted a tunnel could not be rolled back once the committed configuration had been
// applied more than once: its plan then expects the tunnel it found, and refused its absence.
func TestRollback_RestoresAnOpenWrtTunnelTheTestDeleted(t *testing.T) {
	s, _, runner, iface := applyboot_openWrtRouter(t)
	desired, _, capture := executionNativeTestTuple(t)
	first := s.liveRevision().Materialization.nativeTarget()
	// Applied again with nothing changed: the plan records the tunnel as it stands.
	profile := desired.Profile
	profile.Endpoints = append(profile.Endpoints[:0:0], profile.Endpoints...)
	profile.Endpoints[0].Server = "198.51.100.77"
	committed := applycut_plan(t, desired, profile, capture, runner, first)
	profile.Endpoints = append(profile.Endpoints[:0:0], profile.Endpoints...)
	profile.Endpoints[0].Enabled = false
	tested := applycut_plan(t, desired, profile, capture, runner, &committed)
	if committed.OpenWrt[0].Expected.Name != iface || len(tested.OpenWrt) != 0 {
		t.Fatalf("setup: committed expects %q, the test keeps %d tunnels", committed.OpenWrt[0].Expected.Name, len(tested.OpenWrt))
	}
	runner.network, runner.firewall = capture.NetworkUCI, capture.FirewallUCI // the Test's commit removed it

	m := s.liveRevision().Materialization
	with := func(plan nativeplan.Plan) executionMaterializationV1 {
		out := m
		native := *m.Native
		native.Delta.Reconcile = nativeplan.Reconciliation{Platform: platform.OpenWrt, Target: &plan}
		out.Native = &native
		return out
	}
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 3, Materialization: with(committed)})
	s.recordApplied(false, &appliedRevision{Rev: "tested", At: 4, Materialization: with(tested)})
	if code, resp := s.applyRollback(context.Background(), ""); code != http.StatusOK {
		t.Fatalf("Roll back = %d %v", code, resp)
	}
	if got := applyboot_endpointHost(runner, iface); got != "198.51.100.77" {
		t.Fatalf("the deleted tunnel is not back: endpoint %q", got)
	}
}

// The unsaved Test's blob alone is damaged: the committed configuration must survive it.
func TestApplyState_DamagedTestKeepsTheCommittedState(t *testing.T) {
	s, _ := applytest_server(t)
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: applyboot_kernelMaterialization()})
	other := applyboot_kernelMaterialization()
	other.Core.Config = []byte(`{"tested":1}`)
	s.recordApplied(false, &appliedRevision{Rev: "tested", At: 2, Materialization: other})
	s.applyState.mu.Lock()
	blob := blobPath(s.applyBlobDir(), s.applyState.blobMemo[s.applyState.rec.Live].mat)
	s.applyState.mu.Unlock()
	if err := os.WriteFile(blob, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := &Server{cfg: s.cfg, store: s.store, applyStateDir: s.applyStateDir}
	if c := again.committedRevision(); c == nil || c.Rev != "committed" || again.liveRevision() != nil {
		t.Fatalf("committed = %+v", c)
	}
}
