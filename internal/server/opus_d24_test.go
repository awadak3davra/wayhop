package server

import (
	"path/filepath"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

// opusD24Server is a Keenetic-shaped server whose committed revision is core-free (kernel plane,
// no core) and whose live Test runs a core (the native resolver switched off).
func opusD24Server(t *testing.T) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.RoutingMode = "fast"
	cfg.Clash.Controller = ""
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, store: st, platformOf: func() platform.Platform { return platform.Keenetic }}
	s.applyStateDir = dir
	s.applyState.path = filepath.Join(dir, "apply-state.json") // else the record's blobs land in the package dir
	s.applyState.loaded = true
	s.applyState.rec.Committed = &appliedRevision{Rev: "committed", At: 1, Materialization: executionMaterializationV1{
		SchemaVersion: ExecutionSnapshotSchemaV1,
		Core:          executionCoreArtifactV1{Action: ExecutionEnsureAbsent},
		Kernel:        executionKernelArtifactV1{Action: ExecutionEnsurePresent},
	}}
	s.applyState.rec.Live = &appliedRevision{Rev: "tested", At: 2, Materialization: executionMaterializationV1{
		SchemaVersion: ExecutionSnapshotSchemaV1,
		Core:          executionCoreArtifactV1{Action: ExecutionEnsurePresent},
		Kernel:        executionKernelArtifactV1{Action: ExecutionEnsurePresent},
	}}
	return s
}

// A Roll back of a Test that switched the native resolver off (core runs) to a committed core-free
// plan ran the whole committed materialization (core stopped, committed kernel plane in) and then
// failed on the abort of the Test's NDM tunnels or the postcheck: rollbackTo returns plane
// "committed" with an error, noteRollbackFailed keeps Live. supervisedBaseline (kernel reconcile,
// FakeIP, kill switch, fail-safe) now follows the committed plane, but coreFreeDatapath and
// nativeResolverWantedFor read appliedBaseline = Live (core present, resolver off): the forwarder is
// not started, sing-box is stopped, and dnsmasq forwards every client query to a port nobody holds.
func TestOpusD24FailedRollbackPastCoreLeavesNoResolver(t *testing.T) {
	s := opusD24Server(t)
	s.noteRollbackFailed(s.liveRevision(), rollbackPlaneCommitted, errTestD24)
	if got := s.supervisedBaseline(); got == nil || got.Rev != "committed" {
		t.Fatalf("setup: supervision must follow the committed plane, got %+v", got)
	}
	if !s.coreFreeDatapath() {
		t.Fatal("the router runs the committed core-free plane (core stopped by the rollback), but coreFreeDatapath says a core is expected: the native resolver stays off and client DNS has no listener")
	}
}

// recordApplied kicks the native resolver loop; recordRollback kicks only FakeIP. A revert from a
// Test with a core to a committed core-free plan stops sing-box in the rollback's core step, and the
// forwarder that must take its port waits for the next 3 s tick after applyMu is released.
func TestOpusD24RollbackKicksNativeResolver(t *testing.T) {
	s := opusD24Server(t)
	s.recordRollback()
	if len(s.nativeResolver.kickChan()) != 1 {
		t.Fatal("recordRollback left the native resolver loop to its next tick: client DNS has no listener until then")
	}
}

// A rollback that failed after its kernel step moves supervisedBaseline from the Test's plane to the
// committed one (rollbackOutstanding.KernelPlane = committed). The FakeIP runtime reads that plane,
// but noteRollbackFailed does not kick it: the tested FakeIP zones are served until the next tick,
// the very defect 32ce1e76 fixed for the successful revert.
func TestOpusD24FailedRollbackKicksFakeIP(t *testing.T) {
	s := opusD24Server(t)
	s.noteRollbackFailed(s.liveRevision(), rollbackPlaneCommitted, errTestD24)
	if len(s.fakeIP.kickChan()) != 1 {
		t.Fatal("the supervised plane changed to the committed one but the FakeIP runtime was not woken")
	}
}

var errTestD24 = testErrD24("abort native: NDM refused")

type testErrD24 string

func (e testErrD24) Error() string { return string(e) }
