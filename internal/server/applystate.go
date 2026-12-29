package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/changeset"
	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/model"
	"wayhop/internal/nativedns"
)

// The apply-state record is the one thing WayHop remembers about what it last applied: the desired
// snapshot (for the change review), the materialized artifacts (for boot converge, rollback and the
// reconcile loop) and the persisted acknowledgements. It lives next to the startup config so it
// survives a reboot on both platforms (DataDir may be tmpfs on OpenWrt).

// applyStateSchema is the on-disk schema of apply-state.json. 3 stores the revisions as
// content-addressed blobs (applystateblobs.go); a schema-2 record (inline revisions) is still read.
const applyStateSchema = 3

const applyStateFileName = "apply-state.json"

// appliedDesired is the saved configuration an Apply materialized: the change review diffs the
// current saved state against it. Only the apply-relevant subset matters (see DesiredInputsV1) but
// the whole config is stored so changeset.Diff has every field it reads.
type appliedDesired struct {
	Profile model.Profile `json:"profile"`
	Config  config.Config `json:"config"`
}

// appliedRevision is one applied state: what was asked for, when, and what was installed for it.
type appliedRevision struct {
	Rev string `json:"rev"`
	At  int64  `json:"at"`
	// Desired is nil when the record knows what was installed but not what was asked for (an
	// imported previous-stack ledger); the change review then reports no baseline.
	Desired         *appliedDesired            `json:"desired"`
	Materialization executionMaterializationV1 `json:"materialization"`
	// BootID is the kernel boot a Test (live) revision was applied in, empty when it could not be read.
	// The next process compares it to its own to tell a daemon restart, which leaves the Test running,
	// from a reboot. On Keenetic only a native revision can survive that reboot in startup-config;
	// liveNeedsRollbackOnBoot rolls it back rather than relying on the boot-id comparison alone.
	BootID string `json:"boot_id,omitempty"`
	// Build is the WayHop build that materialized this revision (engineBuildID), empty for a record of
	// a build from before the field. A record of another build may be generated differently by this
	// one: engineupdate.go compares once and offers one Apply. omitempty: older records read the same.
	Build string `json:"build,omitempty"`
	// form is the profile the core guard's core-free form was made from (coreguard.go); Desired stays the
	// committed one. WayHop's own resolver reads who it asks from it. Only in memory: a start builds the
	// form again.
	form *model.Profile
}

// applyInFlight marks an Apply that started mutating the router and has not recorded its result.
// A daemon that finds one at boot crashed mid-Apply: it converges to the committed state and logs.
type applyInFlight struct {
	At   int64  `json:"at"`
	Save bool   `json:"save"`
	Rev  string `json:"rev"`
	// Target is what the Apply was installing, nil when the record does not say. Boot undoes it
	// (adoptInFlightOnBoot): on OpenWrt its UCI writes are on flash before the record is. On disk it is
	// TargetRef, a blob like the revisions' (applystateblobs.go); TargetRef is unset in memory.
	Target    *appliedRevision    `json:"-"`
	TargetRef *appliedRevisionRef `json:"target,omitempty"`
	// over is the unfinishedApply this one was started over, whose values an interface it has not reached
	// still holds. Only in memory: for the rollback of this very run.
	over *appliedRevision
}

type applyLastResult struct {
	At    int64  `json:"at"`
	OK    bool   `json:"ok"`
	Rev   string `json:"rev"`
	Error string `json:"error,omitempty"`
}

type applyStateRecord struct {
	Schema    int              `json:"schema"`
	Committed *appliedRevision `json:"committed"`
	Live      *appliedRevision `json:"live"`
	InFlight  *applyInFlight   `json:"in_flight"`
	Acks      map[string]int64 `json:"acks"`
	Last      applyLastResult  `json:"last"`
	// RoutingOff is set while WayHop's routing is switched off (routingswitch.go). It lives here, not
	// in config.json, because it is a fact about what is installed on the router — the same thing this
	// record is about — and because config.json is rewritten wholesale by Settings, import, reset and
	// backup restore, any of which would silently flip routing back on without running anything.
	// omitempty keeps a record with routing on byte-identical to one written before the switch existed.
	RoutingOff *routingOffRecord `json:"routing_off,omitempty"`
	// RollbackOutstanding is set when a rollback of Live failed part way. Live stays recorded because
	// it is what the retry must undo, but the router no longer runs it as tested: the rollback may
	// already have installed the committed kernel plane before a later step (core stop, native commit,
	// postcheck) failed. Without the mark the reconcile loop read Live as the baseline, found its plane
	// missing and put it back: the plane that had broken connectivity, for good with auto-reboot off.
	// It is persisted so a restart still knows, and omitempty keeps a record without it byte-identical
	// to one written before it existed (an older record loads with it unset).
	RollbackOutstanding *rollbackOutstanding `json:"rollback_outstanding,omitempty"`
	// LiveFromOff is set while Live is a Test that switched routing on from the off state (an Apply with
	// switch_on): undoing it means switching routing off again, not restoring the committed revision,
	// which was not running. Named by Rev and At like RollbackOutstanding; omitempty as above.
	LiveFromOff *liveFromOff `json:"live_from_off,omitempty"`
	// Previous names the settings the last Apply replaced, for a day (applyprevious.go).
	Previous *previousRevision `json:"previous,omitempty"`
	// RecordLost says that something was applied here before and the record of it could not be read
	// (applystatekeep.go). It stays until something is applied again: not in restored.json, which the
	// operator dismisses.
	RecordLost bool `json:"record_lost,omitempty"`
}

// liveFromOff names the live Test that switched routing on, and the DNS-page chain the off state kept
// (written again by the switch-on, kept again when the Test is undone).
type liveFromOff struct {
	Rev      string               `json:"rev"`
	At       int64                `json:"at"`
	DNSChain []nativedns.ChainRow `json:"dns_chain,omitempty"`
	// DNSForward is the off state's kept OpenWrt dnsmasq forward, kept again when the Test is undone.
	DNSForward *nativedns.OpenWrtForward `json:"dns_forward,omitempty"`
}

// liveFromOffLocked is the record's LiveFromOff when it names the current Live, nil otherwise.
// Caller holds applyState.mu.
func liveFromOffLocked(rec *applyStateRecord) *liveFromOff {
	m := rec.LiveFromOff
	if m == nil || rec.Live == nil || m.Rev != rec.Live.Rev || m.At != rec.Live.At {
		return nil
	}
	return m
}

// liveSwitchedOnFromOff is the LiveFromOff mark when live is the record's Live and switched routing on
// from the off state; nil otherwise.
func (s *Server) liveSwitchedOnFromOff(live *appliedRevision) *liveFromOff {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	m := liveFromOffLocked(rec)
	if m == nil || !sameRevision(rec.Live, live) {
		return nil
	}
	out := *m
	return &out
}

// rollbackOutstanding names the live revision whose rollback failed (by Rev and At, which together
// identify one Apply) and why. Naming it, rather than flagging the record, keeps a mark that some
// writer forgot to clear from pinning a later Test to the committed revision.
type rollbackOutstanding struct {
	Rev   string `json:"rev"`
	At    int64  `json:"at"`
	Error string `json:"error,omitempty"`
	// KernelPlane is how far the rollback got with the kernel plane (rollbackPlane*), which decides the
	// plane the supervision loops keep installed (supervisedBaseline).
	KernelPlane string `json:"kernel_plane,omitempty"`
}

// What a failed rollback left in the kernel plane. A rollback runs native prepare, plugins, core, then
// the kernel plane; marking every failure as "the committed plane is in" made the reconcile loop install
// the committed plane under the Test's core and native interfaces after a rollback that never got to
// the kernel step (a core that would not restart, a native prepare refusal), breaking a router that
// worked, with no window left to catch it after a Roll back past the window or a boot rollback.
const (
	// rollbackPlaneTested: the rollback stopped before its kernel step. The Test's plane, and the core
	// and native interfaces it pairs with, are as the Test installed them; the zero value, so a mark
	// that does not say keeps the plane the router has.
	rollbackPlaneTested = ""
	// rollbackPlaneCommitted: the kernel step completed: the committed revision's plane is installed,
	// or the Test's removed when the committed revision has none (or there is no committed revision).
	rollbackPlaneCommitted = "committed"
	// rollbackPlaneUnknown: the kernel step ran and failed, so neither plane can be assumed, and either
	// one put back could sit under a core it does not pair with.
	rollbackPlaneUnknown = "unknown"
)

// kernelPlaneAfter is how far one execution that failed with err got with the kernel plane.
func kernelPlaneAfter(res applyExecResult, err error) string {
	if slices.Contains(res.Steps, stepKernel) {
		return rollbackPlaneCommitted
	}
	var stepErr *applyExecError
	if errors.As(err, &stepErr) && stepErr.Step == stepKernel {
		return rollbackPlaneUnknown
	}
	return rollbackPlaneTested
}

// applyStateStore holds the record in memory and mirrors every change to disk. The pointers it hands
// out are treated as immutable once published: mutations replace them, never edit them in place, so a
// reader that captured a baseline before an Apply keeps a consistent view.
type applyStateStore struct {
	mu      sync.Mutex
	path    string
	rec     applyStateRecord
	loaded  bool
	saveErr string // last persistence failure, surfaced by /api/state; cleared by the next good write
	// blobMemo maps the revisions the record holds to their blob names (applystateblobs.go).
	blobMemo map[*appliedRevision]revBlobs
	// guard is the core guard's core-free form while it stands in for the committed revision
	// (coreguard.go). In memory only: the condition is judged again after a restart.
	guard *coreGuardRecord
}

// known reports whether a materialization was actually recorded (as opposed to the zero value an
// imported pre-ledger baseline carries, which supplies a diff baseline and nothing to execute).
func (m *executionMaterializationV1) known() bool {
	return m != nil && m.SchemaVersion == ExecutionSnapshotSchemaV1
}

// applyStateFile is where the record lives: next to the startup config once StartApply told us
// where that is, else next to the sing-box config (the same directory on every real installation).
func (s *Server) applyStateFile() string {
	dir := s.stateDir()
	if dir == "" {
		dir = "."
	}
	return statePath(filepath.Join(dir, applyStateFileName))
}

// stateDir is the directory of apply-state.json and fastest-journal.json: the one StartApply was
// given, else the sing-box config's (both come from the daemon's configuration, never a constant);
// "" when neither is known.
func (s *Server) stateDir() string {
	if s.applyStateDir != "" {
		return s.applyStateDir
	}
	// Not s.cfg directly: a settings save rewrites it under cfgMu, which this path may already hold.
	if p := s.sbConfigPath.Load(); p != nil {
		if *p != "" {
			return filepath.Dir(*p)
		}
		return ""
	}
	// A Server built without New (tests) never noted the path: read it directly.
	if s.cfg != nil && s.cfg.SingBox.Config != "" {
		return filepath.Dir(s.cfg.SingBox.Config)
	}
	return ""
}

// noteSingBoxPath refreshes sbConfigPath from s.cfg. Call it with cfgMu held (or before the server
// is shared) after anything that writes s.cfg.
func (s *Server) noteSingBoxPath() {
	if s.cfg == nil {
		s.sbConfigPath.Store(nil)
		s.dataDirPath.Store(nil)
		return
	}
	p, d := s.cfg.SingBox.Config, s.cfg.DataDir
	s.sbConfigPath.Store(&p)
	s.dataDirPath.Store(&d)
}

// statePathTest is nil in production. The package's tests set it so that no test reads or writes
// the state files of the installed daemon (the default /opt/etc/wayhop) instead of a temporary
// directory: such a path is reported and moved aside.
var statePathTest func(path string) string

func statePath(path string) string {
	if statePathTest != nil {
		return statePathTest(path)
	}
	return path
}

// legacyAppliedSnapshotPath is where the pre-ledger stack kept the full applied inputs.
func (s *Server) legacyAppliedSnapshotPath() string {
	dir := ""
	// Through the mirrors, as stateDir reads them: this runs under the apply-state lock on the first
	// read of the record, and a settings save rewrites s.cfg under cfgMu at any moment. Read directly,
	// the two raced (TestConfigConcurrentAccessNoRace caught it, one run in a few).
	if d, p := s.dataDirPath.Load(), s.sbConfigPath.Load(); d != nil && p != nil {
		if dir = *d; dir == "" {
			dir = filepath.Dir(*p)
		}
	} else if s.cfg != nil { // a Server built without New (tests) never noted the paths
		dir = s.cfg.DataDir
		if dir == "" {
			dir = filepath.Dir(s.cfg.SingBox.Config)
		}
	}
	return filepath.Join(dir, "applied-snapshot.json")
}

// stateLocked returns the record, loading (and migrating) it on first use. Caller holds st.mu.
func (s *Server) stateLocked() *applyStateRecord {
	st := &s.applyState
	if st.loaded {
		return &st.rec
	}
	st.loaded = true
	st.path = s.applyStateFile()
	// Temps a crash left between persistLocked's create and rename; every write loads the record first
	// under st.mu, so none is in flight while it loads.
	atomicfile.RemoveStale(st.path)
	atomicfile.RemoveStale(st.path + safeCopyExt)
	st.rec = applyStateRecord{Schema: applyStateSchema, Acks: map[string]int64{}}
	raw, err := os.ReadFile(st.path)
	switch {
	case err == nil:
		atomicfile.RemoveStaleMatching(s.applyBlobDir(), "*"+applyBlobExt+".*.tmp")
		rec, decErr := s.decodeApplyState(raw)
		if decErr != nil {
			if s.stateFromCopyLocked(decErr) {
				return &st.rec
			}
			// A corrupt record (or a blob it names) means "WayHop owns nothing it can prove". Apply
			// still works; it will simply not remove anything it did not create in this life. Never fatal.
			log.Printf("apply-state: %s is unreadable (%v) — starting with an empty record", st.path, decErr)
			s.noteStateLostLocked(raw, decErr)
			return &st.rec
		}
		st.rec = rec
		s.settleLoadedLocked()
	case s.stateFromCopyLocked(err):
	case errors.Is(err, os.ErrNotExist):
		s.migrateApplyStateLocked()
	default:
		log.Printf("apply-state: cannot read %s: %v — starting with an empty record", st.path, err)
		s.noteStateLostLocked([]byte("?"), err)
	}
	return &st.rec
}

// settleLoadedLocked is what follows a record read from disk. Caller holds st.mu.
func (s *Server) settleLoadedLocked() {
	if s.applyState.rec.Acks == nil {
		s.applyState.rec.Acks = map[string]int64{}
	}
	s.expirePreviousLocked()
}

// persistLocked writes the record atomically. A failed write never fails an Apply — the datapath is
// in force — but it is recorded so /api/state can say the record will not survive a reboot.
func (s *Server) persistLocked() {
	st := &s.applyState
	s.syncGuardFormLiveLocked() // every change to the record goes through here
	st.rec.RecordLost = st.rec.RecordLost && st.rec.Committed == nil
	// Blobs first, then the record that names them, then the sweep of blobs nothing names any more
	// (applystateblobs.go has the crash-safety argument).
	b, keep, err := s.encodeApplyState()
	if err == nil {
		err = atomicfile.Write(st.path, b, 0o600)
	}
	if err == nil {
		s.keepStateCopyLocked(b, keep)
		s.sweepApplyBlobs(keep)
	}
	if err != nil {
		st.saveErr = err.Error()
		log.Printf("apply-state: could not persist %s (%v) — the datapath IS applied but this record will be lost on reboot", st.path, err)
		return
	}
	st.saveErr = ""
}

// syncGuardFormLiveLocked publishes the guard record whose core-free form the router runs now: the
// engaged guard of the committed revision while no Test runs over it and routing is on. A Test
// replaces the form with a configuration whose DNS may go through the very tunnel the form
// kill-switched, so WayHop's own lookups must not bypass dnsmasq then (routerResolverAddr); a
// rollback to the form makes it live again. Caller holds applyState.mu.
func (s *Server) syncGuardFormLiveLocked() {
	rec := s.stateLocked()
	g := s.applyState.guard
	if g == nil || rec.Live != nil || rec.RoutingOff != nil || !sameRevision(g.Committed, rec.Committed) {
		g = nil
	}
	s.guardFormLive.Store(g)
}

// appliedBaseline is what the router currently runs as far as WayHop knows: the live (Test) state
// while a window is open, else the committed state, else nil.
func (s *Server) appliedBaseline() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	if rec.Live != nil {
		return rec.Live
	}
	return s.committedRunningLocked(rec)
}

// committedRunningLocked is what the router runs in place of the committed revision: the core guard's
// core-free form while it stands in for exactly this committed revision, else the committed revision.
// Caller holds applyState.mu.
func (s *Server) committedRunningLocked(rec *applyStateRecord) *appliedRevision {
	if g := s.applyState.guard; g != nil && sameRevision(g.Committed, rec.Committed) {
		return g.Form
	}
	return rec.Committed
}

// rollbackBase is what a rollback of a Test puts back: the committed revision as the router runs it,
// which is the core guard's core-free form while the guard is engaged (the committed revision itself
// needs the core that cannot run).
func (s *Server) rollbackBase() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	return s.committedRunningLocked(s.stateLocked())
}

// supervisedBaseline is the revision the supervision loops put back when the router drops part of it
// (the kernel-plane reconcile, the routing-table re-seed, and what they report as installed): the
// applied baseline, except while a rollback of Live is outstanding. Then it is the plane that rollback
// left: the committed revision once its kernel step completed (Live is the configuration being undone,
// and putting its plane back re-broke what the rollback had fixed), Live while the rollback never got
// to the kernel plane (the committed plane under the Test's core and interfaces is neither
// configuration), and nil — nothing put back — when the kernel step itself failed.
func (s *Server) supervisedBaseline() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	if rec.Live == nil {
		return s.committedRunningLocked(rec)
	}
	switch mark := rollbackOutstandingLocked(rec); {
	case mark == nil || mark.KernelPlane == rollbackPlaneTested:
		return rec.Live
	case mark.KernelPlane == rollbackPlaneCommitted:
		return s.committedRunningLocked(rec)
	}
	return nil
}

// rollbackOutstandingLocked is the record's mark when it names the current Live, nil otherwise.
// Caller holds applyState.mu.
func rollbackOutstandingLocked(rec *applyStateRecord) *rollbackOutstanding {
	m := rec.RollbackOutstanding
	if m == nil || rec.Live == nil || m.Rev != rec.Live.Rev || m.At != rec.Live.At {
		return nil
	}
	return m
}

// liveRollbackFailed reports the failed rollback still outstanding for the live revision (a copy),
// nil when there is none.
func (s *Server) liveRollbackFailed() *rollbackOutstanding {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	m := rollbackOutstandingLocked(s.stateLocked())
	if m == nil {
		return nil
	}
	out := *m
	return &out
}

// noteRollbackFailed marks live's rollback outstanding after it failed. Only while live is still the
// record's Live: a Test, Keep or routing switch that replaced it since owns the record now. Matched by
// Rev and At because the window's closure holds the revision runApply built, of which the record keeps
// a copy. plane is how far this attempt got with the kernel plane (rollbackTo). Caller holds applyMu,
// as every rollback does.
func (s *Server) noteRollbackFailed(live *appliedRevision, plane string, err error) {
	if live == nil {
		return
	}
	// A rollback that failed past its kernel step moved the plane the router runs (supervisedBaseline):
	// the loops serving from it resync now, as after any recorded plane change.
	defer s.kickNativeResolver()
	defer s.kickFakeIP()
	// A carried tunnel this Apply created dials directly until its controller moves it: now, not at
	// the controller's next probe.
	defer s.kickUnderlay()
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	if rec.Live == nil || rec.Live.Rev != live.Rev || rec.Live.At != live.At {
		return
	}
	// A retry that stopped before the kernel step did not touch the plane: it is still what the
	// earlier attempt left. Recording "tested" over a plane that attempt had already rolled back put
	// the reconcile loop back on the Test's plane.
	if prev := rollbackOutstandingLocked(rec); prev != nil && plane == rollbackPlaneTested {
		plane = prev.KernelPlane
	}
	msg := ""
	if err != nil {
		msg = outputTail(err.Error(), 512)
	}
	rec.RollbackOutstanding = &rollbackOutstanding{Rev: live.Rev, At: live.At, Error: msg, KernelPlane: plane}
	s.persistLocked()
}

// noteLiveRollbackOutstanding records rev as the live state with its rollback outstanding when the
// record has no live state to mark: an Apply whose execution and whose rollback both failed while no
// Test was live, or the Test left from before routing was switched off whose tunnels switching on
// could not remove. The router runs part of it, and the mark is what status, Roll back, the reconcile
// loop and Keep already read for a rollback that failed part way. plane is as for noteRollbackFailed,
// with rev as the tested revision. Caller holds applyMu.
func (s *Server) noteLiveRollbackOutstanding(rev *appliedRevision, plane string, err error) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	live := *rev
	live.BootID = s.bootID()
	rec.Live = &live
	msg := ""
	if err != nil {
		msg = outputTail(err.Error(), 512)
	}
	rec.RollbackOutstanding = &rollbackOutstanding{Rev: live.Rev, At: live.At, Error: msg, KernelPlane: plane}
	s.persistLocked()
}

// sameRevision reports whether a and b are the same Apply. Rev and At together identify one: the record
// keeps a copy of the revision runApply built, so pointers do not compare.
func sameRevision(a, b *appliedRevision) bool {
	return a != nil && b != nil && a.Rev == b.Rev && a.At == b.At
}

// committedRevision is the rollback target of a Test window and what boot converges to.
func (s *Server) committedRevision() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	return s.stateLocked().Committed
}

// liveRevision is the unsaved (Test) state, nil when no window is open.
func (s *Server) liveRevision() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	return s.stateLocked().Live
}

// applyStateSnapshot returns a copy of the record's scalar parts for handlers.
func (s *Server) applyStateSnapshot() (rec applyStateRecord, saveErr string) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec = *s.stateLocked()
	acks := make(map[string]int64, len(rec.Acks))
	for id, at := range rec.Acks {
		acks[id] = at
	}
	rec.Acks = acks
	return rec, s.applyState.saveErr
}

// recordApplied advances the record after a successful execution: a saving Apply becomes the
// committed state (and closes any window), a Test becomes the live state.
func (s *Server) recordApplied(save bool, rev *appliedRevision) {
	_ = s.recordAppliedFrom(save, rev, nil)
}

// recordAppliedFrom is recordApplied; fromOff, when not nil, is the routing-off record this Apply
// switched routing on from (runApply with switch_on): the same write clears it, so the record never
// says both "off" and "this revision runs", and a Test is marked so that undoing it switches routing
// off again (LiveFromOff). A Test applied over such a Test inherits the mark: the committed revision
// was not running before either of them.
//
// The error is the record's write: the configuration runs, but a restart returns to what the file on
// flash still says. The record in RAM is updated all the same, because it describes the router.
func (s *Server) recordAppliedFrom(save bool, rev *appliedRevision, fromOff *routingOffRecord) error {
	if fromOff != nil {
		defer s.kickEngineCheck() // skipped while routing was off
	}
	// The forwarder follows the applied revision; tell its loop now rather than at its next tick.
	defer s.kickNativeResolver()
	defer s.kickFakeIP()
	// A carried tunnel this Apply created dials directly until its controller moves it: now, not at
	// the controller's next probe.
	defer s.kickUnderlay()
	// This build materialized rev: it is what this build generates, so no WayHop update is pending
	// over it (engineupdate.go). rev is not published yet.
	rev.Build = s.engineBuild()
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	var mark *liveFromOff
	if fromOff != nil {
		rec.RoutingOff = nil
		mark = &liveFromOff{DNSChain: fromOff.DNSChain, DNSForward: fromOff.DNSForward}
	} else if prev := liveFromOffLocked(rec); prev != nil {
		inherited := *prev
		mark = &inherited
	}
	rec.LiveFromOff = nil
	if save {
		s.keepPreviousLocked(rec, rev)
		rec.Committed = rev
		rec.Live = nil
		s.applyState.guard = nil // a new committed revision; the core guard judges it afresh
		s.guardBypass.Store(nil)
	} else {
		live := *rev
		live.BootID = s.bootID()
		rec.Live = &live
		if mark != nil {
			mark.Rev, mark.At = live.Rev, live.At
			rec.LiveFromOff = mark
		}
	}
	rec.RollbackOutstanding = nil // whatever was left to undo, this Apply executed over it
	rec.InFlight = nil
	rec.Last = applyLastResult{At: time.Now().Unix(), OK: true, Rev: rev.Rev}
	s.persistLocked()
	if save {
		s.flushListCachesOnCommit()
	}
	return s.saveErrLocked()
}

// saveErrLocked is the last record write's failure, nil when it worked. Caller holds applyState.mu.
func (s *Server) saveErrLocked() error {
	if s.applyState.saveErr == "" {
		return nil
	}
	return errors.New(s.applyState.saveErr)
}

// flushListCachesOnCommit writes the routing-list feed caches the committed configuration was built
// from, if they changed since their last (rate-limited) flash write: after a reboot the saved profile
// then matches what was committed instead of showing the caches' newer fetch as an unapplied change.
// Skipped when nothing changed, so a run of Applies costs no extra write.
func (s *Server) flushListCachesOnCommit() {
	if s.store == nil {
		return
	}
	if err := s.store.FlushListCaches(); err != nil {
		log.Printf("apply-state: flush routing-list feed caches: %v", err)
	}
}

// recordCommit keeps the live state: it becomes committed and the window closes. When the record cannot
// be written nothing is kept: the file still names the Test as unsaved, so the next boot rolls it back,
// and Keep must not have said otherwise.
func (s *Server) recordCommit() error {
	defer s.kickEngineCheck()
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	before, guard := *rec, s.applyState.guard
	if rec.Live != nil {
		s.keepPreviousLocked(rec, rec.Live)
		rec.Committed = rec.Live
		rec.Live = nil
		s.applyState.guard = nil // a new committed revision; the core guard judges it afresh
	}
	rec.RollbackOutstanding = nil
	rec.LiveFromOff = nil
	s.persistLocked()
	if err := s.saveErrLocked(); err != nil {
		*rec, s.applyState.guard = before, guard
		s.syncGuardFormLiveLocked()
		return err
	}
	if before.Live != nil {
		s.guardBypass.Store(nil)
	}
	s.flushListCachesOnCommit()
	return nil
}

// recordRollback drops the live state: the router runs the committed state again.
func (s *Server) recordRollback() {
	// The reverted configuration may have other FakeIP lists than the tested one, and may run no core
	// where the Test ran one: the FakeIP runtime and the native resolver resync now, as after an Apply.
	// The rollback stopped the core already; waiting for the resolver's tick left clients without DNS.
	defer s.kickFakeIP()
	defer s.kickNativeResolver()
	defer s.kickEngineCheck() // the committed revision runs again: a WayHop update over it shows again
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	rec.Live = nil
	rec.RollbackOutstanding = nil
	rec.LiveFromOff = nil
	rec.InFlight = nil
	s.persistLocked()
}

// recordFailure notes a failed Apply without touching the applied revisions.
func (s *Server) recordFailure(rev string, err error) { s.recordFailureLeaving(rev, err, nil) }

// recordFailureLeaving is recordFailure for an Apply after which left is still on the router beside what
// the record says runs: it stays in flight, for the next rollback or removal to undo (unfinishedApply).
func (s *Server) recordFailureLeaving(rev string, err error, left *appliedRevision) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	rec.InFlight = nil
	if left != nil {
		rec.InFlight = &applyInFlight{At: left.At, Rev: left.Rev, Target: left}
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	rec.Last = applyLastResult{At: time.Now().Unix(), OK: false, Rev: rev, Error: msg}
	s.persistLocked()
}

func (s *Server) setInFlight(save bool, rev string) { s.setInFlightTarget(save, rev, nil) }

// setInFlightTarget is setInFlight with what the Apply installs, for boot to undo when it is cut short.
// Its blobs are the ones recordApplied names a moment later, so an Apply that works writes them once.
func (s *Server) setInFlightTarget(save bool, rev string, target *appliedRevision) {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	var over *appliedRevision
	if rec.InFlight != nil {
		over = rec.InFlight.Target
	}
	rec.InFlight = &applyInFlight{At: time.Now().Unix(), Save: save, Rev: rev, Target: target, over: over}
	s.persistLocked()
}

// cutApply is the Apply a previous process was cut short in while a Test ran, until the rollback of
// that Test has undone it too; nil otherwise. Caller holds applyMu, so no Apply is running now.
func (s *Server) cutApply() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	if rec := s.stateLocked(); rec.InFlight != nil && rec.Live != nil {
		return rec.InFlight.Target
	}
	return nil
}

// startedOver is the unfinishedApply the running Apply was started over, nil for none.
func (s *Server) startedOver() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	if rec := s.stateLocked(); rec.InFlight != nil {
		return rec.InFlight.over
	}
	return nil
}

// unfinishedApply is an Apply that was cut short, or that failed and could not be undone, while something
// else is the state to go back to: a Test (cutApply) or routing switched off. nil otherwise. Caller holds
// applyMu, so no Apply is running now.
func (s *Server) unfinishedApply() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	if rec := s.stateLocked(); rec.InFlight != nil {
		return rec.InFlight.Target
	}
	return nil
}

// adoptInFlightOnBoot makes an Apply the previous process did not finish something boot undoes. Power
// lost after OpenWrt's UCI was committed left the new values on flash with a record that named only the
// revision: the committed plan's preflight then refused them, before the core step, at every attempt,
// so the router came up without its VPN until somebody applied again. With no Test in the record the
// cut Apply takes that place; over a Test it stays in InFlight (cutApply), and the Test no longer runs
// as tested, so it cannot be kept. With routing off it stays in InFlight too: the off state's own boot
// pass undoes it (removeForOffLocked).
func (s *Server) adoptInFlightOnBoot() {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	if rec.InFlight == nil || rec.InFlight.Target == nil || rec.RoutingOff != nil {
		return
	}
	if rec.Live == nil {
		rec.Live, rec.InFlight.Target = rec.InFlight.Target, nil
	}
	rec.RollbackOutstanding = &rollbackOutstanding{Rev: rec.Live.Rev, At: rec.Live.At,
		Error: "an Apply was cut short by a restart", KernelPlane: rollbackPlaneUnknown}
}

// setAcks records (acked=true) or forgets (acked=false) acknowledgements by finding id.
func (s *Server) setAcks(ids []string, acked bool) {
	if len(ids) == 0 {
		return
	}
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	now := time.Now().Unix()
	changed := false
	for _, id := range ids {
		if id == "" {
			continue
		}
		if acked {
			if _, ok := rec.Acks[id]; !ok {
				rec.Acks[id] = now
				changed = true
			}
		} else if _, ok := rec.Acks[id]; ok {
			delete(rec.Acks, id)
			changed = true
		}
	}
	if changed {
		s.persistLocked()
	}
}

func (s *Server) isAcked(id string) bool {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	_, ok := s.stateLocked().Acks[id]
	return ok
}

// ackedIDs lists the persisted acknowledgements, sorted.
func (s *Server) ackedIDs() []string {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	out := make([]string, 0, len(rec.Acks))
	for id := range rec.Acks {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// discardLiveOnBoot drops what a previous process left half done: the in-flight marker always, and a
// live (Test) state unless keepLive — a Test that is still on the router stays recorded until boot has
// rolled it back, because the record is the only thing that says what to undo. Returns whether there
// was anything.
func (s *Server) discardLiveOnBoot(keepLive bool) bool {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	had := rec.Live != nil || rec.InFlight != nil
	if rec.Live != nil {
		if keepLive {
			log.Printf("apply-state: an unsaved (Test) state %s was left by the previous process and is still on the router — rolling it back to the committed configuration", rec.Live.Rev)
		} else {
			log.Printf("apply-state: an unsaved (Test) state %s was left by the previous process — discarded, the router runs the saved configuration", rec.Live.Rev)
			rec.Live = nil
			rec.RollbackOutstanding = nil
		}
	}
	if rec.InFlight != nil {
		log.Printf("apply-state: an Apply of %s (save=%v) did not finish before the previous process stopped — converging to the committed state", rec.InFlight.Rev, rec.InFlight.Save)
		if rec.InFlight.Target == nil || (rec.Live == nil && rec.RoutingOff == nil) {
			rec.InFlight = nil // otherwise unfinishedApply, until the rollback or the off state has undone it
		}
	}
	if had {
		s.persistLocked()
	}
	return had
}

// bootID is the kernel's id for the current boot, "" where it cannot be read.
func (s *Server) bootID() string {
	if s.bootIDOf != nil {
		return s.bootIDOf()
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// --- migration from the previous stacks -------------------------------------------------------

// legacyLedgerCheckpoint / legacyLedgerManifest / legacyLedgerBlob are the pieces of the previous
// "strict ledger" persistence this loader still understands, without any HMAC check: the router
// runs what the ledger describes and the record only needs to know what that is.
type legacyLedgerRef struct {
	State       string `json:"state"`
	ManifestRev string `json:"manifest_rev"`
}

type legacyLedgerCheckpoint struct {
	SchemaVersion int             `json:"schema_version"`
	Current       legacyLedgerRef `json:"current"`
	Committed     legacyLedgerRef `json:"committed"`
}

type legacyLedgerManifest struct {
	Descriptor struct {
		DesiredRev string `json:"desired_rev"`
	} `json:"descriptor"`
	ExecutionBlobRev string `json:"execution_blob_rev"`
}

type legacyLedgerBlob struct {
	Payload []byte `json:"payload"`
}

// legacyAppliedSnapshot is the pre-ledger applied-snapshot.json shape.
type legacyAppliedSnapshot struct {
	Hash    string        `json:"hash"`
	Config  config.Config `json:"config"`
	Profile model.Profile `json:"profile"`
}

// migrateApplyStateLocked builds the first record from whatever the previous stacks left behind.
// Best-effort at every step: anything unreadable simply contributes nothing.
func (s *Server) migrateApplyStateLocked() {
	st := &s.applyState
	dir := filepath.Dir(st.path)
	imported := false
	if rev := importLegacyLedger(filepath.Join(dir, "apply-ledger-v1")); rev != nil {
		st.rec.Committed = rev
		imported = true
		log.Printf("apply-state: imported the previous ledger's committed materialization (rev %s)", rev.Rev)
	}
	if snap, ok := readLegacyAppliedSnapshot(s.legacyAppliedSnapshotPath()); ok {
		if st.rec.Committed == nil {
			desired, err := newDesiredSnapshot(snap.Config, snap.Profile, 0)
			if err == nil {
				st.rec.Committed = &appliedRevision{
					Rev: desired.DesiredRev, At: snap.at,
					Desired: &appliedDesired{Profile: snap.Profile, Config: snap.Config},
				}
				imported = true
				log.Printf("apply-state: imported the pre-ledger applied snapshot as the review baseline (rev %s); nothing is known about what it installed", desired.DesiredRev)
			}
		} else if st.rec.Committed.Desired == nil {
			st.rec.Committed.Desired = &appliedDesired{Profile: snap.Profile, Config: snap.Config}
			log.Printf("apply-state: the pre-ledger applied snapshot supplies the review baseline for the imported ledger state")
		}
	}
	if imported {
		s.persistLocked()
	}
}

// importLedgerRef names which ledger pointer to import: committed when known, else current.
func importLedgerRef(cp legacyLedgerCheckpoint) (string, bool) {
	for _, ref := range []legacyLedgerRef{cp.Committed, cp.Current} {
		if ref.State == "known" && isLowerHexRevision(ref.ManifestRev, reviewSHA256HexLen) {
			return ref.ManifestRev, true
		}
	}
	return "", false
}

// importLegacyLedger reads apply-ledger-v1/checkpoint.json → manifest → blob and decodes the
// materialization payload. nil when anything is missing or unreadable.
func importLegacyLedger(root string) *appliedRevision {
	raw, err := os.ReadFile(filepath.Join(root, "checkpoint.json"))
	if err != nil {
		return nil
	}
	var cp legacyLedgerCheckpoint
	if json.Unmarshal(raw, &cp) != nil {
		log.Printf("apply-state: previous ledger checkpoint is unreadable — not imported")
		return nil
	}
	manifestRev, ok := importLedgerRef(cp)
	if !ok {
		return nil
	}
	rawManifest, err := os.ReadFile(filepath.Join(root, "manifests", manifestRev+".json"))
	if err != nil {
		log.Printf("apply-state: previous ledger manifest %s is unreadable — not imported: %v", manifestRev, err)
		return nil
	}
	var manifest legacyLedgerManifest
	if json.Unmarshal(rawManifest, &manifest) != nil ||
		!isLowerHexRevision(manifest.Descriptor.DesiredRev, reviewSHA256HexLen) ||
		!isLowerHexRevision(manifest.ExecutionBlobRev, reviewSHA256HexLen) {
		log.Printf("apply-state: previous ledger manifest %s is malformed — not imported", manifestRev)
		return nil
	}
	rawBlob, err := os.ReadFile(filepath.Join(root, "blobs", manifest.ExecutionBlobRev+".json"))
	if err != nil {
		log.Printf("apply-state: previous ledger blob %s is unreadable — not imported: %v", manifest.ExecutionBlobRev, err)
		return nil
	}
	var blob legacyLedgerBlob
	if json.Unmarshal(rawBlob, &blob) != nil || len(blob.Payload) == 0 {
		log.Printf("apply-state: previous ledger blob %s is malformed — not imported", manifest.ExecutionBlobRev)
		return nil
	}
	materialization, err := decodeLegacyMaterialization(blob.Payload)
	if err != nil {
		log.Printf("apply-state: previous ledger materialization could not be decoded — not imported: %v", err)
		return nil
	}
	at := time.Now().Unix()
	if info, statErr := os.Stat(filepath.Join(root, "checkpoint.json")); statErr == nil {
		at = info.ModTime().Unix()
	}
	return &appliedRevision{Rev: manifest.Descriptor.DesiredRev, At: at, Materialization: materialization}
}

// decodeLegacyMaterialization decodes a previous-stack execution blob payload leniently: fields
// that no longer exist (input revisions, retire lists, AWG host facts) are ignored, and the plugin
// list — which the previous stack could not populate in production — is dropped when it does not
// decode into specs.
func decodeLegacyMaterialization(payload []byte) (executionMaterializationV1, error) {
	var m executionMaterializationV1
	if err := json.Unmarshal(payload, &m); err != nil {
		return executionMaterializationV1{}, fmt.Errorf("decode payload: %w", err)
	}
	if m.SchemaVersion != ExecutionSnapshotSchemaV1 {
		return executionMaterializationV1{}, fmt.Errorf("unsupported materialization schema %d", m.SchemaVersion)
	}
	plugins := m.Plugins[:0]
	for _, spec := range m.Plugins {
		if spec.ID != "" && spec.Endpoint.ID == spec.ID {
			plugins = append(plugins, spec)
		}
	}
	m.Plugins = plugins
	if len(m.Plugins) == 0 && m.PluginAction == ExecutionEnsurePresent {
		m.PluginAction = ExecutionEnsureAbsent
	}
	return m, nil
}

type legacyAppliedSnapshotFile struct {
	legacyAppliedSnapshot
	at int64
}

func readLegacyAppliedSnapshot(path string) (legacyAppliedSnapshotFile, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return legacyAppliedSnapshotFile{}, false
	}
	var snap legacyAppliedSnapshot
	if json.Unmarshal(raw, &snap) != nil || snap.Hash == "" {
		return legacyAppliedSnapshotFile{}, false
	}
	out := legacyAppliedSnapshotFile{legacyAppliedSnapshot: snap, at: time.Now().Unix()}
	if info, err := os.Stat(path); err == nil {
		out.at = info.ModTime().Unix()
	}
	return out, true
}

// --- pending / effective ---------------------------------------------------------------------

// applyPendingView is what /api/state and the plan agree on about saved vs applied.
type applyPendingView struct {
	SavedRev          string
	AppliedRev        string
	AppliedAt         int64
	Pending           bool
	NothingConfigured bool
	WindowOpen        bool
	// EditsPending is the saved configuration differing from the applied one; Pending is that or a
	// WayHop update (Engine) waiting for one Apply.
	EditsPending bool
	Engine       *engineUpdateView
}

// pendingView computes the saved/applied relation from one desired snapshot and the baseline.
func (s *Server) pendingView(desired DesiredSnapshot) applyPendingView {
	view := applyPendingView{SavedRev: desired.DesiredRev}
	base := s.appliedBaseline()
	view.WindowOpen = s.liveRevision() != nil
	if base == nil {
		// Nothing applied yet. A profile that asks for no datapath has nothing an Apply would
		// change, so a fresh install is not greeted with "unapplied changes" over an empty config.
		view.NothingConfigured = desiredProfileRequestsNoDatapath(desired.Profile)
		view.Pending = !view.NothingConfigured
		view.EditsPending = view.Pending
		return view
	}
	view.AppliedRev, view.AppliedAt = base.Rev, base.At
	view.EditsPending = base.Rev != desired.DesiredRev
	view.Engine = s.engineUpdate()
	view.Pending = view.EditsPending || view.Engine != nil
	return view
}

// desiredProfileRequestsNoDatapath reports whether the saved profile asks WayHop to run nothing at
// all. Every field that can produce a router-visible artifact is listed: an endpoint or group is a
// tunnel, a rule or routing list is a route, a device group is a scope a routing list references,
// and a non-nil DNS plane emits a resolver block. Missing one here would under-report a real pending
// change, so this deliberately mirrors the Profile struct field for field rather than sampling a
// couple of them.
func desiredProfileRequestsNoDatapath(profile model.Profile) bool {
	return len(profile.Endpoints) == 0 && len(profile.Groups) == 0 && len(profile.Rules) == 0 &&
		len(profile.RoutingLists) == 0 && len(profile.DeviceGroups) == 0 && profile.DNS == nil
}

// Effective-state verdicts: whether the APPLIED revision is actually in force at runtime. Saved-vs-
// applied alone cannot answer this — the config can be written and recorded while nothing runs it.
const (
	effectiveApplied = "applied" // verified in force
	effectiveDrift   = "drift"   // verified NOT in force — runtime contradicts the applied revision
	effectiveUnknown = "unknown" // cannot be verified; NEVER assume success (spec: report unknown)
)

// effectiveState reports whether the applied revision is actually in force, plus a short reason.
// Deliberately conservative: it claims "applied" ONLY when WayHop can attribute the running datapath
// to its own record, and returns "unknown" whenever attribution is impossible — notably MONITOR MODE,
// where a sing-box the user (or an init script) started is serving traffic from a config WayHop does
// not drive. Cheap enough for UI polling: process-state predicates and the last reconcile verdict, no
// exec of the core and no device probes.
func (s *Server) effectiveState(base *appliedRevision) (verdict, reason string) {
	switch {
	case s.routingIsOff():
		// Deliberately not "drift": nothing contradicts what the operator asked for. The applied
		// revision is simply not in force, and the switch's own banner says why.
		return effectiveUnknown, "WayHop's routing is switched off — the router routes on its own until it is switched back on"
	case base == nil:
		return effectiveUnknown, "nothing applied yet"
	case s.config().Demo:
		return effectiveUnknown, "demo mode — no real datapath to verify"
	case s.singbox == nil:
		return effectiveUnknown, "core manager unavailable"
	case !base.Materialization.known():
		return effectiveUnknown, "the applied state predates this record — nothing is known about what it installed"
	}
	m := &base.Materialization
	if m.Core.Action != ExecutionEnsurePresent {
		// The core is intentionally down: the kernel plane (or the native tunnels) is the datapath.
		if s.singbox.Running() && s.singbox.Desired() {
			return effectiveDrift, "the applied configuration does not use sing-box, but WayHop's core is running"
		}
		if m.Kernel.Action == ExecutionEnsurePresent {
			observed := s.kernelPlaneObserved()
			if why, _ := s.namesOff(); why != "" && observed != kernelPlaneMissing {
				return effectiveDrift, why
			}
			switch observed {
			case kernelPlanePresent:
				return effectiveApplied, "kernel routing plane verified in place"
			case kernelPlaneMissing:
				return effectiveDrift, "the kernel routing plane is missing — WayHop reinstalls it on its next reconcile"
			}
			return effectiveUnknown, "the kernel routing plane has not been verified yet"
		}
		return effectiveApplied, "native datapath applied — sing-box is intentionally not running"
	}
	v, reason := coreEffective(s.singbox.Available(), s.singbox.Desired(), s.singbox.Running())
	if v == effectiveDrift && s.singbox.Desired() && !s.singbox.Running() {
		// The core was asked to run and isn't. Classify WHY from its log tail so the UI can show an
		// actionable cause + remedy instead of a bare "not running" — this is the state a crash-restart
		// loop sits in, where the raw reason is otherwise never surfaced anywhere. Kept out of the pure
		// function because it reads the log, which is what makes the rest of the decision testable.
		if f := core.ClassifyStartFailure(s.singbox.LogLines()); f.Kind != "" {
			reason += ": " + f.Summary()
		}
	}
	return v, reason
}

// coreEffective is the sing-box half of the verdict, as a pure function of the three predicates it
// reads. Extracted because those predicates are unexported state on the core manager, so the rule
// below could not be exercised at all — and the one case nothing exercised was wrong.
//
// MONITOR MODE is the case: WayHop did not start the core, and one is running anyway. The function's
// own comment said "may be serving a completely different config — unverifiable by construction",
// the doc above effectiveState promises "unknown … notably MONITOR MODE", and the line underneath
// says "cannot attribute runtime to the applied config" — while the code returned APPLIED with the
// reason "core running the applied config". A panel reading that tells the operator their applied
// revision is in force on the strength of a process WayHop neither started nor can inspect.
func coreEffective(available, desired, running bool) (verdict, reason string) {
	switch {
	case !available:
		return effectiveDrift, "sing-box binary not present — the applied config cannot be running"
	case desired && running:
		// WayHop started the core, so its liveness IS attributable to the applied config.
		return effectiveApplied, "core running the applied config"
	case desired:
		return effectiveDrift, "core was started for the applied config but is not running"
	case running:
		return effectiveUnknown, "a core is running that WayHop did not start — it may be serving a different configuration, so nothing here can be attributed to the applied revision"
	default:
		return effectiveUnknown, "core not managed by WayHop (externally started or stopped) — cannot attribute runtime to the applied config"
	}
}

// handleState (GET /api/state) exposes the saved/applied/pending view for the UI's Apply banner, plus
// the EFFECTIVE verdict (is the applied revision actually in force?). It is a distinct endpoint from
// /api/apply/status (which carries the fail-safe countdown, whose own `pending` field means something
// else — the open rollback window, not unapplied config).
func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "the saved configuration is changing — retry")
		return
	}
	view := s.pendingView(desired)
	base := s.appliedBaseline()
	verdict, reason := s.effectiveState(base)
	if g := s.coreGuardRecordNow(); g != nil && s.liveRevision() == nil {
		// What runs is the committed configuration without what needed sing-box: say that, not only
		// that the plane it runs is verified.
		reason = g.Message
	}
	// §1.1 lifecycle: which of the five distinct states this configuration is in, with the label,
	// plain-language detail and the actions valid HERE — so the UI never shows an ambiguous
	// "Saved"/"Applied" that could mean stored-but-inactive, running-but-revertible, or verified.
	// The same change set the Review & Apply panel lists (planChanges), so the header button's count
	// ("Review & Apply · 11") and the dialog cannot disagree. Pure diff, no I/O: cheap on every poll.
	changes := s.planChanges(desired, base)
	pendingCount := changes.Count
	if view.Pending && pendingCount == 0 {
		pendingCount = 1 // pending with no baseline to diff against: at least one, count unknown
	}
	// A live (Test) revision is live-not-committed whether or not a fail-safe window still watches it,
	// but only an armed window rolls it back on its own. Since wave 5 a window that ends without Keep
	// rolls back, so a Test running with no window is left only by a daemon restart during the Test
	// (the new process starts with no window); reporting that as armed told the user it "will roll
	// back automatically" when nothing would (issue #1).
	failsafeArmed := s.failsafe != nil && s.failsafe.Status().Pending
	life := changeset.Describe(changeset.LifecycleInputs{
		PendingChanges: pendingCount, FailSafeArmed: failsafeArmed,
		LiveUnsaved: view.WindowOpen && !failsafeArmed,
		Effective:   verdict, EffectiveReason: reason,
		NothingConfigured: view.NothingConfigured,
		NeverApplied:      base == nil && !s.routingIsOff() && (s.singbox == nil || !s.singbox.Running()),
	})
	_, saveErr := s.applyStateSnapshot()
	resp := map[string]any{
		"saved_hash":   view.SavedRev,
		"applied_hash": view.AppliedRev,
		"applied_at":   view.AppliedAt,
		"pending":      view.Pending,
		// pending_count is the number of rows in the review (0 when there is no baseline to diff).
		"pending_count": changes.Count,
		// feed_count is how many of those rows are feed updates rather than the user's own edits.
		"feed_count":         changes.FeedCount,
		"nothing_configured": view.NothingConfigured,
		"lifecycle":          life,
		// effective answers "is the applied revision REALLY in force?" — applied | drift | unknown.
		// The UI must not render success on "unknown"; that is the explicit not-verified signal.
		"effective":        verdict,
		"effective_reason": reason,
		"window_open":      view.WindowOpen,
	}
	// The datapath was applied, but the RECORD of it could not be written (a read-only or full
	// config dir). Surface it so the UI shows a recovery action instead of an unqualified success — a
	// reboot would otherwise reload nothing and report the applied revision "unknown". Present only
	// when set, so a healthy state stays byte-identical.
	if saveErr != "" {
		resp["state_persistence_error"] = saveErr
	}
	// A new WayHop build generates another configuration for the applied state (engineupdate.go): the
	// review lists it as one row, counted in pending_count. Present only when there is one.
	if changes.EngineUpdate != nil {
		resp["engine_update"] = changes.EngineUpdate
	}
	resp["routing"] = s.routingSwitchView()
	if why, _ := s.namesOff(); why != "" {
		resp["names_off"] = why
	}
	if ev := s.restoredNow(); len(ev) > 0 {
		resp["restored"] = ev
	}
	if p := s.previousSettings(); p != nil {
		resp["previous"] = p
	}
	// The core guard (coreguard.go): sing-box cannot run, so the committed configuration runs without
	// what needed it. Present only while it has something to say.
	if g := s.coreGuardStateView(); g != nil {
		resp["core_guard"] = g
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}
