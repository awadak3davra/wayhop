package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/changeset"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// engineupdate.go: a new WayHop build that generates another configuration for the same saved state
// is offered as one review row, and one Apply clears it.

// engine_server is an applied, committed configuration recorded by "the previous build": the record's
// Build is another build's, and this server runs build "new".
func engine_server(t *testing.T, mutate func(m *executionMaterializationV1)) *Server {
	t.Helper()
	s, _ := applytest_server(t)
	s.engineUpd.build = func() string { return "new" }
	apply_seedVLESS(t, s)
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if c := s.committedRevision(); c == nil || c.Build != "new" {
		t.Fatalf("an Apply must stamp the build it ran: %+v", c)
	}
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	old := *rec.Committed
	old.Build = "old"
	if mutate != nil {
		m := old.Materialization
		m.Core.Config = append([]byte(nil), m.Core.Config...)
		mutate(&m)
		old.Materialization = m
	}
	rec.Committed = &old
	s.persistLocked()
	s.applyState.mu.Unlock()
	return s
}

func engine_get(t *testing.T, s *Server, h http.HandlerFunc, url string) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, url, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("%s: %d %s", url, w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %v", url, err)
	}
	return out
}

// A comparison that keeps failing for the same record is tried with a growing wait, not every two
// minutes for the daemon's lifetime: each try is a capture and a compile under the Apply lock.
func TestEngineUpdate_AFailingComparisonBacksOff(t *testing.T) {
	s := engine_server(t, nil)
	s.engineUpd.compute = func(context.Context, *appliedRevision) ([]string, error) {
		return nil, errors.New("access policies missing: Policy0")
	}
	var waits []time.Duration
	for i := 0; i < 12; i++ {
		if !s.engineCheck(context.Background()) {
			t.Fatalf("try %d: a failed comparison is not tried again", i)
		}
		waits = append(waits, s.engineUpd.retryIn)
	}
	if waits[0] != engineCheckRetry || waits[1] != 2*engineCheckRetry || waits[2] != 4*engineCheckRetry {
		t.Fatalf("waits %v: not doubled", waits)
	}
	if last := waits[len(waits)-1]; last != engineCheckRetryMax {
		t.Fatalf("waits %v: the last is %s, not the cap", waits, last)
	}
	// A comparison that works ends the count: the next failure starts from the short wait.
	s.engineUpd.compute = func(context.Context, *appliedRevision) ([]string, error) { return nil, nil }
	if s.engineCheck(context.Background()) || s.engineUpd.fails != 0 {
		t.Fatalf("a working comparison left fails at %d", s.engineUpd.fails)
	}
}

// A check that starts while an earlier one's retry is still waiting supersedes it: the waiting retry
// must not fire as well, or every Apply during a failure would add one more retry chain.
func TestEngineUpdate_ANewCheckSupersedesAWaitingRetry(t *testing.T) {
	s := engine_server(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan struct{}, 8)
	timers := make(chan chan time.Time, 8) // one per retry that starts waiting
	s.engineUpd.mu.Lock()
	s.engineUpd.enabled, s.engineUpd.ctx = true, ctx
	s.engineUpd.compute = func(context.Context, *appliedRevision) ([]string, error) {
		ran <- struct{}{}
		return nil, errors.New("the router state could not be read")
	}
	s.engineUpd.after = func(time.Duration) <-chan time.Time {
		c := make(chan time.Time, 1)
		timers <- c
		return c
	}
	s.engineUpd.mu.Unlock()
	next := func(what string) chan time.Time {
		t.Helper()
		select {
		case <-ran:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the check did not run", what)
		}
		select {
		case c := <-timers:
			return c
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the failed check left no retry waiting", what)
		}
		return nil
	}
	s.kickEngineCheck()
	first := next("first check")
	s.kickEngineCheck() // an Apply ended while the first retry waits
	second := next("second check")
	first <- time.Now() // the superseded retry's time comes
	select {
	case <-ran:
		t.Fatal("a superseded retry ran a check of its own")
	case <-time.After(150 * time.Millisecond):
	}
	second <- time.Now()
	next("the live retry")
}

func TestEngineUpdate_DetectsAnotherGeneratedConfig(t *testing.T) {
	// The previous build generated another core config for the same saved state.
	s := engine_server(t, func(m *executionMaterializationV1) {
		m.Core.Config = bytes.Replace(m.Core.Config, []byte(`{`), []byte(`{"previous_build":true,`), 1)
	})
	if v := s.engineUpdate(); v != nil {
		t.Fatalf("nothing is known before the check runs: %+v", v)
	}
	if retry := s.engineCheck(context.Background()); retry {
		t.Fatal("the check asked to be retried")
	}
	v := s.engineUpdate()
	if v == nil || !v.Pending || !slices.Equal(v.Planes, []string{enginePlaneCore}) || !v.MayInterrupt ||
		!slices.Equal(v.Restarts, []string{changeset.RestartsCore}) {
		t.Fatalf("verdict = %+v, want the core plane pending", v)
	}
	if c := s.committedRevision(); c.Build != "old" {
		t.Errorf("a differing record must not be stamped: %q", c.Build)
	}

	// The state poll and the change set carry it, as one counted row, without materializing again.
	for i := 0; i < 3; i++ {
		st := engine_get(t, s, s.handleState, "/api/state")
		if st["pending"] != true || st["pending_count"] != float64(1) || st["engine_update"] == nil {
			t.Fatalf("/api/state = pending %v count %v engine %v", st["pending"], st["pending_count"], st["engine_update"])
		}
	}
	cs := engine_get(t, s, s.handleChangeSet, "/api/changeset")
	rows, _ := cs["changes"].([]any)
	if cs["count"] != float64(1) || len(rows) != 1 || cs["engine_update"] == nil {
		t.Fatalf("/api/changeset = count %v rows %v", cs["count"], rows)
	}
	row, _ := rows[0].(map[string]any)
	if row["source"] != engineUpdateRowID || row["subsystem"] != string(changeset.SubEngine) ||
		row["undo_blocked"] != engineUpdateRowID || row["requires_apply"] != true || row["restarts"] != "core" ||
		!strings.HasPrefix(row["object_name"].(string), "WayHop ") {
		t.Errorf("row = %v", row)
	}
	if plan, err := s.buildPlan(context.Background(), false); err != nil || !plan.Pending || plan.Changes.Count != 1 || plan.Changes.EngineUpdate == nil {
		t.Errorf("plan pending %v count %d engine %v (%v)", plan.Pending, plan.Changes.Count, plan.Changes.EngineUpdate, err)
	}
	s.engineCheck(context.Background())
	if n := s.engineUpd.checks; n != 1 {
		t.Errorf("materialized %d times, want once per committed revision and build", n)
	}

	// The row is not an edit: Undo refuses it and leaves it.
	w := httptest.NewRecorder()
	s.handleChangeSetUndo(w, httptest.NewRequest(http.MethodPost, "/api/changeset/undo",
		strings.NewReader(`{"scope":"field","id":"wayhop_update","object_type":"engine","field":"Generated configuration"}`)))
	if w.Code != http.StatusConflict || s.engineUpdate() == nil {
		t.Errorf("undo of the WayHop update row: %d %s", w.Code, w.Body.String())
	}

	// A Test of it runs this build's output: no row while it runs; rolled back, the row is back.
	if _, aerr := s.runApply(context.Background(), applyRequest{}); aerr != nil {
		t.Fatalf("test: %v", aerr.body())
	}
	if s.engineUpdate() != nil {
		t.Error("the row stays while a Test of this build's output runs")
	}
	if code, body := s.applyRollback(context.Background(), ""); code != http.StatusOK {
		t.Fatalf("rollback: %d %v", code, body)
	}
	if s.engineUpdate() == nil {
		t.Error("after a rollback the committed record of the previous build runs again: the row must be back")
	}

	// One Apply puts this build's output in service and clears it, with no new materialization.
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	if v := s.engineUpdate(); v != nil {
		t.Fatalf("after the Apply: %+v", v)
	}
	st := engine_get(t, s, s.handleState, "/api/state")
	if st["pending"] != false || st["pending_count"] != float64(0) || st["engine_update"] != nil {
		t.Errorf("after the Apply /api/state = pending %v count %v engine %v", st["pending"], st["pending_count"], st["engine_update"])
	}
	if n := s.engineUpd.checks; n != 1 {
		t.Errorf("materialized %d times", n)
	}
}

func TestEngineUpdate_SameOutputStampsTheRecord(t *testing.T) {
	s := engine_server(t, nil)
	s.engineCheck(context.Background())
	if v := s.engineUpdate(); v != nil {
		t.Fatalf("an unchanged output is no update: %+v", v)
	}
	if c := s.committedRevision(); c.Build != "new" {
		t.Errorf("the record must be stamped so the next start skips the check: %q", c.Build)
	}
	if st := engine_get(t, s, s.handleState, "/api/state"); st["pending"] != false || st["engine_update"] != nil {
		t.Errorf("/api/state = %v", st)
	}
	s.engineCheck(context.Background())
	if n := s.engineUpd.checks; n != 1 {
		t.Errorf("materialized %d times", n)
	}
	// The stamp survives a reload of the record (schema 3 carries it in the revision reference).
	s.applyState.mu.Lock()
	s.applyState.loaded = false
	s.applyState.mu.Unlock()
	if c := s.committedRevision(); c == nil || c.Build != "new" {
		t.Errorf("reloaded build = %+v", c)
	}
}

func TestEngineUpdate_DemoAndUnknownRecordSkip(t *testing.T) {
	s := engine_server(t, func(m *executionMaterializationV1) { m.Core.Config = []byte(`{"previous_build":true}`) })
	s.cfg.Demo = true
	if s.engineCheck(context.Background()) || s.engineUpd.checks != 0 || s.engineUpdate() != nil {
		t.Errorf("demo: checks %d", s.engineUpd.checks)
	}
	s.cfg.Demo = false
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	c := *rec.Committed
	c.Desired = nil // an imported ledger: nothing known about what was asked for
	rec.Committed = &c
	s.applyState.mu.Unlock()
	if s.engineCheck(context.Background()) || s.engineUpd.checks != 0 || s.engineUpdate() != nil {
		t.Errorf("unknown record: checks %d", s.engineUpd.checks)
	}
}

func TestEngineUpdate_ComparesPlanesNotEvidence(t *testing.T) {
	base := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	base.Kernel.Plan = &pbr.Plan{Egresses: []pbr.Egress{{Tag: "g", Iface: "wg0", Ifaces: []string{"wg0", "wg1"}}}}
	base.Kernel.Renderer, base.Kernel.Nft = "old+build", []byte("old rendering")
	next := *base
	next.Kernel.Plan = &pbr.Plan{Egresses: []pbr.Egress{{Tag: "g", Iface: "wg1", Ifaces: []string{"wg0", "wg1"}}}}
	next.Kernel.Renderer, next.Kernel.Nft, next.Kernel.Retire = "new+build", []byte("new rendering"), []string{"x"}
	if d := materializationPlanesDiffer(base, &next, nil); len(d) != 0 {
		t.Errorf("the elector's device and the rendering are not the build's output: %v", d)
	}
	next.Kernel.Plan = &pbr.Plan{Egresses: []pbr.Egress{{Tag: "g2", Iface: "wg1", Ifaces: []string{"wg0", "wg1"}}}}
	next.PluginAction = ExecutionEnsurePresent
	if d := materializationPlanesDiffer(base, &next, nil); !slices.Equal(d, []string{enginePlaneKernel, enginePlanePlugins}) {
		t.Errorf("planes = %v", d)
	}
}

// KeeneticOS runs the program an Apply stored until the next Apply. When this build renders another one
// from the same plan, that is an update to announce: with nothing pending the panel has no Apply to press.
func TestEngineUpdate_AnotherKeeneticProgramFromTheSamePlan(t *testing.T) {
	desired, facts, capture := keeneticKernelListTuple(t)
	profile := desired.Profile
	profile.RoutingLists[0].Manual = []string{"203.0.113.0/24", "2001:db8:1::/48", "example.org"}
	profile.DNS = &model.DNSSettings{Enabled: true, Intercept: true, InterceptRejectEncrypted: true}
	desired, err := newDesiredSnapshot(desired.Config, profile, 10)
	if err != nil {
		t.Fatal(err)
	}
	probe := hostTestProbe(desired)
	probe.Platform, probe.RawCapabilities.Platform = string(platform.Keenetic), string(platform.Keenetic)
	probe.RawCapabilities.Native = map[string]bool{"amneziawg": true, "wireguard": true}
	probe.RawCapabilities.NetifdProtos = nil
	probe.NativeOperations = keeneticProductionNativeOperations()
	if facts.Host, err = newHostSnapshot(desired, probe, nil); err != nil {
		t.Fatal(err)
	}
	facts.KernelLANIfaces = []string{"br0"}
	now := materializeKeeneticKernel(t, desired, facts, capture)
	if len(keeneticUserspaceDevices(now.Native)) == 0 {
		t.Fatal("the fixture has no tunnel of WayHop's own engine")
	}
	if d := materializationPlanesDiffer(&now, &now, &desired.Profile); len(d) != 0 {
		t.Fatalf("this build's own program reads as another one: %v", d)
	}
	stored := now
	older := *now.Kernel.Ipset
	older.Script = bytes.Replace(older.Script, []byte("--mark 0xff0000/0xff0000"), []byte("--mark 0xfe0000/0xff0000"), 1)
	if bytes.Equal(older.Script, now.Kernel.Ipset.Script) {
		t.Fatal("the program has no DNS redirect for access policies")
	}
	stored.Kernel.Ipset = &older
	if d := materializationPlanesDiffer(&stored, &now, &desired.Profile); !slices.Equal(d, []string{enginePlaneKernel}) {
		t.Errorf("planes = %v, want the kernel plane", d)
	}
}

// Feed holds point at the row while it is pending.
func TestEngineUpdate_FeedHoldTexts(t *testing.T) {
	for _, txt := range []string{feedHoldMigrate, feedHoldEngine} {
		if !strings.Contains(txt, "WayHop update row") {
			t.Errorf("hold %q does not name the row", txt)
		}
	}
}
