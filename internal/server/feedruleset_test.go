package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/changeset"
	"wayhop/internal/core"
	"wayhop/internal/failsafe"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// The routing lists' downloaded feeds in the core's local rule-set files (coreruleset.go): the
// materialization keeps them beside the config, the feed swap writes them with the core running on,
// and every start of the core writes them first.

func rsfProfile(names []string) model.Profile {
	p := coreVersionProfile()
	p.RoutingLists = []model.RoutingList{{ID: "ru-outside", Name: "RU outside", Enabled: true, Outbound: "p",
		DomainSource: "https://feed.example/ru.lst", DomainCache: names, Manual: []string{"typed.example"}}}
	return p
}

// A feed-only change leaves Core.Config byte-identical; only the rule-set file differs.
func TestMaterializeFeedOnlyChangeKeepsCoreConfig(t *testing.T) {
	dir := t.TempDir()
	build := func(names []string) executionMaterializationV1 {
		t.Helper()
		desired := DesiredSnapshot{Profile: rsfProfile(names)}
		desired.Config.RoutingMode = "tun"
		desired.Config.Ports.Mixed = 7890
		desired.Config.SingBox.Config = filepath.Join(dir, "singbox.json")
		m, _, err := materialize(materializeInput{desired: desired, ruleSetDir: dir,
			host: ExecutionHostFactsV1{Host: HostSnapshotV1{Platform: string(platform.OpenWrt)}}})
		if err != nil {
			t.Fatalf("materialize: %v", err)
		}
		return m
	}
	a := build([]string{"a.example", "b.example"})
	b := build([]string{"a.example", "b.example", "c.example"})
	if a.Core.Action != ExecutionEnsurePresent || len(a.Core.RuleSets) != 1 {
		t.Fatalf("core %s with %d rule-set files", a.Core.Action, len(a.Core.RuleSets))
	}
	if !bytes.Equal(a.Core.Config, b.Core.Config) {
		t.Fatal("a feed-only change changed Core.Config")
	}
	if !feedRuleSetsDiffer(&a, &b) || bytes.Contains(a.Core.Config, []byte("b.example")) {
		t.Fatal("the feed did not move into the file")
	}
	if want := path.Join(dir, "rsf-ru-outside.json"); a.Core.RuleSets[0].Path != want {
		t.Errorf("path %q, want %q", a.Core.RuleSets[0].Path, want)
	}
	if why := feedOnlyDelta(&a, &b); why != "" {
		t.Errorf("the feed-only change is not swappable: %q", why)
	}
	// An artifact without files encodes as before the field existed.
	raw, _ := json.Marshal(executionCoreArtifactV1{Action: ExecutionEnsurePresent})
	if bytes.Contains(raw, []byte("rule_sets")) {
		t.Errorf("an artifact without rule-set files encodes the field: %s", raw)
	}
}

// rsfHarness is the feed harness on an OpenWrt-like record: the core present and reading list "af"'s
// downloaded prefixes from a rule-set file, the kernel plane present and the same on both sides.
func rsfHarness(t *testing.T) (*feedHarness, string) {
	t.Helper()
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	dir := t.TempDir()
	file := func(cidrs []string) []executionRuleSetFileV1 {
		body, _ := json.Marshal(map[string]any{"version": 3, "rules": []map[string]any{{"ip_cidr": cidrs}}})
		return []executionRuleSetFileV1{{Tag: "rsf-af", Path: filepath.ToSlash(filepath.Join(dir, "rsf-af.json")), Content: body}}
	}
	base := h.s.committedRevision()
	m := base.Materialization
	m.Core.RuleSets = file(base.Desired.Profile.RoutingListByID("af").CIDRCache)
	h.s.recordApplied(true, &appliedRevision{Rev: "rev-files", At: 2, Desired: base.Desired, Materialization: m})
	if err := h.s.installCoreRuleSets(m.Core.RuleSets); err != nil {
		t.Fatal(err)
	}
	n := 0
	h.s.feedAuto.prepare = func(_ context.Context, ids []string) (*feedSwap, string, error) {
		base := h.s.committedRevision()
		prof, hold := feedOnlyProfile(base.Desired.Profile, h.s.store.Profile(), ids)
		if hold != "" {
			return nil, hold, nil
		}
		n++
		next := base.Materialization
		next.Core.RuleSets = file(prof.RoutingListByID("af").CIDRCache)
		if why := feedOnlyDelta(&base.Materialization, &next); why != "" {
			return nil, why, nil
		}
		return &feedSwap{prev: &base.Materialization, rev: &appliedRevision{Rev: fmt.Sprintf("rev-file%d", n), At: h.now.Unix(),
			Desired: &appliedDesired{Profile: prof, Config: base.Desired.Config}, Materialization: next}}, "", nil
	}
	h.fake.reset()
	return h, filepath.Join(dir, "rsf-af.json")
}

func rsfPrefixes(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "/24")
}

// The update goes in as a file write: no core step, no kernel swap (the plane is the same), the
// candidate checked first, and the record holds the new file.
func TestFeedAutoPass_RuleSetFileSwap(t *testing.T) {
	h, path := rsfHarness(t)
	h.download(plus10)
	h.s.feedAutoPass(context.Background())

	if got := rsfPrefixes(t, path); got != 1010 {
		t.Fatalf("the file holds %d prefixes, want 1010", got)
	}
	calls := strings.Join(h.fake.snapshot(), ",")
	if calls != "checkCore" {
		t.Errorf("ops %q: want the check alone (no core restart, no kernel swap)", calls)
	}
	if len(h.swapLog()) != 0 {
		t.Errorf("the kernel plane was swapped although it did not change: %v", h.swapLog())
	}
	c := h.s.committedRevision()
	if !bytes.Contains(c.Materialization.Core.RuleSets[0].Content, []byte(feedCIDRs(5000, 1)[0])) || h.committedCIDRs() != 1010 {
		t.Error("the record does not hold the new file")
	}
	if p := h.s.coreRuleSets.Load(); p == nil || !bytes.Equal((*p)[0].Content, c.Materialization.Core.RuleSets[0].Content) {
		t.Error("the pre-start hook would put back another set than the one in service")
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeApplied {
		t.Errorf("state %+v", st)
	}
}

// Lost connectivity writes the previous file back.
func TestFeedAutoPass_RuleSetFileRevert(t *testing.T) {
	h, path := rsfHarness(t)
	h.download(plus10)
	h.probe = []failsafe.Health{failsafe.HealthUp, failsafe.HealthDown, failsafe.HealthDown}
	h.s.feedAutoPass(context.Background())

	if got := rsfPrefixes(t, path); got != 1000 {
		t.Fatalf("after the revert the file holds %d prefixes, want 1000", got)
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeReverted {
		t.Errorf("state %+v", st)
	}
	if h.committedCIDRs() != 1000 || h.s.committedRevision().Rev != "rev-files" {
		t.Error("a reverted update was recorded")
	}
}

// A rejected candidate is not written.
func TestFeedAutoPass_RuleSetFileRejectedByCheck(t *testing.T) {
	h, path := rsfHarness(t)
	h.fake.checkErr = fmt.Errorf("decode rule-set: bad")
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if got := rsfPrefixes(t, path); got != 1000 {
		t.Fatalf("a rejected file went in: %d prefixes", got)
	}
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || !strings.Contains(st.Reason, "sing-box rejected") {
		t.Errorf("state %+v", st)
	}
}

// A router still on a config with the feed inline (applied by an older build) holds the update with
// the one-time reason; once applied with files, updates go in.
func TestFeedAutoPass_MigrationHold(t *testing.T) {
	h, path := rsfHarness(t)
	base := h.s.committedRevision()
	old := base.Materialization
	old.Core.RuleSets = nil
	old.Core.Config = []byte(`{"route":{"rule_set":[{"tag":"rsm-af","type":"inline"}]}}`)
	h.s.recordApplied(true, &appliedRevision{Rev: "rev-inline", At: 3, Desired: base.Desired, Materialization: old})
	h.s.feedAuto.prepare = func(_ context.Context, ids []string) (*feedSwap, string, error) {
		next := old
		next.Core.Config = []byte(`{"route":{"rule_set":[{"tag":"rsf-af","type":"local"}]}}`)
		next.Core.RuleSets = []executionRuleSetFileV1{{Tag: "rsf-af", Path: filepath.ToSlash(path), Content: []byte(`{}`)}}
		return nil, feedOnlyDelta(&old, &next), nil
	}
	h.download(plus10)
	h.s.feedAutoPass(context.Background())
	if st := h.s.feedState("af"); st.Outcome != feedOutcomeHeld || st.Reason != feedHoldMigrate {
		t.Errorf("state %+v, want held with the one-time Apply reason", st)
	}
	if got := rsfPrefixes(t, path); got != 1000 {
		t.Errorf("a held update touched the file: %d", got)
	}
}

// The supervisor's pre-start hook puts the installed set back when a file went missing, and a core
// start runs it before spawning.
func TestCoreStartWritesRuleSetsFirst(t *testing.T) {
	dir := t.TempDir()
	s := &Server{}
	files := []executionRuleSetFileV1{{Tag: "rsf-x", Path: filepath.Join(dir, "rsf-x.json"), Content: []byte(`{"version":3,"rules":[]}`)}}
	s.noteCoreRuleSets(files)
	if err := s.ensureCoreRuleSets(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(files[0].Path); err != nil || string(b) != string(files[0].Content) {
		t.Fatalf("the hook did not write the file: %q %v", b, err)
	}
	// Through the supervisor: a binary that exists but cannot run, so Start fails after the hook.
	_ = os.Remove(files[0].Path)
	bin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(bin, []byte("not a binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	sb := core.New(bin, filepath.Join(dir, "singbox.json"))
	sb.SetPreStart(s.ensureCoreRuleSets)
	_ = sb.Start()
	if _, err := os.Stat(files[0].Path); err != nil {
		t.Fatalf("a start did not write the rule-set file first: %v", err)
	}
	// A refused entry stops the start.
	s.noteCoreRuleSets([]executionRuleSetFileV1{{Tag: "rsf-x", Path: filepath.Join(dir, "..", "evil.json")}})
	if err := sb.Start(); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("a bad entry did not stop the start: %v", err)
	}
}

// coreStep writes the files before the config and the start; a core already running this exact config
// is left alone (the file change is reloaded by the core).
func TestCoreStepWritesRuleSetsBeforeStart(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(bin, []byte("not a binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Server{singbox: core.New(bin, filepath.Join(dir, "singbox.json"))}
	s.singbox.SetPreStart(s.ensureCoreRuleSets)
	art := executionCoreArtifactV1{Action: ExecutionEnsurePresent, BinaryPath: bin, ConfigPath: filepath.Join(dir, "singbox.json"),
		Config: []byte(`{}`), RuleSets: []executionRuleSetFileV1{{Tag: "rsf-a", Path: filepath.Join(dir, "rs", "rsf-a.json"), Content: []byte(`{"version":3,"rules":[]}`)}}}
	stale := filepath.Join(dir, "rs", "rsf-gone.json")
	_ = os.MkdirAll(filepath.Dir(stale), 0o755)
	_ = os.WriteFile(stale, []byte("{}"), 0o600)
	s.noteCoreRuleSets([]executionRuleSetFileV1{{Tag: "rsf-gone", Path: stale}})
	err := s.coreStep(context.Background(), art)
	if err == nil {
		t.Fatal("a binary that cannot run started")
	}
	if _, serr := os.Stat(art.RuleSets[0].Path); serr != nil {
		t.Fatalf("the file was not written before the start: %v (step: %v)", serr, err)
	}
	if _, serr := os.Stat(stale); !os.IsNotExist(serr) {
		t.Error("the replaced set's file was left behind")
	}
}

// `sing-box check` of a candidate reads its files from a staging directory, never the live ones.
func TestStageCheckRuleSets(t *testing.T) {
	dir := t.TempDir()
	live := filepath.ToSlash(filepath.Join(dir, "rsf-a.json"))
	_ = os.WriteFile(live, []byte("LIVE"), 0o600)
	cfg, _ := json.Marshal(map[string]any{"route": map[string]any{"rule_set": []any{map[string]any{"tag": "rsf-a", "path": live}}}})
	staged, cleanup, err := stageCheckRuleSets(cfg, []executionRuleSetFileV1{{Tag: "rsf-a", Path: live, Content: []byte("NEW")}})
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Route struct {
			RuleSet []struct{ Path string } `json:"rule_set"`
		} `json:"route"`
	}
	if err := json.Unmarshal(staged, &parsed); err != nil {
		t.Fatal(err)
	}
	p := parsed.Route.RuleSet[0].Path
	if p == live {
		t.Fatal("the check would read the live file")
	}
	if b, _ := os.ReadFile(p); string(b) != "NEW" {
		t.Errorf("staged file holds %q", b)
	}
	if b, _ := os.ReadFile(live); string(b) != "LIVE" {
		t.Error("staging touched the live file")
	}
	cleanup()
	if _, err := os.Stat(filepath.Dir(p)); !os.IsNotExist(err) {
		t.Error("the staging directory stayed")
	}
}

// A downloaded-feed row restarts nothing where the applied core reads that feed from its file.
func TestFeedRowsReloadInPlace(t *testing.T) {
	rows := func() []changeset.Change {
		return []changeset.Change{
			{ID: "af", ObjectType: "routing_list", Field: "Name feed", Source: "external", RequiresServiceRestart: true, Restarts: changeset.RestartsCore},
			{ID: "af", ObjectType: "routing_list", Field: "IP feed", Source: "external", RequiresServiceRestart: true, Restarts: changeset.RestartsCore},
			{ID: "af", ObjectType: "routing_list", Field: "Outbound", Source: "user", RequiresServiceRestart: true, Restarts: changeset.RestartsCore},
		}
	}
	desired := model.Profile{RoutingLists: []model.RoutingList{{ID: "af", DomainCache: []string{"a.example"}, CIDRCache: []string{"198.51.100.0/24"}}}}
	m := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	m.Core.RuleSets = []executionRuleSetFileV1{{Tag: "rsf-af", Content: []byte(`{"version":3,"rules":[{"domain_suffix":["a.example"]}]}`)}}
	c := rows()
	feedRowsReloadInPlace(c, &appliedRevision{Materialization: *m}, desired)
	if c[0].RequiresServiceRestart || c[0].Restarts != "" {
		t.Errorf("name feed row: %+v", c[0])
	}
	if !c[1].RequiresServiceRestart || c[1].Restarts != changeset.RestartsCore {
		t.Errorf("an IP feed the file does not carry: %+v", c[1])
	}
	if c[2].Restarts != changeset.RestartsCore {
		t.Errorf("a user edit: %+v", c[2])
	}
	// A record from before the files (the migration case): the core restarts.
	old := applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	c = rows()
	feedRowsReloadInPlace(c, &appliedRevision{Materialization: *old}, desired)
	if c[0].Restarts != changeset.RestartsCore {
		t.Errorf("without a file: %+v", c[0])
	}
	// A feed that empties takes the file out of the config.
	empty := model.Profile{RoutingLists: []model.RoutingList{{ID: "af"}}}
	c = rows()
	feedRowsReloadInPlace(c, &appliedRevision{Materialization: *m}, empty)
	if c[0].Restarts != changeset.RestartsCore {
		t.Errorf("an emptied feed: %+v", c[0])
	}
}

// KeeneticOS in compatibility mode generates its core through the same path: the feed goes to the
// file there too, and a feed-only change leaves the compatibility core's config as it is.
func TestMaterializeKeeneticCompatibilityFeedInFile(t *testing.T) {
	dir := t.TempDir()
	build := func(names []string) executionMaterializationV1 {
		t.Helper()
		desired, host, capture := keeneticUserspaceTuple(t)
		desired.Profile.Rules = []model.Rule{{ID: "all", Default: true, Outbound: "gen3"}}
		desired.Profile.RoutingLists = append(desired.Profile.RoutingLists, model.RoutingList{ID: "ru-outside", Name: "RU outside",
			Enabled: true, Outbound: "gen3", DomainSource: "https://feed.example/ru.lst", DomainCache: names})
		m, _, err := materialize(materializeInput{desired: desired, host: ExecutionHostFactsV1{Host: host}, native: &capture, ruleSetDir: dir})
		if err != nil {
			t.Fatalf("materialize: %v", err)
		}
		if !m.Native.Delta.Reconcile.Target.Keenetic.CompatibilityRouting || m.Core.Action != ExecutionEnsurePresent {
			t.Fatal("test setup: not the compatibility core")
		}
		return m
	}
	a, b := build([]string{"a.example"}), build([]string{"a.example", "b.example"})
	if len(a.Core.RuleSets) != 1 || a.Core.RuleSets[0].Tag != "rsf-ru-outside" {
		t.Fatalf("rule-set files %+v", a.Core.RuleSets)
	}
	if !bytes.Equal(a.Core.Config, b.Core.Config) || !feedRuleSetsDiffer(&a, &b) {
		t.Fatal("a feed-only change on the compatibility core changed its config")
	}
}

// A swap that is taken back but whose previous file cannot be written leaves the record at the
// previous revision. The files every core start writes must be that revision's too: before, the
// swap's own files stayed the installed set and came back at every restart until the next Apply.
func TestFeedAutoPass_AFailedPutBackStillLeavesThePreviousFilesForTheNextStart(t *testing.T) {
	h, path := rsfHarness(t)
	h.download(plus10)
	calls := 0
	h.s.feedAuto.probe = func(context.Context) failsafe.Health {
		if calls++; calls == 1 {
			return failsafe.HealthUp // before the swap
		}
		if calls == 2 { // the new file is in: nothing can be written over it from here
			if got := rsfPrefixes(t, path); got != 1010 {
				t.Errorf("the swap wrote %d prefixes, want 1010", got)
			}
			_ = os.Remove(path)
			if err := os.MkdirAll(filepath.Join(path, "in-the-way"), 0o755); err != nil {
				t.Error(err)
			}
		}
		return failsafe.HealthDown
	}

	h.s.feedAutoPass(context.Background())

	if st := h.s.feedState("af"); st.Outcome != feedOutcomeReverted {
		t.Fatalf("state %+v, want reverted", st)
	}
	if h.s.committedRevision().Rev != "rev-files" {
		t.Fatalf("committed %q, want the previous revision", h.s.committedRevision().Rev)
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatalf("the fixture did not block the put-back: %v", err)
	}
	// The way is clear again and the core starts: its pre-start hook writes the files.
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := h.s.ensureCoreRuleSets(); err != nil {
		t.Fatal(err)
	}
	if got := rsfPrefixes(t, path); got != 1000 {
		t.Fatalf("a core start wrote %d prefixes: the reverted update's file, not the previous revision's 1000", got)
	}
}
