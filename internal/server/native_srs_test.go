package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/srs"
)

// The native reader gives the content the core's decompile gave: for every rule-set in
// internal/srs/testdata, remoteSetFromSRS of the decoded file equals parseRuleSetSource of
// `sing-box rule-set decompile`'s JSON of it (real lists and every rule-set version 1-5).
func TestRemoteSetFromSRSMatchesDecompile(t *testing.T) {
	files, err := filepath.Glob("../srs/testdata/*.srs")
	if err != nil || len(files) == 0 {
		t.Fatalf("no testdata: %v", err)
	}
	n := 0
	for _, f := range files {
		golden := strings.TrimSuffix(f, ".srs") + ".json"
		src, err := os.ReadFile(golden)
		if err != nil {
			continue
		}
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rs, err := srs.Decode(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		want, err := parseRuleSetSource(src)
		if err != nil {
			t.Fatalf("%s: %v", golden, err)
		}
		if got := remoteSetFromSRS(rs); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n native %d names %d prefixes %v\n core   %d names %d prefixes %v",
				filepath.Base(f), len(got.Domains), len(got.CIDRs), got.Unrepresentable,
				len(want.Domains), len(want.CIDRs), want.Unrepresentable)
		}
		n++
	}
	if n < 8 {
		t.Fatalf("only %d rule-sets with a decompile golden", n)
	}
	// Decompile cannot print an AdGuard rule-set at all; the native reader names what it holds.
	body, err := os.ReadFile("../srs/testdata/syn-adguard.srs")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := srs.Decode(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if got := remoteSetFromSRS(rs); len(got.Unrepresentable) == 0 {
		t.Fatalf("an AdGuard rule-set read as plain content: %+v", got)
	}
}

// fetchRemoteSet reads a binary rule-set itself; the core's decompile is used only for a version the
// native reader does not know, and then marks the content ViaCore.
func TestFetchRemoteSetNativeAndCoreFallback(t *testing.T) {
	twitter, err := os.ReadFile("../srs/testdata/twitter.srs")
	if err != nil {
		t.Fatal(err)
	}
	future := append([]byte(nil), twitter...)
	future[3] = srs.MaxVersion + 1
	bodies := map[string][]byte{"/twitter.srs": twitter, "/future.srs": future, "/junk.srs": []byte("<html>blocked</html>")}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bodies[r.URL.Path])
	}))
	defer ts.Close()

	f := openwrtCoreFreeTestFixture(t, nil)
	f.server.allowInternalFetch = true
	oldRun, oldDecompile := fastDNSRunDir, fastDNSDecompile
	fastDNSRunDir = t.TempDir()
	calls := 0
	fastDNSDecompile = func(_ context.Context, _, _, out string) error {
		calls++
		return os.WriteFile(out, []byte(`{"version":3,"rules":[{"domain_suffix":["future.example"]}]}`), 0o600)
	}
	defer func() { fastDNSRunDir, fastDNSDecompile = oldRun, oldDecompile }()

	rl := model.RoutingList{ID: "tw", Enabled: true, Outbound: "awg", DownloadVia: model.OutboundDirect, Source: ts.URL + "/twitter.srs"}
	set, err := f.server.fetchRemoteSet(context.Background(), rl)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 0 || set.ViaCore || set.Source != rl.Source || len(set.Unrepresentable) != 0 ||
		!slices.Contains(set.Domains, "twitter.com") || len(set.CIDRs) == 0 {
		t.Fatalf("native read: decompile calls %d, set %+v", calls, set)
	}

	rl.Source = ts.URL + "/future.srs"
	set, err = f.server.fetchRemoteSet(context.Background(), rl)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || !set.ViaCore || !reflect.DeepEqual(set.Domains, []string{"future.example"}) {
		t.Fatalf("unknown version: decompile calls %d, set %+v", calls, set)
	}

	rl.Source = ts.URL + "/junk.srs"
	if _, err := f.server.fetchRemoteSet(context.Background(), rl); err == nil || calls != 1 {
		t.Fatalf("a block page read as a rule-set (err %v) or handed to the core (calls %d)", err, calls)
	}
}

// A remote list read natively, all expressible and with a copy on flash, is no reason for the core
// pin nor for the core: the plane is core-free. Unexpressible content, content the core decompiled,
// and content with no copy on flash keep the core.
func TestOpenWrtCoreFreeFastDurableRemoteList(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, nil)
	f.server.persistRemoteLists(time.Now())
	if _, err := os.Stat(f.server.remoteListsPath()); err != nil {
		t.Fatalf("no copy on flash: %v", err)
	}
	m := f.materialize(t)
	if m.Kernel.Plan.CorePin || m.Core.Action != ExecutionEnsureAbsent || f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatalf("durable native remote list: CorePin=%v core=%v", m.Kernel.Plan.CorePin, m.Core.Action)
	}
	if got := m.Kernel.Plan.RemoteLists(); len(got) != 1 || got[0] != "remote" {
		t.Fatalf("the kernel no longer carries the list: %v", got)
	}

	for name, mutate := range map[string]func(*pbr.RemoteSet){
		"unrepresentable": func(s *pbr.RemoteSet) { s.Unrepresentable = []string{"domain_regex"} },
		"via core":        func(s *pbr.RemoteSet) { s.ViaCore = true },
	} {
		f := openwrtCoreFreeTestFixture(t, nil)
		e := f.server.fastDNS.remote["remote"]
		mutate(&e.set)
		f.server.fastDNS.remote["remote"] = e
		f.server.persistRemoteLists(time.Now())
		if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
			t.Errorf("%s: a remote list only the core can carry or refresh was called core-free", name)
		}
		if m := f.materialize(t); m.Core.Action != ExecutionEnsurePresent {
			t.Errorf("%s: core action %v", name, m.Core.Action)
		}
	}
}

// The copy on flash survives a reboot (RAM copies gone): the next start loads it before any fetch,
// and the content counts as durable. It is written only when the content changed.
func TestRemoteListsSurviveRebootAndWriteOnlyOnChange(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, nil)
	oldRun := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	defer func() { fastDNSRunDir = oldRun }()
	s := f.server
	now := time.Now()
	s.persistRemoteLists(now)
	path := s.remoteListsPath()
	old := now.Add(-time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	mtime := func() time.Time {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return st.ModTime()
	}

	// Same content, later refresh: nothing written.
	s.persistRemoteLists(now.Add(10 * time.Hour))
	if !mtime().Equal(old) {
		t.Fatal("unchanged content was written again")
	}
	// Changed content of the same source within remotePersistEvery: waits; after it: written.
	setRemote(s, pbr.RemoteSet{Source: openwrtCoreFreeRemoteSource, Domains: []string{"changed.example"}})
	s.persistRemoteLists(now.Add(time.Hour))
	if !mtime().Equal(old) {
		t.Fatal("a same-source change was written before remotePersistEvery")
	}
	s.persistRemoteLists(now.Add(remotePersistEvery + time.Minute))
	if mtime().Equal(old) {
		t.Fatal("a same-source change was never written")
	}
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	// A new source has no copy: written at once, so the list becomes durable without waiting.
	p := s.store.Profile()
	prof := p
	prof.RoutingLists = append([]model.RoutingList(nil), p.RoutingLists...)
	prof.RoutingLists[1].Source = "https://example.test/other.srs"
	if err := s.store.Replace(prof); err != nil {
		t.Fatal(err)
	}
	setRemote(s, pbr.RemoteSet{Source: "https://example.test/other.srs", Domains: []string{"other.example"}, CIDRs: []string{"198.51.100.0/24"}})
	s.persistRemoteLists(now.Add(remotePersistEvery + 2*time.Minute))
	if mtime().Equal(old) {
		t.Fatal("a new source's first content waited for remotePersistEvery")
	}

	// Reboot: a new daemon, /tmp empty.
	fastDNSRunDir = t.TempDir()
	cfg := s.config()
	s2 := &Server{cfg: &cfg, store: s.store, platformOf: s.platformOf}
	s2.LoadFastDNSRemoteCache()
	e, ok := s2.fastDNS.remote["remote"]
	if !ok || e.fetched.IsZero() || !reflect.DeepEqual(e.set.Domains, []string{"other.example"}) {
		t.Fatalf("after a reboot: %+v (loaded %v)", e, ok)
	}
	sets := s2.fastRemoteSets(cfg)
	if !sets["remote"].Durable {
		t.Fatalf("content loaded from flash is not durable: %+v", sets["remote"])
	}
	// Loaded from flash, the first refresh pass writes nothing (same content, same hash).
	before := mtime()
	s2.persistRemoteLists(time.Now().Add(48 * time.Hour))
	if !mtime().Equal(before) {
		t.Fatal("the copy just loaded was written back")
	}
}

func setRemote(s *Server, set pbr.RemoteSet) {
	s.fastDNS.mu.Lock()
	s.fastDNS.remote["remote"] = fastRemoteEntry{set: set, fetched: time.Now()}
	s.fastDNS.mu.Unlock()
}

// An upgrade from a build that kept only the /tmp copy: the start writes it to flash at once.
func TestRemoteCacheFromRAMIsPersistedAtStart(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, nil)
	oldRun := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	defer func() { fastDNSRunDir = oldRun }()
	saveRemoteCopy("remote", f.server.fastDNS.remote["remote"].set)
	cfg := f.server.config()
	s := &Server{cfg: &cfg, store: f.server.store, platformOf: f.server.platformOf}
	s.LoadFastDNSRemoteCache()
	if _, err := os.Stat(s.remoteListsPath()); err != nil {
		t.Fatalf("no copy on flash after the start: %v", err)
	}
	if !s.fastRemoteSets(cfg)["remote"].Durable {
		t.Fatal("not durable after the start wrote it")
	}
}
