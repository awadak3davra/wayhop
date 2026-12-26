package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/core"
)

// fakeLeftoverCleanup replaces the core's cleanup for one test and counts the calls.
type fakeLeftoverCleanup struct {
	mu        sync.Mutex
	calls     int
	protected map[int]bool
	report    core.LeftoverReport
}

func (f *fakeLeftoverCleanup) install(t *testing.T) {
	t.Helper()
	old := coreLeftoverCleanup
	t.Cleanup(func() { coreLeftoverCleanup = old })
	coreLeftoverCleanup = func(_ context.Context, _ *core.SingBox, protected map[int]bool) (core.LeftoverReport, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		f.protected = protected
		return f.report, nil
	}
}

func leftoverTestServer(t *testing.T) (*Server, chan string) {
	t.Helper()
	got := make(chan string, 4)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text string `json:"text"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got <- body.Text
	}))
	t.Cleanup(ts.Close)
	s := serverjobs_newServer(t)
	s.allowInternalFetch = true
	s.cfgMu.Lock()
	s.cfg.Watchdog.NotifyURL = ts.URL
	s.cfg.Demo = false
	s.cfgMu.Unlock()
	dir := t.TempDir()
	bin := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(bin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.singbox = core.New(bin, filepath.Join(dir, "singbox.json"))
	return s, got
}

// A daemon that stops removes what a killed core left, protecting WayHop's own tables, and alerts no one.
// The demo touches nothing.
func TestStoppingRemovesWhatAKilledCoreLeft(t *testing.T) {
	s, alerts := leftoverTestServer(t)
	fake := &fakeLeftoverCleanup{report: core.LeftoverReport{NFTTables: []string{"inet sing-box"}}}
	fake.install(t)
	s.CleanupCoreAtExit()
	if fake.calls != 1 || !fake.protected[151] {
		t.Fatalf("%d calls, protected %v", fake.calls, fake.protected)
	}
	select {
	case a := <-alerts:
		t.Errorf("alert on exit: %q", a)
	case <-time.After(100 * time.Millisecond):
	}
	s.cfgMu.Lock()
	s.cfg.Demo = true
	s.cfgMu.Unlock()
	if s.CleanupCoreAtExit(); fake.calls != 1 {
		t.Error("the demo reached for the kernel")
	}
}

// The core adapter's ensure_absent removes what a dead core left in the kernel, protects WayHop's own
// routing tables, and says what it removed in one alert.
func TestCoreStepAbsent_CleansLeftoversAndAlerts(t *testing.T) {
	s, alerts := leftoverTestServer(t)
	fake := &fakeLeftoverCleanup{report: core.LeftoverReport{
		NFTTables: []string{"inet sing-box"},
		Rules:     []string{"ipv4 rule 1: from all lookup 1910314524"},
	}}
	fake.install(t)
	if err := s.coreStep(context.Background(), executionCoreArtifactV1{Action: ExecutionEnsureAbsent}); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 {
		t.Fatalf("cleanup ran %d times, want 1", fake.calls)
	}
	if !fake.protected[151] || !fake.protected[409] || fake.protected[2022] || fake.protected[1910314524] {
		t.Fatalf("protected tables wrong: 151=%v 409=%v 2022=%v", fake.protected[151], fake.protected[409], fake.protected[2022])
	}
	select {
	case msg := <-alerts:
		if !strings.Contains(msg, "inet sing-box") || !strings.Contains(msg, "1910314524") {
			t.Fatalf("alert %q does not say what was removed", msg)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no alert for the removed leftovers")
	}
}

// Nothing removed: no alert.
func TestCoreStepAbsent_NoLeftoversNoAlert(t *testing.T) {
	s, alerts := leftoverTestServer(t)
	fake := &fakeLeftoverCleanup{report: core.LeftoverReport{Skipped: "a sing-box process is running"}}
	fake.install(t)
	if err := s.coreStep(context.Background(), executionCoreArtifactV1{Action: ExecutionEnsureAbsent}); err != nil {
		t.Fatal(err)
	}
	if fake.calls != 1 {
		t.Fatalf("cleanup ran %d times, want 1", fake.calls)
	}
	select {
	case msg := <-alerts:
		t.Fatalf("alerted %q with nothing removed", msg)
	case <-time.After(300 * time.Millisecond):
	}
}

// Boot with nothing to converge still clears a previous core's leftovers; the demo never does.
func TestCleanupCoreLeftoversOnBoot(t *testing.T) {
	s, _ := leftoverTestServer(t)
	fake := &fakeLeftoverCleanup{}
	fake.install(t)
	s.cleanupCoreLeftoversOnBoot(context.Background())
	if fake.calls != 1 {
		t.Fatalf("cleanup ran %d times, want 1", fake.calls)
	}
	s.cfgMu.Lock()
	s.cfg.Demo = true
	s.cfgMu.Unlock()
	s.cleanupCoreLeftoversOnBoot(context.Background())
	if fake.calls != 1 {
		t.Fatal("the demo ran the kernel cleanup")
	}
}
