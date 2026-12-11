package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/platform"
	"wayhop/internal/pm"
)

// Both doors that take sing-box off the router (the panel's own uninstall and the package manager's
// remove) must leave the kernel without the dead core's state and wake the core guard at once, so a
// committed configuration that still needs the core is moved off it now rather than at the next tick.
// The OpenWrt incident went through the package-manager door, which ran the cleanup and never woke the
// guard.

// pmRemovalServer is pmServer with a core whose leftovers can be cleaned (a non-demo config and a
// core handle) and a core that is not running, so the removal needs no stop acknowledgement.
func pmRemovalServer(t *testing.T) (*Server, *pmScript) {
	t.Helper()
	s, sc := pmServer(t)
	runningCore(s, false)
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Demo = false
	cfg.DataDir = dir
	s.cfg = cfg
	s.singbox = core.New(filepath.Join(dir, "sing-box"), filepath.Join(dir, "singbox.json"))
	return s, sc
}

func pmApply(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/updater/sing-box/pm/apply", strings.NewReader(body))
	r.SetPathValue("id", "sing-box")
	w := httptest.NewRecorder()
	s.handleUpdaterPMApply(w, r)
	return w
}

func TestPMRemoveOfTheCoreCleansLeftoversAndKicksTheGuard(t *testing.T) {
	s, sc := pmRemovalServer(t)
	sc.answers["apk del sing-box"] = "OK: 1 package removed"
	fake := &fakeLeftoverCleanup{}
	fake.install(t)

	w := pmApply(t, s, `{"action":"remove","argv":["apk","del","sing-box"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	if !sc.ran("del") {
		t.Fatalf("nothing was removed: %v", sc.seen)
	}
	if fake.calls != 1 {
		t.Fatalf("leftover cleanup ran %d times after the package removal, want 1", fake.calls)
	}
	if n := len(s.coreGuard.kickChan()); n != 1 {
		t.Fatalf("core guard kicks pending = %d after the package removal, want 1", n)
	}
}

// A refused removal took nothing off the router: no cleanup, no guard kick.
func TestPMRemoveRefusedRunsNoCoreRemovalHooks(t *testing.T) {
	s, sc := pmRemovalServer(t)
	fake := &fakeLeftoverCleanup{}
	fake.install(t)

	w := pmApply(t, s, `{"action":"remove","argv":["apk","del","something-else"]}`)
	if w.Code == http.StatusOK {
		t.Fatalf("an argv the plan did not propose was run: %s", w.Body.String())
	}
	if sc.ran("del") {
		t.Fatalf("a refused removal reached the package manager: %v", sc.seen)
	}
	if fake.calls != 0 || len(s.coreGuard.kickChan()) != 0 {
		t.Fatalf("a refused removal ran the removal hooks (cleanup %d, kicks %d)", fake.calls, len(s.coreGuard.kickChan()))
	}
}

func TestUninstallOfTheCoreCleansLeftoversAndKicksTheGuard(t *testing.T) {
	s, _ := routing_newServer(t)
	s.updater.WithPM(pm.Manager{Kind: pm.None}) // the panel-installed path, whatever the build host carries
	s.cfgMu.Lock()
	s.cfg.Demo = false
	s.cfgMu.Unlock()
	fake := &fakeLeftoverCleanup{}
	fake.install(t)

	bin := filepath.Join(s.updater.BinDir, "sing-box")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/updater/sing-box", strings.NewReader(`{}`))
	req.SetPathValue("id", "sing-box")
	rec := httptest.NewRecorder()
	s.handleUpdaterUninstall(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatalf("binary still present (stat err = %v)", err)
	}
	if fake.calls != 1 {
		t.Fatalf("leftover cleanup ran %d times after the uninstall, want 1", fake.calls)
	}
	if n := len(s.coreGuard.kickChan()); n != 1 {
		t.Fatalf("core guard kicks pending = %d after the uninstall, want 1", n)
	}
}

// Diagnostics says WHAT needs a missing core where the platform has no reason walk of its own (any
// but KeeneticOS), with the same answer the Components page gives, minus the switched-off endpoints:
// those are a reason to keep the core installed, not a reason the configuration needs it now.
func TestNativeOnlyCheckNamesTheCoreDependentsWhenTheCoreIsMissing(t *testing.T) {
	s, _ := routing_newServer(t)
	if err := s.store.UpsertEndpoint(profilehandlers_endpoint("v1", "NL vless")); err != nil {
		t.Fatal(err)
	}
	off := profilehandlers_endpoint("v2", "DE vless")
	off.Enabled = false
	if err := s.store.UpsertEndpoint(off); err != nil {
		t.Fatal(err)
	}
	row := s.nativeOnlyCheck(context.Background())
	if row.Status != "warn" {
		t.Fatalf("status = %q (%s), want warn: the core is needed and not installed", row.Status, row.Summary)
	}
	if !strings.Contains(row.Detail, "required by: NL vless") || strings.Contains(row.Detail, "DE vless") {
		t.Fatalf("detail does not name exactly the enabled dependent: %q", row.Detail)
	}
}

func TestActiveCoreDependentsDropsSwitchedOffEndpoints(t *testing.T) {
	got := activeCoreDependents([]string{"A", "B" + offDependentSuffix, "encrypted DNS (doh)"})
	if strings.Join(got, "|") != "A|encrypted DNS (doh)" {
		t.Fatalf("activeCoreDependents = %v", got)
	}
}

// A Telegram bot that sends through the core's proxy needs the core (telegramNeedsCore, which the Apply
// predicate reads): the Components page names it rather than reading "nothing uses it" or "routing".
func TestCoreUsersNamesTheTelegramBotOnTheCoresProxy(t *testing.T) {
	s, _ := routing_newServer(t)
	caps := platform.Capabilities{SingboxRequired: []string{"vless"}}
	s.cfgMu.Lock()
	s.cfg.Telegram.Enabled = true
	s.cfg.Telegram.Via = viaLocalProxy
	s.cfgMu.Unlock()
	got := s.coreUsers(s.store.Profile(), caps)
	if strings.Join(got, "|") != coreUserTelegram {
		t.Fatalf("coreUsers = %v, want only the Telegram bot", got)
	}
	s.cfgMu.Lock()
	s.cfg.Telegram.Via = ""
	s.cfgMu.Unlock()
	if got := s.coreUsers(s.store.Profile(), caps); len(got) != 0 {
		t.Fatalf("coreUsers = %v for an empty profile and a bot on the direct path, want none", got)
	}
}
