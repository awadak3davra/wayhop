package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"wayhop/internal/updatetx"
	"wayhop/internal/version"
	"wayhop/web"
)

// An older failure is not told beside an update that is on its way or got in after all, and the bot tells
// a result once: with the start when it came before it, by the watcher when it came after.
func TestAnUpdatesResultIsToldWhileItIsNews(t *testing.T) {
	s, _ := txServer(t)
	s.ui = web.FS()
	etc, now := s.updateDir(), time.Now()
	s.startedAt = now.Add(-time.Minute)
	put := func(result, reason, to string, at time.Time) {
		t.Helper()
		line := `{"result":"` + result + `","reason":"` + reason + `","to":"` + to + `","by":"apk","at":` + strconv.FormatInt(at.Unix(), 10) + "}\n"
		if err := os.WriteFile(filepath.Join(etc, updatetx.ResultFile), []byte(line), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	note := func() string {
		out := map[string]any{}
		s.selfUpdateReport(out)
		n, _ := out["last_update_note"].(string)
		return n
	}
	told := func() (boot, pulse bool) {
		return s.readBootInfo().UpdateNote != nil, tgBackend{s}.updateNews(time.Now()).Say != nil
	}

	put("failed", "the package manager exited 1: 'apk upgrade wayhop'", "99.0.0-r1", now)
	if n := note(); !strings.Contains(n, "99.0.0-r1 failed") {
		t.Errorf("a failure is not told: %q", n)
	}
	if boot, pulse := told(); boot || !pulse {
		t.Errorf("a result after the start: boot alert %v, watcher %v", boot, pulse)
	}
	for _, lang := range []string{"ru", "uk"} {
		if n := (tgBackend{s}).updateNews(time.Now()).Say(lang); strings.Contains(n, "The ") || !strings.Contains(n, "99.0.0-r1") {
			t.Errorf("the bot says it in English to a %s chat: %s", lang, n)
		}
	}
	put("failed", "the package manager exited 1: 'apk upgrade wayhop'", "99.0.0-r1", now.Add(-2*time.Minute))
	if boot, pulse := told(); !boot || pulse {
		t.Errorf("a result before the start: boot alert %v, watcher %v", boot, pulse)
	}
	put("failed", "the package manager exited 1: 'apk upgrade wayhop'", "99.0.0-r1", now.Add(-20*time.Minute))
	if boot, pulse := told(); boot || pulse {
		t.Errorf("an old result: boot alert %v, watcher %v", boot, pulse)
	}

	// The next try is on its way: its own result is coming.
	if err := (updatetx.Marker{Bin: "/usr/sbin/wayhop", Init: "/etc/init.d/wayhop", To: "99.0.0-r1"}).Write(etc); err != nil {
		t.Fatal(err)
	}
	if n := note(); n != "" {
		t.Errorf("told beside an update under way: %q", n)
	}
	updatetx.Clear(etc)
	// The supervisor drops the marker first and works on: the status says so, and asks no package manager.
	if err := os.WriteFile(s.updPIDFile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := s.selfStatus(t.Context()); out["update_pending"] != true || out["package_status"] != nil || out["last_update_note"] != nil {
		t.Errorf("the status while the supervisor works: %v", out)
	}
	if err := os.Remove(s.updPIDFile); err != nil {
		t.Fatal(err)
	}
	if note() == "" {
		t.Error("the note did not come back")
	}
	// It got in after all; a rollback to a build of the same version stays news.
	put("failed", "the new build runs but does not answer on :8088, within 120s", version.Version+"-r1", now)
	if n := note(); n != "" {
		t.Errorf("a failure of the version that runs here is told: %q", n)
	}
	put("rolled_back", "the new build is not running, within 90s", version.Version, now)
	if note() == "" {
		t.Error("a rollback is not told")
	}
}
