package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"wayhop/internal/config"
)

// U-C3: the host allow-list stored entries that can never match a Host header.
func TestPutConfig_RefusesAnAllowedHostThatCannotMatch(t *testing.T) {
	s := opshandlers_server(t)
	path := filepath.Join(t.TempDir(), "config.json")
	data, _ := json.Marshal(s.cfg)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg = loaded
	put := func(hosts ...string) int {
		cfg := s.config()
		cfg.AllowedHosts = hosts
		body, _ := json.Marshal(cfg)
		return opshandlers_post(s.handlePutConfig, "/api/config", string(body)).Code
	}
	for _, bad := range []string{"bad host!!", "http://x.y/", "x.y/path", "*.home", "router.lan:abc", "a..b"} {
		if code := put("router.lan", bad); code != http.StatusBadRequest {
			t.Errorf("%q = %d, want 400", bad, code)
		}
	}
	if code := put("router.lan", "10.0.0.1", "wayhop.home:8088", "[fd00::1]:8088", "fd00::1", "роутер.дом"); code != http.StatusOK {
		t.Fatalf("good entries = %d, want 200", code)
	}
	// One stored before the check does not block a save that keeps it.
	s.cfgMu.Lock()
	s.cfg.AllowedHosts = append(s.cfg.AllowedHosts, "bad host!!")
	s.cfgMu.Unlock()
	if code := put(s.config().AllowedHosts...); code != http.StatusOK {
		t.Errorf("a save that keeps a stored entry = %d, want 200", code)
	}
}

// U-C1: on a process started with -demo -listen, a Settings save wrote both into config.json, and a
// reset to defaults turned demo off in memory (and offered a Restart that answered 503).
func TestPutConfigAndReset_KeepStartFlagsOffDisk(t *testing.T) {
	s := opshandlers_server(t)
	path := filepath.Join(t.TempDir(), "config.json")
	disk := s.config()
	disk.Demo, disk.Listen = false, ":8088"
	data, _ := json.Marshal(disk)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	loaded.OverrideListen("127.0.0.1:18103")
	loaded.OverrideDemo()
	s.cfg = loaded
	onDisk := func() (string, bool) {
		var got struct {
			Listen string `json:"listen"`
			Demo   bool   `json:"demo"`
		}
		b, _ := os.ReadFile(path)
		_ = json.Unmarshal(b, &got)
		return got.Listen, got.Demo
	}
	cfg := s.config()
	cfg.FailSafe.Target = "9.9.9.9"
	body, _ := json.Marshal(cfg)
	if w := opshandlers_post(s.handlePutConfig, "/api/config", string(body)); w.Code != http.StatusOK {
		t.Fatalf("PUT = %d %s", w.Code, w.Body)
	}
	if l, d := onDisk(); l != ":8088" || d {
		t.Errorf("disk after a Settings save = %q %v, want \":8088\" false", l, d)
	}
	if !s.config().Demo {
		t.Error("/api/config no longer reports the running demo")
	}
	if w := opshandlers_post(s.handleConfigReset, "/api/config/reset", ""); w.Code != http.StatusOK {
		t.Fatalf("reset = %d %s", w.Code, w.Body)
	}
	if !s.config().Demo {
		t.Error("a reset turned demo off for a process started with -demo")
	}
	if _, d := onDisk(); d {
		t.Error("a reset wrote demo:true to disk")
	}
}
