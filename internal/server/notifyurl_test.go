package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// A crash-alert webhook that names no host (or holds a space) can never be reached, and the alert
// that fails is the one nobody sees, so a save that changes it to one is refused; a stored bad one
// does not block a save that leaves it as it is.
func TestPutConfigRefusesAWebhookWithNoHost(t *testing.T) {
	put := func(t *testing.T, hook, stored string) (int, string) {
		t.Helper()
		s := opshandlers_server(t)
		s.cfg.Watchdog.NotifyURL = stored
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
		cfg := s.config()
		cfg.Watchdog.NotifyURL = hook
		body, _ := json.Marshal(cfg)
		w := opshandlers_post(s.handlePutConfig, "/api/config", string(body))
		return w.Code, w.Body.String()
	}
	for _, bad := range []string{"https://", "https://hook .test/h", "http:///path"} {
		if code, body := put(t, bad, "https://hook.test/a"); code != http.StatusBadRequest || !strings.Contains(body, "watchdog notify_url") {
			t.Errorf("%q = %d %s, want 400", bad, code, body)
		}
	}
	if code, body := put(t, "http://127.0.0.1:8088/x", "https://hook.test/a"); code != http.StatusBadRequest || !strings.Contains(body, "router itself") {
		t.Errorf("the router's own address = %d %s, want 400", code, body)
	}
	for _, good := range []string{"https://hook.test/b", "http://192.168.1.5:8080/x", ""} {
		if code, body := put(t, good, "https://hook.test/a"); code != http.StatusOK {
			t.Errorf("%q = %d %s, want 200", good, code, body)
		}
	}
	if code, body := put(t, "https://", "https://"); code != http.StatusOK {
		t.Errorf("a stored webhook, unchanged = %d %s, want 200", code, body)
	}
}
