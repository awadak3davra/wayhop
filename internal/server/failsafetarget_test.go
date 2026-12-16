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

// A fail-safe target that cannot be pinged would roll back every Apply (and, with auto-reboot,
// reboot the router), so a save that changes it to one is refused; a host or an address is taken,
// and a stored bad one does not block a save that leaves it as it is.
func TestPutConfigRefusesAnUnpingableFailSafeTarget(t *testing.T) {
	put := func(t *testing.T, target, stored string) (int, string) {
		t.Helper()
		s := opshandlers_server(t)
		s.cfg.FailSafe.Target = stored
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
		cfg.FailSafe.Target = target
		body, _ := json.Marshal(cfg)
		w := opshandlers_post(s.handlePutConfig, "/api/config", string(body))
		return w.Code, w.Body.String()
	}
	for _, bad := range []string{"exa mple", "https://1.1.1.1/", "one.one:53", "a/b"} {
		if code, body := put(t, bad, "1.1.1.1"); code != http.StatusBadRequest || !strings.Contains(body, "enter a valid host or IP address") {
			t.Errorf("%q = %d %s, want 400", bad, code, body)
		}
	}
	for _, good := range []string{"9.9.9.9", "one.one.one.one", "2606:4700:4700::1111", ""} {
		if code, body := put(t, good, "1.1.1.1"); code != http.StatusOK {
			t.Errorf("%q = %d %s, want 200", good, code, body)
		}
	}
	if code, body := put(t, "exa mple", "exa mple"); code != http.StatusOK {
		t.Errorf("a stored target, unchanged = %d %s, want 200", code, body)
	}
}
