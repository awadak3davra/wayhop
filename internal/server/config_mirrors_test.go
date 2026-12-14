package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

// A shared export masks the update mirrors (a prefix can carry a token); importing that export keeps
// the mirrors the router has.
func TestConfigImport_KeepsTheRedactedMirrors(t *testing.T) {
	s, _ := sharehandlers_server(t)
	real := []string{"", "https://proxy.example/tok123/"}
	s.cfg.Updater.Mirrors = real
	exported := s.config().Redacted()
	if reflect.DeepEqual(exported.Updater.Mirrors, real) {
		t.Fatalf("the export carries the real mirrors: %v", exported.Updater.Mirrors)
	}
	body, _ := json.Marshal(exported)
	w := httptest.NewRecorder()
	s.handleConfigImport(w, httptest.NewRequest(http.MethodPost, "/api/config/import", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	if got := s.config().Updater.Mirrors; !reflect.DeepEqual(got, real) {
		t.Errorf("after import: %v", got)
	}
}

// The restore says which secrets the file did not carry and were kept (U-F2); a bare-origin mirror
// is no secret, so a no-secrets backup restores it like any other setting.
func TestConfigImport_SaysWhichSecretsWereKept(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.cfg.Updater.Mirrors = []string{"", "https://mirror.example/"}
	s.cfg.Clash.Secret = string([]byte{'s', '3', 'c', 'r', 'e', 't'})
	exported := s.config().Redacted()
	s.cfg.Updater.Mirrors = []string{"", "https://mirror2.example/"}
	body, _ := json.Marshal(exported)
	w := httptest.NewRecorder()
	s.handleConfigImport(w, httptest.NewRequest(http.MethodPost, "/api/config/import", bytes.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	if got := s.config().Updater.Mirrors; !reflect.DeepEqual(got, []string{"", "https://mirror.example/"}) {
		t.Errorf("the backup's mirror was not restored: %v", got)
	}
	var out struct {
		SecretsKept []string `json:"secrets_kept"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if !reflect.DeepEqual(out.SecretsKept, []string{"clash.secret"}) {
		t.Errorf("secrets_kept = %v, want [clash.secret]", out.SecretsKept)
	}
}
