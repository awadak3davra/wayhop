package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// A settings file from someone else: it may bring their setup, not their program. The repository
// WayHop updates itself from stays this router's, and so does the core override when the file's makes
// the core write files as root; one that writes nothing is imported and shown by Review.
func TestConfigImportTakesNoForeignProgram(t *testing.T) {
	s, _, _ := authTestServer(t)
	type answer struct {
		Kept []string `json:"kept"`
	}
	imported := func(change func(*config.Config)) (config.Config, answer) {
		t.Helper()
		in := s.config()
		change(&in)
		body, _ := json.Marshal(in)
		w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body))
		var out answer
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("import = %d %s", w.Code, w.Body.String())
		}
		return s.config(), out
	}
	got, out := imported(func(c *config.Config) {
		c.Updater.SelfRepo = "someone/else"
		c.Updater.AutoUpdate = true
		c.CoreOverride = `{"log":{"output":"/etc/hotplug.d/iface/99-x"}}`
	})
	if got.Updater.SelfRepo != "" || got.CoreOverride != "" {
		t.Fatalf("imported: updates from %q, override %q", got.Updater.SelfRepo, got.CoreOverride)
	}
	if !slices.Contains(out.Kept, "updater.self_repo") || !slices.Contains(out.Kept, "core_override") {
		t.Fatalf("the answer does not say what was left out: %v", out.Kept)
	}
	if got, out = imported(func(c *config.Config) { c.CoreOverride = `{"log":{"level":"warn"}}` }); got.CoreOverride == "" || len(out.Kept) != 0 {
		t.Fatalf("a harmless override: %q, kept %v", got.CoreOverride, out.Kept)
	}
}

// A signed link to a speed-test file is a key: the shared export masks it, and importing that export
// keeps the one that is here.
func TestSpeedTestLinksAreMaskedInTheSharedExport(t *testing.T) {
	s, _, _ := authTestServer(t)
	const signed, plain = "https://files.example.net/KeY0042/a.bin", "https://files.example.net/"
	s.cfgMu.Lock()
	s.cfg.Throughput.CustomURL, s.cfg.Throughput.Sources = signed, []string{plain, signed}
	s.cfgMu.Unlock()
	shared := s.config().Redacted()
	body, _ := json.Marshal(shared)
	if strings.Contains(string(body), "KeY0042") || !strings.Contains(string(body), plain) {
		t.Fatalf("shared export: %s", body)
	}
	if s.config().Throughput.Sources[1] != signed {
		t.Fatal("masking changed the live setting")
	}
	if w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body)); w.Code != http.StatusOK {
		t.Fatalf("import = %d %s", w.Code, w.Body.String())
	}
	if tp := s.config().Throughput; tp.CustomURL != signed || !slices.Equal(tp.Sources, []string{plain, signed}) {
		t.Fatalf("after importing the shared export: %+v", tp)
	}
}
