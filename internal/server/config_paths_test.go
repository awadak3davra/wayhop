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

func putFullConfig(t *testing.T, s *Server, c config.Config) (int, string) {
	t.Helper()
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	w := putConfig(t, s, string(body))
	return w.Code, w.Body.String()
}

// The daemon writes the generated core config over singbox.config as root at every Apply, so a
// Settings save that changes the path is checked: a full path, a .json file, inside the daemon's own
// directory, and not a file that already holds something else. "/etc/passwd" and another program's
// JSON used to be stored, and a new .json in a directory the system runs scripts from would be one.
func TestSettingsSaveRefusesACoreConfigPathThatWouldOverwriteSomethingElse(t *testing.T) {
	s := cfgFileServer(t)
	own := filepath.Dir(s.cfg.Path()) // beside the daemon's config: its own directory
	elsewhere := t.TempDir()
	other := filepath.Join(own, "board.json")
	if err := os.WriteFile(other, []byte(`{"model":{"id":"router"},"network":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	notJSON := filepath.Join(own, "passwd.json")
	if err := os.WriteFile(notJSON, []byte("root:x:0:0:root:/root:/bin/ash\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/etc/passwd":                         ".json",
		"singbox.json":                        "full path",
		other:                                 "not a sing-box config",
		notJSON:                               "not a sing-box config",
		"/etc/config/network":                 ".json",
		"/etc/uci-defaults/99-wayhop.json":    "own directory",
		"/etc/hotplug.d/iface/99-wayhop.json": "own directory",
		filepath.Join(elsewhere, "new.json"):  "own directory",
		own + "/../escape.json":               "own directory",
	} {
		c := s.config()
		c.SingBox.Config = path
		code, body := putFullConfig(t, s, c)
		if code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("config path %q: %d %s, want 400 naming %q", path, code, body, want)
		}
		if got := s.config().SingBox.Config; got == path {
			t.Errorf("config path %q was stored", path)
		}
	}

	// Inside the daemon's directory: a new file, an empty one and an existing core config are fine.
	existing := filepath.Join(own, "core.json")
	if err := os.WriteFile(existing, []byte(`{"log":{},"inbounds":[],"outbounds":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	empty := filepath.Join(own, "empty.json")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(own, "core", "singbox.json"), existing, empty} {
		c := s.config()
		c.SingBox.Config = path
		if code, body := putFullConfig(t, s, c); code != http.StatusOK {
			t.Errorf("config path %q: %d %s, want it saved", path, code, body)
		}
	}
}

// The other paths a save changes: the binary is a full path that names a sing-box executable, the
// backups stay inside the daemon's directory, and the data directory is not the panel's to move.
func TestSettingsSaveChecksTheOtherPaths(t *testing.T) {
	s := cfgFileServer(t)
	own := filepath.Dir(s.cfg.Path())
	elsewhere := t.TempDir()
	for name, edit := range map[string]func(*config.Config){
		"relative binary":       func(c *config.Config) { c.SingBox.Bin = "relative/sing-box" },
		"binary is a dir":       func(c *config.Config) { c.SingBox.Bin = own },
		"a shell as the binary": func(c *config.Config) { c.SingBox.Bin = "/bin/sh" },
		"data dir moved":        func(c *config.Config) { c.DataDir = filepath.Join(elsewhere, "data") },
		"root as backup dir":    func(c *config.Config) { c.Backup.Dir = "/" },
		"relative backup dir":   func(c *config.Config) { c.Backup.Dir = "backups" },
		"backups elsewhere":     func(c *config.Config) { c.Backup.Dir = "/etc/uci-defaults" },
	} {
		c := s.config()
		edit(&c)
		if code, body := putFullConfig(t, s, c); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, body)
		}
	}
	c := s.config()
	c.SingBox.Bin = filepath.Join(elsewhere, "sing-box-extended")
	c.Backup.Dir = filepath.Join(own, "backups")
	if code, body := putFullConfig(t, s, c); code != http.StatusOK {
		t.Fatalf("a sing-box binary elsewhere and backups in the daemon's directory: %d %s", code, body)
	}
}

// A save that leaves the paths alone is never refused for them, whatever they are, and a body that
// omits them keeps the stored ones instead of blanking them.
func TestSettingsSaveLeavesStoredPathsAlone(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.SingBox.Config = "singbox.json" // a demo started with a relative config path
	s.cfg.SingBox.Bin = "sing-box"
	before := s.config()

	c := s.config()
	c.Gateway = !c.Gateway
	if code, body := putFullConfig(t, s, c); code != http.StatusOK {
		t.Fatalf("an unrelated save was refused over a stored path: %d %s", code, body)
	}
	w := putConfig(t, s, `{"listen":":8088","ports":{"ui":8088,"clash":9090,"dns":5353,"mixed":7890}}`)
	if w.Code != http.StatusOK {
		t.Fatalf("a body without paths: %d %s", w.Code, w.Body.String())
	}
	if got := s.config(); got.SingBox != before.SingBox || got.DataDir != before.DataDir {
		t.Errorf("a body without paths changed them: core %+v, data %q", got.SingBox, got.DataDir)
	}
}

// The panel cannot be moved to an address the router does not hold: the daemon could not bind it at
// the next start and exited.
func TestSettingsSaveRefusesAPanelAddressThatIsNotThisRouters(t *testing.T) {
	prev := localAddrs
	localAddrs = func() map[string]struct{} { return map[string]struct{}{"198.51.100.1": {}} }
	defer func() { localAddrs = prev }()
	s := cfgFileServer(t)
	for listen, ok := range map[string]bool{
		"203.0.113.77:8088": false,
		"router.lan:8088":   false,
		"198.51.100.1:8088": true,
		"127.0.0.1:8088":    false, // the save comes from the LAN (cutoff_test.go has the tunnel)
		"0.0.0.0:8088":      true,
		":8088":             true,
	} {
		c := s.config()
		c.Listen = listen
		code, body := putFullConfig(t, s, c)
		if ok && code != http.StatusOK {
			t.Errorf("listen %q: %d %s, want it saved", listen, code, body)
		}
		if !ok && (code != http.StatusBadRequest || s.config().Listen == listen) {
			t.Errorf("listen %q: %d %s, want it refused and not stored", listen, code, body)
		}
	}
}
