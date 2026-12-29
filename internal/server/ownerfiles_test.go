package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// profile.json holds every tunnel's key and is written only when a connection changes: put back by hand with
// mode 0644 it stayed open to every program on the router.
func TestFilesWithSecretsAreClosedAtStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		return
	}
	s, dir := ownTestServer(t, nil)
	s.cfg.DataDir = filepath.Join(dir, "data")
	put := func(mode os.FileMode, elem ...string) string {
		p := filepath.Join(append([]string{dir}, elem...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secret := []string{
		put(0o644, "config.json"), put(0o644, "config.json.good"), put(0o640, "profile.json"), put(0o644, "profile.json.damaged"),
		put(0o644, "servers.json"), put(0o644, "remembered-browsers.json"), put(0o644, "singbox.json.bak"),
		put(0o664, "apply-state.json.good"), put(0o644, applyBlobDirName, "ab.json.gz.good"), put(0o604, "data", "backups", "wayhop-1.json"),
	}
	// Not WayHop's secrets: the uninstaller must stay runnable, the rest is somebody else's.
	open := map[string]os.FileMode{
		put(0o755, "uninstall.sh"): 0o755, put(0o644, "list-cache.json"): 0o644, put(0o644, "chosen", "wayhop-1.json"): 0o644,
		put(0o644, "elsewhere"): 0o644,
	}
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), filepath.Join(dir, "profile.json.mine")); err != nil {
		t.Fatal(err)
	}
	s.cfg.Backup.Dir = filepath.Join(dir, "chosen")
	s.closeDataFiles()
	for _, p := range secret {
		checkOwnerOnly(t, p)
	}
	for p, want := range open {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s is %v, want %v (%v)", filepath.Base(p), fi.Mode().Perm(), want, err)
		}
	}
	if ownerOnly(secret[0]) {
		t.Error("a closed file is reported as opened")
	}
}
