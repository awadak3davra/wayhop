//go:build linux

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExeInUseSeesTheRunningBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if held, known := exeInUse(self); !held && known {
		t.Errorf("the running test binary %s is not seen as in use", self)
	}
	idle := filepath.Join(t.TempDir(), "idle")
	if err := os.WriteFile(idle, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if held, _ := exeInUse(idle); held {
		t.Error("a file nothing runs is seen as in use")
	}
}

func TestOnOverlayLowerPlainFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if lower, known := onOverlayLower(p); lower || !known {
		t.Logf("onOverlayLower(%s) = %v,%v (an overlay-backed temp dir reads as upper only when the file is in upperdir)", p, lower, known)
	}
	if got := unescapeMount(`/mnt/with\040space`); got != "/mnt/with space" {
		t.Errorf("unescapeMount = %q", got)
	}
	if !underMount("/usr/bin/sing-box", "/") || !underMount("/usr/bin/x", "/usr") || underMount("/usrx/b", "/usr") {
		t.Error("underMount")
	}
}

// The credit itself: an idle single-name file counts in full, a hard-linked one counts nothing.
func TestReplaceCreditLinux(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sing-box")
	if err := os.WriteFile(p, make([]byte, 64<<10), 0o755); err != nil {
		t.Fatal(err)
	}
	u := New(dir, "arm64", nil)
	if lower, known := onOverlayLower(p); lower || !known {
		t.Skipf("temp dir layer unknown here (%v,%v)", lower, known)
	}
	if _, known := exeInUse(p); !known {
		// Not root: other users' /proc/*/exe are unreadable, so nothing is credited (fail-safe).
		if c, _ := u.replaceCredit(p); c != 0 {
			t.Errorf("credited %d bytes without knowing what runs the file", c)
		}
		t.Skip("cannot read every /proc/*/exe here")
	}
	if c, why := u.replaceCredit(p); c < 64<<10 || why != "" {
		t.Errorf("idle file: credit %d, %q", c, why)
	}
	if err := os.Link(p, p+".prev"); err != nil {
		t.Skip(err)
	}
	if c, why := u.replaceCredit(p); c != 0 || why == "" {
		t.Errorf("hard-linked file: credit %d, %q", c, why)
	}
}
