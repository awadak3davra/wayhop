package core

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// On an Entware router WayHop is installed first and its config names /opt/sbin/sing-box; the package
// installed later puts the core in /opt/bin. The panel then showed it installed and refused every Apply.
func TestTheCoreIsFoundWhereEntwarePutsIt(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs an executable shell script")
	}
	dir := t.TempDir()
	own, pkg := filepath.Join(dir, "sbin", "sing-box"), filepath.Join(dir, "bin", "sing-box")
	old := entwareHomes
	entwareHomes = [2]string{own, pkg}
	t.Cleanup(func() { entwareHomes = old })
	put := func(path, says string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho "+says+"\n"), mode); err != nil {
			t.Fatal(err)
		}
	}
	sb := New(own, filepath.Join(dir, "c.json"))
	if Located(own) != own || sb.Available() {
		t.Fatal("no core anywhere, and one was found")
	}
	put(pkg, "package", 0o644)
	if Located(own) != own {
		t.Error("a file that cannot be run was taken for the core")
	}
	if err := os.Chmod(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := sb.Version(context.Background()); err != nil || strings.TrimSpace(out) != "package" || !sb.Available() {
		t.Errorf("the package's core was not found: %q, %v", out, err)
	}
	put(own, "own", 0o755)
	if out, _ := sb.Version(context.Background()); strings.TrimSpace(out) != "own" {
		t.Errorf("the configured core must win while it is there, got %q", out)
	}
	if err := os.Remove(own); err != nil {
		t.Fatal(err)
	}
	if other := filepath.Join(dir, "usb", "sing-box"); Located(other) != other || Located(filepath.Dir(own)+"/other") != filepath.Dir(own)+"/other" {
		t.Error("a path of the operator's own was replaced")
	}
}
