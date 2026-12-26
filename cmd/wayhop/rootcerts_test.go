package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Entware's certificates are taken only on a router whose firmware has none.
func TestEntwareRootsAreUsedOnlyWithoutTheFirmwaresOwn(t *testing.T) {
	files, dirs, entware := systemRoots, systemRootDirs, entwareRoots
	t.Cleanup(func() { systemRoots, systemRootDirs, entwareRoots = files, dirs, entware })
	dir := t.TempDir()
	put := func(name string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	entwareRoots = filepath.Join(dir, "opt", "ca.crt")
	systemRoots, systemRootDirs = []string{filepath.Join(dir, "etc", "ca.crt")}, []string{filepath.Join(dir, "etcdir")}
	got := func() string { useEntwareRoots(); return os.Getenv("SSL_CERT_FILE") }
	t.Setenv("SSL_CERT_DIR", "")
	t.Setenv("SSL_CERT_FILE", "")
	if g := got(); g != "" {
		t.Errorf("no certificates anywhere, yet SSL_CERT_FILE = %q", g)
	}
	put("opt/ca.crt")
	if g := got(); g != entwareRoots {
		t.Errorf("SSL_CERT_FILE = %q, want Entware's %q", g, entwareRoots)
	}
	t.Setenv("SSL_CERT_FILE", "/own")
	if g := got(); g != "/own" {
		t.Errorf("the operator's own file was replaced by %q", g)
	}
	t.Setenv("SSL_CERT_FILE", "")
	in := put("etcdir/one.pem")
	if g := got(); g != "" {
		t.Errorf("the firmware has a directory of certificates, yet %q was taken", g)
	}
	if err := os.Remove(in); err != nil {
		t.Fatal(err)
	}
	put("etc/ca.crt")
	if g := got(); g != "" {
		t.Errorf("the firmware has a file of certificates, yet %q was taken", g)
	}
}
