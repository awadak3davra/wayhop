package pm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type listsRunner struct{ out string }

func (r listsRunner) Run(context.Context, string, ...string) (string, error) { return r.out, nil }

// opkg without lists offers the installed build as if a source did: the panel said "up to date" on every
// OpenWrt router after a boot.
func TestOpkgWithoutListsSaysSo(t *testing.T) {
	dir := t.TempDir()
	lists, conf := filepath.Join(dir, "lists"), filepath.Join(dir, "opkg.conf")
	was := opkgConfs
	t.Cleanup(func() { opkgConfs = was })
	opkgConfs = []string{conf, filepath.Join(dir, "more", "*.conf")}
	write := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := Manager{Kind: Opkg, Runner: listsRunner{"wayhop - 0.6.8-1\n"}, HasLists: opkgHasLists}
	ask := func() error { _, err := m.Candidates(context.Background(), "wayhop"); return err }

	if err := ask(); err != nil {
		t.Fatalf("no configuration to read: %v", err)
	}
	write(conf, "dest root /\noption check_signature\n")
	if err := ask(); err != nil {
		t.Fatalf("a configuration that names no place: %v", err)
	}
	write(conf, "dest root /\nlists_dir ext "+lists+"\n")
	if err := ask(); !errors.Is(err, ErrNoLists) {
		t.Fatalf("no such directory: %v", err)
	}
	if err := os.Mkdir(lists, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ask(); !errors.Is(err, ErrNoLists) {
		t.Fatalf("empty directory: %v", err)
	}
	other := filepath.Join(dir, "elsewhere")
	write(filepath.Join(other, "base"), "x")
	write(filepath.Join(dir, "more", "own.conf"), "lists_dir ext "+other+"\n")
	if err := ask(); err != nil {
		t.Fatalf("lists kept where another file says: %v", err)
	}
	if err := os.RemoveAll(other); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(lists, "base"), "x")
	if err := ask(); err != nil {
		t.Fatalf("with a list: %v", err)
	}
	if detect(func(name string) (string, error) {
		if name == "opkg" {
			return "/bin/opkg", nil
		}
		return "", os.ErrNotExist
	}).HasLists == nil {
		t.Fatal("the detected opkg is not asked for its lists")
	}
}
