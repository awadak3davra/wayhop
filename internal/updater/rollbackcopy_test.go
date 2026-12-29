package updater

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// On a file system without hard links the way back is a copy; a failed one leaves the previous way back.
func TestLinkRollbackWithoutHardLinks(t *testing.T) {
	old := hardLink
	hardLink = func(string, string) error { return errors.New("not supported") }
	t.Cleanup(func() { hardLink = old })
	exe := filepath.Join(t.TempDir(), "wayhop")
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	write(exe, "this build")
	write(exe+".bak.gz", "older")
	if linked, err := linkRollback(exe); err != nil || linked {
		t.Fatalf("linked=%v err=%v", linked, err)
	}
	if read(exe+".bak") != "this build" || read(exe) != "this build" || read(exe+".bak.gz") != "" {
		t.Errorf("bak %q, exe %q, gz %q", read(exe+".bak"), read(exe), read(exe+".bak.gz"))
	}

	write(exe+".bak.gz", "older")
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if _, err := linkRollback(exe); err == nil {
		t.Error("a copy of nothing is no way back")
	}
	if read(exe+".bak") != "this build" || read(exe+".bak.gz") != "older" {
		t.Errorf("the previous way back is gone: bak %q, gz %q", read(exe+".bak"), read(exe+".bak.gz"))
	}
	if _, err := os.Stat(exe + ".bak.tmp"); err == nil {
		t.Error("a half copy stays")
	}
}
