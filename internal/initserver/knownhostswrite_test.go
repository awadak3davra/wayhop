package initserver

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wayhop/internal/sshtest"
)

// A key that could not be stored leaves the ones on file as they were, and says so.
func TestAKnownHostThatCannotBeStoredKeepsTheOthers(t *testing.T) {
	old := writeKnownHosts
	t.Cleanup(func() { writeKnownHosts = old })
	c := Creds{Host: "192.0.2.7", Port: 22, KnownHostsFile: filepath.Join(t.TempDir(), "ssh", "known_hosts")}
	if err := c.rememberHostKey(sshtest.Ed25519(t).PublicKey()); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(c.KnownHostsFile)
	if err != nil || len(before) == 0 {
		t.Fatalf("not stored: %v", err)
	}
	var mode os.FileMode
	writeKnownHosts = func(_ string, _ []byte, perm os.FileMode) error { mode = perm; return errors.New("no space") }
	if err := c.rememberHostKey(sshtest.Ed25519(t).PublicKey()); err == nil {
		t.Error("a key that was not stored counts as stored")
	}
	after, _ := os.ReadFile(c.KnownHostsFile)
	if string(after) != string(before) || mode != 0o600 {
		t.Errorf("mode %o, file:\n%s", mode, after)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(c.KnownHostsFile), "*.tmp")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
