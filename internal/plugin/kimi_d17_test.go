package plugin

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func kimiD17PluginFileIdentity(t *testing.T, path string) os.FileInfo {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

func TestKimiD17PluginConfigReplacesRatherThanTruncates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engine.json")
	if err := os.WriteFile(path, []byte(`{"old":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := kimiD17PluginFileIdentity(t, path)
	next := []byte(`{"new":true}`)
	if err := writeConfigIfChanged(path, next); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, next) {
		t.Fatalf("config = %q, %v", got, err)
	}
	if os.SameFile(before, kimiD17PluginFileIdentity(t, path)) {
		t.Fatal("the live config was truncated and rewritten instead of atomically replaced")
	}
}
