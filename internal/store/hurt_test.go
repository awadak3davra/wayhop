package store

import (
	"os"
	"path/filepath"
	"testing"

	"wayhop/internal/salvage"
)

// Nothing was ever applied: the daemon starts with an empty list and leaves the file to whoever wants it.
func TestADamagedProfileDoesNotKeepWayHopDown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	if err := os.WriteFile(path, []byte("{\n\"endpoints\": ["), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil || len(s.Profile().Endpoints) != 0 {
		t.Fatalf("%v", err)
	}
	data, err := os.ReadFile(path + ".damaged")
	if err != nil || string(data) != "{\n\"endpoints\": [" {
		t.Fatalf("set aside: %q, %v", data, err)
	}
	if ev := salvage.Events(filepath.Dir(path)); len(ev) != 1 || ev[0].From != 0 || ev[0].Why != salvage.Damaged {
		t.Fatalf("%+v", ev)
	}
	// A new router has no profile yet, and that is no news.
	fresh := filepath.Join(t.TempDir(), "profile.json")
	if _, err := Open(fresh); err != nil || len(salvage.Events(filepath.Dir(fresh))) != 0 {
		t.Fatalf("%v, %+v", err, salvage.Events(filepath.Dir(fresh)))
	}
}
