package plugin

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"wayhop/internal/model"
)

// A config left by a daemon that was killed, its connection deleted since: the next Sync removes it.
// The config of a connection that is still wanted stays, and so does a file WayHop does not write.
func TestSyncRemovesTheConfigOfAConnectionThatIsGone(t *testing.T) {
	dir := t.TempDir()
	m := New(dir, t.TempDir())
	for _, name := range []string{"gone.conf", "gone.conf.123.tmp", "awg-gone.setconf", "gone.nfqws", "gone.byedpi", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("[Interface]\nPrivateKey = x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	kept := model.Endpoint{ID: "kept", Engine: model.EngineByeDPI, Enabled: true, Params: map[string]any{"strategy": "--disorder 1"}}
	m.Sync([]Spec{{ID: "kept", SOCKSPort: 21080, Endpoint: kept}})
	defer m.StopAll()
	var got []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if want := []string{"kept.byedpi", "notes.txt"}; !slices.Equal(got, want) {
		t.Errorf("left in the directory: %v, want %v", got, want)
	}
}
