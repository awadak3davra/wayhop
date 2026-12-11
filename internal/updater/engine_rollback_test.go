package updater

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// installOver installs payload as tag over whatever binDir holds for the test engine.
func installOver(t *testing.T, binDir, tag string, payload []byte) (*Updater, Engine) {
	t.Helper()
	e := Engine{ID: "hysteria", Repo: "apernet/hysteria", BinName: "hysteria"}
	assetName := "hysteria-linux-amd64"
	rel := updaterinstall_releaseJSON(t, tag, []Asset{{
		Name: assetName, URL: "https://github.com/apernet/hysteria/releases/download/" + tag + "/" + assetName,
		Digest: updaterinstall_sha256(payload)}})
	u := New(binDir, "amd64", nil)
	u.hc = &http.Client{Transport: &updater_jsonRT{routes: []updater_route{
		{suffix: "/releases/tags/" + tag, status: http.StatusOK, body: rel},
		{suffix: "/" + assetName, status: http.StatusOK, body: payload},
	}}}
	if _, err := u.Install(context.Background(), e, tag); err != nil {
		t.Fatalf("install %s: %v", tag, err)
	}
	return u, e
}

func fileIs(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if string(got) != want {
		t.Fatalf("%s holds %q, want %q", path, got, want)
	}
}

// An install over an existing binary keeps that binary until the caller has seen the engine start:
// EngineRollback puts it back, EngineCommit drops it. Without it a core that would not start on the
// new binary left routing down with the working one gone.
func TestEngineInstallCanBeRolledBack(t *testing.T) {
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "hysteria")
	if err := os.WriteFile(bin, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, e := installOver(t, binDir, "v2.5.0", []byte("NEW"))
	fileIs(t, bin, "NEW")
	fileIs(t, enginePrev(binDir, e), "OLD")

	rolled, err := u.EngineRollback(e)
	if err != nil || !rolled {
		t.Fatalf("rollback: %v, %v", rolled, err)
	}
	fileIs(t, bin, "OLD")
	if _, err := os.Stat(enginePrev(binDir, e)); !os.IsNotExist(err) {
		t.Errorf("the kept binary is still there after the rollback: %v", err)
	}
	// Nothing left to put back.
	if rolled, err := u.EngineRollback(e); rolled || err != nil {
		t.Errorf("a second rollback: %v, %v, want nothing to do", rolled, err)
	}
}

// A committed install leaves one binary, and a later install is not confused by, or short of room
// for, a copy an interrupted one left behind.
func TestEngineInstallCommitAndStaleCopy(t *testing.T) {
	binDir := t.TempDir()
	bin := filepath.Join(binDir, "hysteria")
	if err := os.WriteFile(bin, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	u, e := installOver(t, binDir, "v2.5.0", []byte("NEW"))
	u.EngineCommit(e)
	if _, err := os.Stat(enginePrev(binDir, e)); !os.IsNotExist(err) {
		t.Fatalf("the kept binary outlived the commit: %v", err)
	}
	if rolled, _ := u.EngineRollback(e); rolled {
		t.Error("a committed install was rolled back")
	}
	fileIs(t, bin, "NEW")

	// A daemon that died between install and commit leaves the copy; the next install replaces it
	// with the binary it is itself replacing.
	if err := os.WriteFile(enginePrev(binDir, e), []byte("STALE"), 0o755); err != nil {
		t.Fatal(err)
	}
	installOver(t, binDir, "v2.6.0", []byte("NEWER"))
	fileIs(t, bin, "NEWER")
	fileIs(t, enginePrev(binDir, e), "NEW")
}

// A first install has nothing to keep and nothing to roll back to.
func TestEngineFirstInstallKeepsNothing(t *testing.T) {
	binDir := t.TempDir()
	u, e := installOver(t, binDir, "v2.5.0", []byte("NEW"))
	if _, err := os.Stat(enginePrev(binDir, e)); !os.IsNotExist(err) {
		t.Errorf("a first install kept a previous binary: %v", err)
	}
	if rolled, err := u.EngineRollback(e); rolled || err != nil {
		t.Errorf("rollback after a first install: %v, %v", rolled, err)
	}
	// Uninstall leaves no copy behind either.
	if err := os.WriteFile(enginePrev(binDir, e), []byte("X"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := u.Uninstall(e); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(filepath.Join(binDir, "*")); len(left) != 0 {
		t.Errorf("uninstall left %v", left)
	}
}
