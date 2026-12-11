package updater

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"wayhop/internal/binstore"
)

// A rolled-back companion install puts the version record back with the binary: left naming the new
// tag, the panel reported the build that failed as installed and offered no update.
func TestCompanionRollbackRestoresTheRecord(t *testing.T) {
	u, e, _ := companionRig(t, []byte("AMNEZIAWG-GO-arm64"))
	u.WithAvail(avail(1 << 30))
	raw := filepath.Join(u.BinDir, "amneziawg-go")
	if err := os.WriteFile(raw, []byte("OLD"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := binstore.Write(u.BinDir, "amneziawg-go", "v3.0.1", false); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Install(context.Background(), e, "v3.1.20260828"); err != nil {
		t.Fatalf("install: %v", err)
	}
	if rolled, err := u.EngineRollback(e); err != nil || !rolled {
		t.Fatalf("rollback: %v, %v", rolled, err)
	}
	fileIs(t, raw, "OLD")
	if rec, ok := binstore.Read(u.BinDir, "amneziawg-go"); !ok || rec.Compressed || rec.Version != "v3.0.1" {
		t.Errorf("record after the rollback %+v, %v; want the previous v3.0.1, raw", rec, ok)
	}
	if v := u.Installed(e).Version; v != "v3.0.1" {
		t.Errorf("Installed version %q, want v3.0.1", v)
	}
}

// A previous install kept compressed has no binary to link for the rollback: its gzip is the way
// back, so it stays until the new build is committed. It was deleted at install, and a new build
// that failed its check left nothing to put back.
func TestCompanionRollbackFromACompressedInstall(t *testing.T) {
	u, e, _ := companionRig(t, []byte("AMNEZIAWG-GO-arm64"))
	gzPath := binstore.Stored(u.BinDir, "amneziawg-go", true)
	raw := filepath.Join(u.BinDir, "amneziawg-go")
	seedOld := func() {
		t.Helper()
		if err := os.WriteFile(gzPath, []byte("OLDGZ"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := binstore.Write(u.BinDir, "amneziawg-go", "v3.0.1", true); err != nil {
			t.Fatal(err)
		}
	}
	seedOld()
	u.WithAvail(avail(1 << 30)) // the flash has room now: the update installs unpacked
	if _, err := u.Install(context.Background(), e, "v3.1.20260828"); err != nil {
		t.Fatalf("install: %v", err)
	}
	fileIs(t, gzPath, "OLDGZ")
	if rolled, err := u.EngineRollback(e); err != nil || !rolled {
		t.Fatalf("rollback: %v, %v; want the kept gzip put back", rolled, err)
	}
	if fileExists(raw) {
		t.Error("the new binary stayed: the plugin would keep starting it")
	}
	fileIs(t, gzPath, "OLDGZ")
	if rec, ok := binstore.Read(u.BinDir, "amneziawg-go"); !ok || !rec.Compressed || rec.Version != "v3.0.1" {
		t.Errorf("record after the rollback %+v, %v; want the previous v3.0.1, compressed", rec, ok)
	}

	// Committed, the gzip is no longer the way back and its flash is freed.
	if _, err := u.Install(context.Background(), e, "v3.1.20260828"); err != nil {
		t.Fatalf("install: %v", err)
	}
	u.EngineCommit(e)
	if fileExists(gzPath) {
		t.Error("the gzip stayed after the commit")
	}
	if rec, ok := binstore.Read(u.BinDir, "amneziawg-go"); !ok || rec.Compressed || rec.Version != "v3.1.20260828" {
		t.Errorf("record after the commit %+v, %v", rec, ok)
	}
}
