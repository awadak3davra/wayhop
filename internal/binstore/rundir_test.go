package binstore

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestEnsureRunDir(t *testing.T) {
	base := t.TempDir()
	fresh := filepath.Join(base, "run")
	if err := EnsureRunDir(fresh); err != nil {
		t.Fatalf("a new run dir was refused: %v", err)
	}
	if err := EnsureRunDir(fresh); err != nil {
		t.Fatalf("its own run dir was refused the second time: %v", err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if EnsureRunDir(file) == nil {
		t.Error("a file was taken for the run dir")
	}
	if runtime.GOOS == "windows" {
		return // no owner or mode to check, and symlinks need a privilege
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(fresh, link); err != nil {
		t.Fatal(err)
	}
	if EnsureRunDir(link) == nil {
		t.Error("a symlink was taken for the run dir")
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if EnsureRunDir(open) == nil {
		t.Error("a run dir others can write to was taken")
	}
}

// A directory others can write to, with a binary and its marker planted in it: the copy is not run,
// and the daemon's start moves the directory aside and makes its own.
func TestAPlantedRunDirIsNotUsed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner or mode to check")
	}
	dir, run := t.TempDir(), filepath.Join(t.TempDir(), "run")
	store(t, dir, "bin", []byte("ours"), "v1")
	rec, ok := Read(dir, "bin")
	if !ok {
		t.Fatal("precondition: no record")
	}
	if err := os.Mkdir(run, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"bin": "theirs", "bin.src": rec.SHA256} {
		if err := os.WriteFile(filepath.Join(run, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(run, 0o777); err != nil {
		t.Fatal(err)
	}
	if p, err := Unpack(dir, "bin", run); err == nil {
		t.Fatalf("a planted binary was handed out to run: %s", p)
	}

	if err := ClaimRunDir(run); err != nil {
		t.Fatalf("ClaimRunDir: %v", err)
	}
	p, err := Unpack(dir, "bin", run)
	if err != nil {
		t.Fatalf("Unpack after the claim: %v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "ours" {
		t.Errorf("unpacked %q", b)
	}
	if aside, _ := filepath.Glob(run + ".refused-*"); len(aside) != 1 {
		t.Errorf("moved aside: %v, want one", aside)
	}
	// Its own directory stays, with what is in it.
	if err := ClaimRunDir(run); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("a second start lost the unpacked copy: %v", err)
	}
}
