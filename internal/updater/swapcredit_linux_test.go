//go:build linux

package updater

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestExeInUseSeesTheRunningBinary(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if held, known := exeInUse(self); !held && known {
		t.Errorf("the running test binary %s is not seen as in use", self)
	}
	idle := filepath.Join(t.TempDir(), "idle")
	if err := os.WriteFile(idle, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if held, _ := exeInUse(idle); held {
		t.Error("a file nothing runs is seen as in use")
	}
}

func TestOnOverlayLowerPlainFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if lower, known := onOverlayLower(p); lower || !known {
		t.Logf("onOverlayLower(%s) = %v,%v (an overlay-backed temp dir reads as upper only when the file is in upperdir)", p, lower, known)
	}
	if got := unescapeMount(`/mnt/with\040space`); got != "/mnt/with space" {
		t.Errorf("unescapeMount = %q", got)
	}
	if !underMount("/usr/bin/sing-box", "/") || !underMount("/usr/bin/x", "/usr") || underMount("/usrx/b", "/usr") {
		t.Error("underMount")
	}
}

// fakeProc points exeInUse at a process list of the test's own: one process per path given, running
// it. Reading every real /proc/*/exe takes root, and a test that skipped without it proved nothing
// on any machine but a router.
func fakeProc(t *testing.T, exes ...string) string {
	t.Helper()
	dir := t.TempDir()
	for i, exe := range exes {
		d := filepath.Join(dir, strconv.Itoa(100+i))
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(d, "exe")); err != nil {
			t.Fatal(err)
		}
	}
	// What a real /proc also holds: entries that are no process, and a process with no exe.
	for _, d := range []string{"self", "net", "7"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	old := procDir
	procDir = dir
	t.Cleanup(func() { procDir = old })
	return dir
}

// The credit itself: an idle single-name file counts in full, one that a process runs or that has a
// second name counts nothing, and neither does one whose processes could not all be read.
func TestReplaceCreditLinux(t *testing.T) {
	dir := t.TempDir()
	p, other := filepath.Join(dir, "sing-box"), filepath.Join(dir, "other")
	for _, f := range []string{p, other} {
		if err := os.WriteFile(f, make([]byte, 64<<10), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	u := New(dir, "arm64", nil)
	// The real process list first: whatever this user may read of it, an answer that is not known
	// credits nothing.
	if _, known := exeInUse(p); !known {
		if c, _ := u.replaceCredit(p); c != 0 {
			t.Errorf("credited %d bytes without knowing what runs the file", c)
		}
	}
	lower, layerKnown := onOverlayLower(p)
	creditable := !lower && layerKnown // false only where the temp dir sits on an overlay's lower layer

	fakeProc(t, other)
	if held, known := exeInUse(p); held || !known {
		t.Errorf("a file no listed process runs: held=%v known=%v", held, known)
	}
	if c, why := u.replaceCredit(p); creditable && (c < 64<<10 || why != "") {
		t.Errorf("idle file: credit %d, %q", c, why)
	}

	fakeProc(t, other, p)
	if held, known := exeInUse(p); !held || !known {
		t.Errorf("a file a listed process runs: held=%v known=%v", held, known)
	}
	if c, why := u.replaceCredit(p); c != 0 || !strings.Contains(why, "running") {
		t.Errorf("running file: credit %d, %q", c, why)
	}

	if os.Geteuid() != 0 { // root reads it anyway
		proc := fakeProc(t, other)
		closed := filepath.Join(proc, "4242")
		if err := os.Mkdir(closed, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closed, 0o755) })
		if held, known := exeInUse(p); held || known {
			t.Errorf("a process that may not be inspected: held=%v known=%v, want not known", held, known)
		}
		if c, why := u.replaceCredit(p); c != 0 || why == "" {
			t.Errorf("with a process that may not be inspected: credit %d, %q", c, why)
		}
	}

	fakeProc(t, other)
	if err := os.Link(p, p+".prev"); err != nil {
		t.Fatal(err)
	}
	if c, why := u.replaceCredit(p); c != 0 || why == "" {
		t.Errorf("hard-linked file: credit %d, %q", c, why)
	}
}

func TestSameFileSystem(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if same, known := sameFileSystem(dir, sub); !same || !known {
		t.Errorf("a directory and its subdirectory: same=%v known=%v", same, known)
	}
	if same, known := sameFileSystem(dir, "/proc"); same || !known {
		t.Errorf("a temp dir and /proc: same=%v known=%v", same, known)
	}
	if _, known := sameFileSystem(dir, filepath.Join(dir, "missing")); known {
		t.Error("a missing path read as known")
	}
	// The updater's own question, unseamed: a stage in the directory the binary installs to.
	t.Setenv("TMPDIR", dir)
	if u := New(sub, "arm64", nil); !u.stageOnTarget(sub) {
		t.Error("TMPDIR on the install directory's file system is not seen as the target flash")
	}
	if u := New("/proc", "arm64", nil); u.stageOnTarget("/proc") {
		t.Error("a temp dir on another file system read as the target flash")
	}
}

// An install of the fork reports the fork's version, as the Components row needs it: read as its
// first x.y.z it is the upstream version the fork is built on.
func TestInstallReportsTheForkVersion(t *testing.T) {
	e := *EngineByID("sing-box")
	const tag = "v1.14.3-extended-2.7.4"
	script := []byte("#!/bin/sh\necho 'sing-box version 1.14.3-extended-2.7.4'\necho\necho 'Environment: go1.25.3 linux/arm64'\n")
	name := "sing-box-1.14.3-extended-2.7.4-linux-amd64.tar.gz"
	tgz := updaterinstall_tarGz(t, "sing-box-1.14.3-extended-2.7.4-linux-amd64", e.BinName, script)
	rel := updaterinstall_releaseJSON(t, tag, []Asset{{Name: name,
		URL:    "https://github.com/" + ExtendedRepo + "/releases/download/" + tag + "/" + name,
		Digest: updaterinstall_sha256(tgz), Size: int64(len(tgz))}})
	binDir, stage := t.TempDir(), t.TempDir()
	u := New(binDir, "amd64", nil)
	u.hc = &http.Client{Transport: &updater_jsonRT{routes: []updater_route{
		{suffix: "/releases/tags/" + tag, status: http.StatusOK, body: rel},
		{suffix: "/" + name, status: http.StatusOK, body: tgz},
	}}}
	u.selfStageDir = stage
	got, err := u.InstallWith(context.Background(), e, tag, InstallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got != "1.14.3-extended-2.7.4" {
		t.Errorf("installed version reported as %q, want the fork's 1.14.3-extended-2.7.4", got)
	}
	if in := u.Installed(e); in.Variant != VariantExtended || in.RawVersion != got {
		t.Errorf("installed reads as %+v", in)
	}
}
