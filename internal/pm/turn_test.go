package pm

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockingOpkg puts an opkg on PATH that locks as the real one does: for every command, and refusing a
// second run at once. A run lasts 0.1 s, an install until the file "go" is there. It returns its directory.
func lockingOpkg(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
if ! mkdir "` + dir + `/lock" 2>/dev/null; then
	echo "opkg_conf_load: Could not lock /var/lock/opkg.lock: Resource temporarily unavailable." >&2
	exit 255
fi
echo x >> "` + dir + `/runs"
pwd > "` + dir + `/where"
if [ "$1" = install ]; then
	while [ ! -e "` + dir + `/go" ]; do sleep 0.02; done
else
	sleep 0.1
fi
rmdir "` + dir + `/lock"
echo "$*"
`
	if err := os.WriteFile(filepath.Join(dir, "opkg"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir
}

// Seen on OpenWrt 24.10: Components asks about five programs at once, and four of the answers were
// "could not ask opkg what it offers".
func TestOpkgQuestionsAskedTogetherAreAllAnswered(t *testing.T) {
	lockingOpkg(t)
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := (ExecRunner{}).Run(context.Background(), "opkg", "list", "sing-box"); err != nil || strings.TrimSpace(out) != "list sing-box" {
				t.Errorf("Run = %q, %v", out, err)
			}
		}()
	}
	wg.Wait()
}

func TestOpkgLockHeldByAnotherProgram(t *testing.T) {
	dir := lockingOpkg(t)
	patience := opkgPatience
	t.Cleanup(func() { opkgPatience = patience })
	lock := filepath.Join(dir, "lock")
	if err := os.Mkdir(lock, 0o755); err != nil {
		t.Fatal(err)
	}
	// It ends within our patience: the run goes through, in the directory it was given.
	work := t.TempDir()
	time.AfterFunc(300*time.Millisecond, func() { _ = os.Remove(lock) })
	if out, err := (ExecRunner{}).RunIn(context.Background(), work, "opkg", "download", "dnsmasq"); err != nil || strings.TrimSpace(out) != "download dnsmasq" {
		t.Fatalf("RunIn = %q, %v", out, err)
	}
	if at, _ := os.ReadFile(filepath.Join(dir, "where")); strings.TrimSpace(string(at)) != work {
		t.Fatalf("it ran in %q, not in %q", at, work)
	}
	// It does not: its own words come back, nothing hangs.
	opkgPatience = 250 * time.Millisecond
	if err := os.Mkdir(lock, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := (ExecRunner{}).Run(context.Background(), "opkg", "list", "sing-box"); err == nil || !strings.Contains(out, "Could not lock") {
		t.Fatalf("a lock that stays: %q, %v", out, err)
	}
}

// An install takes minutes. A question asked meanwhile is told so at once, one that was already waiting
// for its turn included, and none of them runs into the install's own time.
func TestOpkgQuestionsDoNotWaitForAnInstall(t *testing.T) {
	dir := lockingOpkg(t)
	done := make(chan error, 1)
	go func() {
		_, err := (ExecRunner{}).Run(context.Background(), "opkg", "install", "sing-box")
		done <- err
	}()
	for i := 0; i < 200 && !opkgChanging.Load(); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, "lock")); err != nil {
		time.Sleep(100 * time.Millisecond) // the shell is still starting
	}
	from := time.Now()
	if out, err := (ExecRunner{}).Run(context.Background(), "opkg", "list", "sing-box"); err == nil || !strings.Contains(out, "Could not lock") {
		t.Errorf("a question during an install: %q, %v", out, err)
	}
	if took := time.Since(from); took > opkgPatience/2 {
		t.Errorf("the answer took %v", took)
	}
	// Another change does wait, and gives up with its own context.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := (ExecRunner{}).Run(ctx, "opkg", "remove", "sing-box"); err == nil {
		t.Error("a removal ran beside an install")
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("the install itself: %v", err)
	}
	if opkgChanging.Load() {
		t.Error("the install is over and still counts as running")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "runs")); strings.Count(string(b), "x") != 1 {
		t.Errorf("runs that got the lock: %q", b)
	}
}

func TestOpkgChanges(t *testing.T) {
	for args, want := range map[string]bool{
		"list sing-box": false, "whatprovides sing-box": false, "status install": true, // a package's name costs a wait, no more
		"install sing-box": true, "--cache /tmp/x --download-only install dnsmasq-full": true, "update": true,
		"--noaction install sing-box": false, "remove --noaction sing-box": false, "remove sing-box": true,
	} {
		if got := opkgChanges(strings.Fields(args)); got != want {
			t.Errorf("opkgChanges(%q) = %v", args, got)
		}
	}
}
