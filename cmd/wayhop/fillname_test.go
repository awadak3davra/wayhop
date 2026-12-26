package main

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// The boot fill must not be found by `pidof wayhop`, which compares the executed file's name (comm)
// and argv[0]: an init script that takes the fill for the daemon does not start one. Checked on a real
// process, which must also keep its pid and its arguments (the hook waits for it).
func TestBootFillLeavesTheDaemonsName(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestBootFillNameHelperProcess$")
	cmd.Env = append(os.Environ(), "WAYHOP_FILLNAME_HELPER=1")
	cmd.Args[0] = "/opt/sbin/wayhop"
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("helper: %v\n%s", err, out.String())
	}
	if want := fmt.Sprintf("argv0=wayhop-fill comm=exe pid=%d args=1", pid); !strings.Contains(out.String(), want) {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

// TestBootFillNameHelperProcess is the child the test above starts.
func TestBootFillNameHelperProcess(t *testing.T) {
	if os.Getenv("WAYHOP_FILLNAME_HELPER") != "1" {
		t.Skip("helper process for TestBootFillLeavesTheDaemonsName")
	}
	leaveDaemonName()
	comm, _ := os.ReadFile("/proc/self/comm")
	fmt.Printf("argv0=%s comm=%s pid=%d args=%d\n", os.Args[0], strings.TrimSpace(string(comm)), os.Getpid(), len(os.Args)-1)
	os.Exit(0)
}
