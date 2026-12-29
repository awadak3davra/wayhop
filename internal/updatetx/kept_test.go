package updatetx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A WayHop added from a downloaded .apk is kept at that file, and "Update now" ended with a command for SSH.
// Nobody chose that, so the supervisor asks for the package by its name first. A version somebody named stays.
func TestSupervisorUpdatesAPackageAddedFromAFile(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	const up = "upgrade --force-missing-repositories wayhop"
	for world, want := range map[string]string{
		"libc\nwayhop\n":               "update|" + up,
		"wayhop><Q1abc=\nlibc\n":       "update|add wayhop|" + up,
		"wayhop=0.6.8-r1\n":            "update|" + up,
		"wayhop-extra><Q1abc=\nlibc\n": "update|" + up,
	} {
		dir := t.TempDir()
		at := func(n string) string { return filepath.Join(dir, n) }
		write := func(n, body string, mode os.FileMode) {
			t.Helper()
			if err := os.WriteFile(at(n), []byte(body), mode); err != nil {
				t.Fatal(err)
			}
		}
		write("world", world, 0o600)
		write("wayhop", "#!/bin/sh\necho wayhop 0.6.8\n", 0o755)
		write("init", "#!/bin/sh\nexit 0\n", 0o755)
		write("apk", "#!/bin/sh\necho \"$*\" >> '"+at("calls")+"'\n", 0o755)
		s := strings.ReplaceAll(string(Script()), "/tmp/wayhop-update-verify.pid", at("pid"))
		write(ScriptFile, strings.ReplaceAll(s, "/etc/apk/world", at("world")), 0o755)
		write(MarkerFile, "bin="+at("wayhop")+"\ninit="+at("init")+"\nfrom=wayhop 0.6.8\nto=0.6.9-r1\nwindow=1\nboots=0\n", 0o600)
		cmd := exec.Command(sh, at(ScriptFile), "pm", "apk")
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		calls, _ := os.ReadFile(at("calls"))
		if got := strings.ReplaceAll(strings.TrimSpace(string(calls)), "\n", "|"); got != want {
			t.Errorf("%q: apk ran %q, want %q", world, got, want)
		}
	}
}
