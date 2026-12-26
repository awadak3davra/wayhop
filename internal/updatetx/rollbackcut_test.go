package updatetx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The power goes while the failed build is being taken back, before the previous one is in place. The
// next boot still finds the update unjudged and finishes it: with the marker gone first, the router
// stayed on the build that does not come up, and no later start undid it.
func TestAPowerCutDuringTheRollbackIsFinishedAtTheNextBoot(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	write := func(n, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(at(n), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	// The init's first stop is where the power goes: it takes the script with it.
	write("init", "#!/bin/sh\n[ ! -e '"+MarkerFile+"' ] || _m=' (marker)'\necho \"$1$_m\" >> calls\n"+
		"[ \"$1\" = stop ] && [ ! -e cut ] && { : > cut; kill -9 \"$PPID\"; }\nexit 0\n", 0o755)
	write("wayhop", "the build that fails", 0o755)
	write("wayhop.bak", "the build before", 0o755)
	write("pidof", "#!/bin/sh\nexit 1\n", 0o755)
	write("sync", "#!/bin/sh\nexit 0\n", 0o755)
	s := strings.ReplaceAll(string(Script()), "/tmp/wayhop-update-verify.pid", at("pid"))
	s = strings.ReplaceAll(s, "WINDOW + 60", "WINDOW")
	s = strings.ReplaceAll(s, "verify 60 ", "verify 0 ")
	write(ScriptFile, s, 0o755)
	write(MarkerFile, "bin="+at("wayhop")+"\ninit="+at("init")+"\nrollback="+at("wayhop.bak")+"\nwant_commit=1111111\nwindow=0\nboots=0\n", 0o600)
	run := func(mode string) error {
		cmd := exec.Command(sh, at(ScriptFile), mode)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		return cmd.Run()
	}
	if err := run("boot"); err == nil {
		t.Fatal("setup: the script outlived the power cut")
	}
	if b, _ := os.ReadFile(at("wayhop")); string(b) != "the build that fails" {
		t.Fatalf("setup: the binary is %q already", b)
	}
	if !Pending(dir) {
		t.Fatal("the update is not pending any more: nothing will undo the failed build")
	}
	if err := run("boot"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(at("wayhop"))
	if _, judged := ReadResult(dir); string(b) != "the build before" || !judged || Pending(dir) {
		t.Fatalf("after the next boot: binary %q, a result: %v, pending: %v", b, judged, Pending(dir))
	}
	// The previous build is started without the marker, or its own start would judge it as the new one.
	if calls, _ := os.ReadFile(at("calls")); !strings.Contains(string(calls), "restart\n") || strings.Contains(string(calls), "restart (marker)") {
		t.Fatalf("service calls: %q", calls)
	}
}
