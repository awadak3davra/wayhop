package updatetx

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// On Entware the installer's own start runs the supervisor too, so an upgrade has two judges. The one
// that finds the marker gone, or another build's in its place, leaves the service and the binary alone:
// it used to stop the build the installer had put back, minutes later, and restore once more.
func TestSupervisorStopsWhenTheUpdateWasJudgedElsewhere(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	for name, after := range map[string]string{
		"the installer rolled back":       "",
		"the installer ran again since":   "bin=%BIN%\ninit=%INIT%\nwant_commit=2222222\nboots=0\n",
		"nobody else judged (it goes on)": "same",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			at := func(n string) string { return filepath.Join(dir, n) }
			write := func(n, body string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(at(n), []byte(body), mode); err != nil {
					t.Fatal(err)
				}
			}
			fill := strings.NewReplacer("%BIN%", at("wayhop"), "%INIT%", at("init"))
			write("init", "#!/bin/sh\necho \"$1\" >> '"+at("calls")+"'\n", 0o755)
			write("wayhop", "the build in place", 0o755)
			write("wayhop.bak", "the build before", 0o755)
			// No daemon of this name runs here as far as the script can see, and none of the host's is touched.
			write("pidof", "#!/bin/sh\nexit 1\n", 0o755)
			write("sync", "#!/bin/sh\nexit 0\n", 0o755)
			s := strings.ReplaceAll(string(Script()), "/tmp/wayhop-update-verify.pid", at("pid"))
			s = strings.ReplaceAll(s, "WINDOW + 60", "WINDOW")
			s = strings.ReplaceAll(s, "verify 60 ", "verify 0 ")
			s = strings.ReplaceAll(s, "sleep 3", "sleep 1")
			write(ScriptFile, s, 0o755)
			write(MarkerFile, fill.Replace("bin=%BIN%\ninit=%INIT%\nrollback=%BIN%.bak\nwant_commit=1111111\nwindow=4\nboots=0\n"), 0o600)
			cmd := exec.Command(sh, at(ScriptFile), "boot")
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			var out strings.Builder
			cmd.Stdout = &out
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 50; i++ { // until it has read the marker and counted this boot in it
				if b, _ := os.ReadFile(at(MarkerFile)); strings.Contains(string(b), "boots=1") {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			switch after {
			case "same":
			case "":
				_ = os.Remove(at(MarkerFile))
			default:
				write(MarkerFile, fill.Replace(after), 0o600)
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			calls, _ := os.ReadFile(at("calls"))
			bin, _ := os.ReadFile(at("wayhop"))
			_, judged := ReadResult(dir)
			if after == "same" {
				if string(bin) != "the build before" || !judged || !strings.Contains(string(calls), "restart") {
					t.Fatalf("binary %q, service calls %q, a result: %v\n%s", bin, calls, judged, out.String())
				}
				return
			}
			if string(bin) != "the build in place" || len(calls) != 0 || judged {
				t.Fatalf("binary %q, service calls %q, a result: %v\n%s", bin, calls, judged, out.String())
			}
			if Pending(dir) != (after != "") {
				t.Fatal("the other run's marker was touched")
			}
		})
	}
}
