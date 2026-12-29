package initserver

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/testsh"
)

// TestUpdateSingBoxScript_VerifiesRestartAndRollsBack guards the fix: the sing-box update
// must confirm the SERVICE actually restarted (not just that the new binary prints a
// version) and roll back to the backup + report WR_UPDATE_ERR if it didn't — otherwise a
// config-incompatible upgrade silently leaves the VPS endpoint dead while reporting success.
func TestUpdateSingBoxScript_VerifiesRestartAndRollsBack(t *testing.T) {
	s := UpdateSingBoxScript("1.12.17")
	for _, want := range []string{
		"wr_steady sing-box", // systemd service-up check
		"pgrep -x sing-box",  // non-systemd fallback
		"wayhop.bak",         // rollback source
		"WR_UPDATE_ERR=",     // failure signal → UpdateConfirmed ok=false
		"WR_UPDATE_OK=",      // success signal (happy path)
	} {
		if !strings.Contains(s, want) {
			t.Errorf("UpdateSingBoxScript missing %q (restart-verify/rollback regression):\n%s", want, s)
		}
	}
	// The success echo must be GATED behind the service check, not emitted unconditionally.
	ifIdx := strings.Index(s, "if sb_up; then")
	okIdx := strings.Index(s, "WR_UPDATE_OK=")
	if ifIdx < 0 || okIdx < ifIdx {
		t.Errorf("WR_UPDATE_OK must come AFTER the service-up gate (if@%d, ok@%d)", ifIdx, okIdx)
	}
}

// TestUpdateSingBoxScript_ShellSyntax runs the generated script through `sh -n` (parse-only)
// so a shell typo in the update/rollback logic can't ship to a VPS. Skips where sh is absent.
func TestUpdateSingBoxScript_ShellSyntax(t *testing.T) {
	sh, err := testsh.Find()
	if err != nil {
		t.Skip("no POSIX shell on this host — shell syntax unchecked: " + err.Error())
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(UpdateSingBoxScript("1.12.17"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n rejected the generated update script: %v\n%s", err, out)
	}
}

// A service that dies at once is "active" for the moment between two of its restarts: the update has to see
// that its process does not last, put the earlier binary back, and say what became of the server.
func TestUpdateNoticesAServiceThatKeepsDying(t *testing.T) {
	const dying = "case \"$1\" in show) if grep -q %s \"$(command -v sing-box)\"; then echo MainPID=$$; else echo MainPID=77; fi;; esac\n" // is-active: yes
	for _, c := range []struct{ dies, want string }{
		{"1.12.18", "WR_UPDATE_ERR=sing-box did not restart after update; rolled back to the previous binary"},
		{"version", "WR_UPDATE_ERR=sing-box did not restart after update, nor with the previous binary put back"},
		{"no-such-text", "WR_UPDATE_OK=sing-box version 1.12.18"},
	} {
		s := newTestServer(t, "", "1.12.17")
		s.stand(t, "systemctl", strings.Replace(dying, "%s", c.dies, 1))
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "sing-box"), []byte("#!/bin/sh\n"+standSingBox("1.12.18")), 0o755); err != nil {
			t.Fatal(err)
		}
		tgz := filepath.ToSlash(filepath.Join(dir, "new.tgz"))
		if out, err := exec.Command("tar", "-czf", tgz, "-C", dir, "sing-box").CombinedOutput(); err != nil {
			t.Skipf("no tar here: %v %s", err, out)
		}
		b, err := os.ReadFile(tgz)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		hexSum := hex.EncodeToString(sum[:])
		s.stand(t, "curl", "while [ $# -gt 0 ]; do [ \"$1\" != -o ] || cp '"+tgz+"' \"$2\"; shift; done\n")
		pin := &SingBoxPin{Version: "1.12.18", SHA256: map[string]string{"amd64": hexSum, "arm64": hexSum, "armv7": hexSum}}
		out, err := s.script(t, UpdateSingBoxScriptPinned("1.12.18", pin))
		if !strings.Contains(out, c.want) || (err == nil) != strings.HasPrefix(c.want, "WR_UPDATE_OK") {
			t.Errorf("dies with %s: %v\n%s", c.dies, err, out)
		}
		now, _ := os.ReadFile(filepath.Join(s.bin, "sing-box"))
		if strings.Contains(string(now), "1.12.18") != (err == nil) {
			t.Errorf("dies with %s: the wrong binary is left: %s", c.dies, now)
		}
	}
}
