package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/config"
)

func TestStoreNewPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	stored := func() config.Auth {
		var c struct {
			Auth config.Auth `json:"auth"`
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		return c.Auth
	}
	put := func(a config.Auth) {
		_ = os.Remove(path)
		c, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		c.Auth = a
		if err := c.Save(); err != nil {
			t.Fatal(err)
		}
	}
	old := config.Auth{Username: "operator", PasswordHash: "the old record"}
	put(old)
	var out strings.Builder
	if err := storeNewPassword(path, &out); err != nil {
		t.Fatal(err)
	}
	if got := stored(); got.Username != "operator" || got.PasswordHash == old.PasswordHash || got.PasswordHash == "" {
		t.Fatal("the stored password is not a new one")
	}
	if !strings.Contains(out.String(), "operator") || !strings.Contains(out.String(), "New password:") {
		t.Fatalf("the answer does not give the new password:\n%s", out.String())
	}
	for name, a := range map[string]config.Auth{"never set": {}, "runs without one": {Disabled: true}} {
		put(a)
		if checkResetPassword(path) == nil || storeNewPassword(path, &out) == nil || stored().PasswordHash != "" {
			t.Errorf("%s: a password was made up", name)
		}
	}
	_ = os.Remove(path)
	if checkResetPassword(path) == nil || storeNewPassword(path, &out) == nil {
		t.Error("no settings: nothing was said")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("a settings file was made where there was none")
	}
}

// The script around the change: the daemon is really gone before the settings are written, it is started
// whatever happened, and what the program answered is what the command answers.
func TestResetScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs a POSIX shell")
	}
	for name, c := range map[string]struct {
		stopAfter, program, start string // how many looks the daemon survives; exit codes
		want                      string
		ok                        bool
	}{
		"plain":               {"2", "0", "0", "stop look look look write start", true},
		"not running before":  {"0", "0", "0", "stop look write start", true},
		"settings not saved":  {"0", "1", "0", "stop look write start", false},
		"daemon not starting": {"0", "0", "1", "stop look write start", false},
		"daemon not stopping": {"99", "0", "0", "stop" + strings.Repeat(" look", 31) + " start", false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "log")
			sh := func(name, body string) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
					t.Fatal(err)
				}
				return p
			}
			init := sh("init", `printf '%s ' "$1" >> '`+log+`'; [ "$1" = stop ] && exit 1; exit `+c.start)
			program := sh("program", `[ "$*" = "--config /the/settings reset-password stopped" ] || exit 9
printf 'write ' >> '`+log+`'; exit `+c.program)
			sh("pidof", `printf 'look ' >> '`+log+`'; [ "$(grep -o look '`+log+`' | wc -l)" -le `+c.stopAfter+` ]`)
			sh("sleep", ":")
			cmd := exec.Command("/bin/sh", "-c", resetScript, "wayhop-reset", init, program, "/the/settings")
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			got, _ := os.ReadFile(log)
			if strings.TrimSpace(string(got)) != c.want || (err == nil) != c.ok {
				t.Fatalf("did %q, error %v; want %q, ok %v\n%s", got, err, c.want, c.ok, out)
			}
		})
	}
}
