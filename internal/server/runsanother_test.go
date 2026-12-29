package server

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"wayhop/internal/pm"
	"wayhop/internal/updater"
	"wayhop/internal/version"
)

// apkOwnsSelf answers apk on a router whose package owns this program, installed and offered as ver.
type apkOwnsSelf struct{ exe, ver string }

func (r apkOwnsSelf) Run(_ context.Context, name string, args ...string) (string, error) {
	switch cmd := name + " " + strings.Join(args, " "); {
	case strings.HasPrefix(cmd, "apk info --who-owns "):
		return r.exe + " is owned by wayhop-" + r.ver + "\n", nil
	case cmd == "apk info -L wayhop":
		return "wayhop-" + r.ver + " contains:\n" + strings.TrimPrefix(r.exe, "/") + "\n", nil
	case cmd == "apk list --installed wayhop":
		return "wayhop-" + r.ver + " x86_64 {wayhop} [installed]\n", nil
	case cmd == "apk list --available wayhop":
		return "wayhop-" + r.ver + " x86_64 {wayhop}\n", nil
	default:
		return "", errors.New("unexpected " + cmd)
	}
}

// After an update that was undone the package manager still names the version that did not stay, and the
// panel compared that one with the catalog: "up to date" over the previous build.
func TestAnUndoneUpdateIsNotUpToDate(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for ver, want := range map[string]bool{version.Version + "-r1": false, "99.0.0-r1": true} {
		s, _ := sharehandlers_server(t)
		s.updater = updater.New(t.TempDir(), "amd64", nil).WithPM(pm.Manager{Kind: pm.Apk, Runner: apkOwnsSelf{exe: exe, ver: ver}})
		out := s.selfStatus(t.Context())
		if out["native_managed"] != true || out["runs_another"] != want {
			t.Errorf("package %s, running %s: managed %v, another build %v", ver, version.Version, out["native_managed"], out["runs_another"])
		}
	}
	for _, tc := range []struct {
		installed, running string
		want               bool
	}{
		{"0.6.7-r1", "0.6.6", true}, {"0.6.7-1", "0.6.7", false}, {"0.6.10-r1", "0.6.1", true},
		{"0.6.8_rc1-r1", "0.6.8-rc1", false}, {"", "0.6.7", false}, {"0.6.7-r1", "dev", false}, {"20261113-r2", "0.6.7", false},
	} {
		if got := runsAnotherBuild(tc.installed, tc.running); got != tc.want {
			t.Errorf("runsAnotherBuild(%q, %q) = %v", tc.installed, tc.running, got)
		}
	}
}
