package pm

import (
	"context"
	"strings"
	"testing"
)

// The runner returns stdout and stderr together, and apk warns on stderr about each repository whose
// index it does not have. One unreachable feed put a line in front of the sizes, they did not parse,
// and the free-space check was skipped as if this apk could not report sizes.
func TestSizesAreReadPastAnIndexWarning(t *testing.T) {
	warn := "WARNING: opening from cache https://feed.example.com/packages.adb: No such file or directory\n"
	for name, out := range map[string]string{"before": warn + apkSizesJSON, "after": apkSizesJSON + "\n" + warn, "around": warn + apkSizesJSON + "\n" + warn} {
		sizes, err := parseApkSizes(out, "sing-box")
		if err != nil {
			t.Errorf("warning %s: %v", name, err)
			continue
		}
		if got, ok := SizeOf(sizes, "1.13.21-r1"); !ok || got != 44466473 {
			t.Errorf("warning %s: size %d, %v", name, got, ok)
		}
	}
}

// One missing index is not a missing catalog: a build newer than the installed one can only have come
// from a repository that did answer. Without such a build nothing tells a healthy catalog from the
// installed database alone, and the answer is still refused.
func TestCandidatesWithOneUnreachableRepository(t *testing.T) {
	warn := "WARNING: opening from cache https://feed.example.com/packages.adb: No such file or directory\n"
	installed := "sing-box-1.12.17-r1 aarch64 {sing-box} (GPL-3.0-or-later) [installed]\n"
	newer := "sing-box-1.13.21-r1 aarch64 {sing-box} (GPL-3.0-or-later)\n"
	list := func(out string) ([]Candidate, error) {
		return Manager{Kind: Apk, Runner: &fakeRunner{out: out}}.Candidates(context.Background(), "sing-box")
	}
	got, err := list(warn + installed + newer)
	if err != nil || len(got) != 2 || got[0].Version != "1.13.21-r1" {
		t.Errorf("an offered update was refused over another repository: %+v, %v", got, err)
	}
	if got, err := list(warn + newer); err != nil || len(got) != 1 {
		t.Errorf("a package offered for a first install was refused: %+v, %v", got, err)
	}
	for _, out := range []string{warn, warn + installed, warn + installed + strings.Replace(newer, "1.13.21", "1.11.4", 1)} {
		if got, err := list(out); err == nil {
			t.Errorf("read as a healthy catalog: %+v\n%s", got, out)
		}
	}
}
