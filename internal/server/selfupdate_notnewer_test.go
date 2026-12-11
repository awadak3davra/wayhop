package server

import "testing"

// "Update" with no version named installs the newest release only when it is newer than what runs:
// an older one (the list came through a mirror, or this build is a release candidate ahead of the
// newest stable release) and the same one are refused, and a tag that cannot be compared is not.
func TestNotAnUpdate(t *testing.T) {
	for _, c := range []struct {
		running, tag string
		refused      bool
	}{
		{"0.5.12", "v0.5.13", false},
		{"0.5.12", "v0.5.12-r2", false},
		{"0.5.12", "v0.5.12", true},
		{"0.5.12", "v0.5.11", true},
		{"0.6.0-rc1", "v0.5.12", true},
		{"0.6.0-rc1", "v0.6.0", false},
		{"0.5.12", "nightly-9822def", false},
		{"", "v0.5.12", false},
	} {
		if got := notAnUpdate(c.running, c.tag) != ""; got != c.refused {
			t.Errorf("running %q, newest %q: refused = %v, want %v", c.running, c.tag, got, c.refused)
		}
	}
}
