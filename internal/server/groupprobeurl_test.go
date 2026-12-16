package server

import (
	"testing"

	"wayhop/internal/model"
)

// The core is handed a group's probe URL verbatim: one it cannot fetch fails every probe of every
// member, so a new or changed one must be a full http(s) address; a stored one stays editable.
func TestGroupProbeURLProblem(t *testing.T) {
	grp := func(u string) model.Group { return model.Group{ID: "g", Test: &model.Health{URL: u}} }
	stored := model.Profile{Groups: []model.Group{grp("https://")}}
	for _, bad := range []string{"https://", "cp.cloudflare.com/generate_204", "http://probe .test/x", "ftp://x/y"} {
		if got := groupProbeURLProblem(model.Profile{}, grp(bad)); got != bad {
			t.Errorf("%q: got %q, want it refused", bad, got)
		}
	}
	for _, good := range []string{"", "http://cp.cloudflare.com/generate_204", "https://www.gstatic.com/generate_204"} {
		if got := groupProbeURLProblem(model.Profile{}, grp(good)); got != "" {
			t.Errorf("%q: refused as %q", good, got)
		}
	}
	if got := groupProbeURLProblem(stored, grp("https://")); got != "" {
		t.Errorf("a stored URL, unchanged: refused as %q", got)
	}
	if got := groupProbeURLProblem(model.Profile{}, model.Group{ID: "g"}); got != "" {
		t.Errorf("no test block: refused as %q", got)
	}
}
