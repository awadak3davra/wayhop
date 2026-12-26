package core

import (
	"strings"
	"testing"
)

// An apostrophe is legal in an address and was read as its end, so the rest of the address, the
// password or the token in it, stayed in the line.
func TestMaskLinksReadsAnApostropheAsPartOfTheLink(t *testing.T) {
	for _, line := range []string{
		`Get "https://lists.example.net/bob's/a.srs?token=LinkToken-SeCrEt0048": EOF`,
		`Get "https://o'neil:LinkPass-SeCrEt0048@lists.example.net/a.srs": EOF`,
	} {
		if got := maskLinks(line); strings.Contains(got, "SeCrEt0048") || !strings.Contains(got, "https://lists.example.net/…\": EOF") {
			t.Errorf("maskLinks(%s) = %s", line, got)
		}
	}
}
