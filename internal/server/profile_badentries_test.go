package server

import (
	"slices"
	"strings"
	"testing"
)

// A paste with several entries no plane can match names all of them in one answer, in the order
// typed, both kinds alike: a "/" that is not a prefix and a value that is neither an address nor a name.
func TestBadManualEntriesNamesEveryOne(t *testing.T) {
	in := []string{"999.1.1.1", "good.example", "foo bar.example", "*.example.com", "10.0.0.0/33", "https://evil.example/path", "192.0.2.0/24", ".sub.example"}
	got := badManualEntries(in)
	for _, want := range []string{"999.1.1.1", "foo bar.example", "*.example.com", "10.0.0.0/33", "https://evil.example/path"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q not named: %q", want, got)
		}
	}
	for _, ok := range []string{"good.example", "192.0.2.0/24", ".sub.example"} {
		if slices.Contains(got, ok) {
			t.Errorf("%q refused: %q", ok, got)
		}
	}
	if !slices.Equal(got, []string{"999.1.1.1", "foo bar.example", "*.example.com", "10.0.0.0/33", "https://evil.example/path"}) {
		t.Errorf("not in the order typed: %q", got)
	}
	if msg := badManualMessage(got); !strings.HasPrefix(msg, "Entries ") || !strings.Contains(msg, `"foo bar.example"`) {
		t.Errorf("message: %s", msg)
	}
	if msg := badManualMessage([]string{"x y"}); !strings.HasPrefix(msg, `Entry "x y" is not a site name or an IP address. `) {
		t.Errorf("one entry: %s", msg)
	}
	if len(badManualEntries(nil)) != 0 || len(badManualEntries([]string{"example.com"})) != 0 {
		t.Error("a clean list refused")
	}
	many := make([]string, 30)
	for i := range many {
		many[i] = "bad entry " + strings.Repeat("x", i+1)
	}
	if n := len(badManualEntries(many)); n != manualBadNamed {
		t.Errorf("named %d, want the first %d", n, manualBadNamed)
	}
}
