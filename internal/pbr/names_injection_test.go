package pbr

import (
	"slices"
	"testing"
)

// A restored backup's list contents reach dnsmasq's configuration through here: an entry may not end its
// line or add an option to it.
func TestNamesCannotBecomeDnsmasqLines(t *testing.T) {
	got := normalizeDomains([]string{
		"good.example.org", "*.Wild.example.org", "under_score.example.org", "xn--e1afmkfd.example.org", "кино.example.org",
		"a.com\nserver=198.51.100.66\nipset=", "a.com\r\nconf-script=x.sh", "a.com,b.com", "a.com=b", "a.com;b", `a.com"`, "a.com\x00b", "a.com\u2028b", "a.com\\b",
	})
	want := []string{"good.example.org", "wild.example.org", "under_score.example.org", "xn--e1afmkfd.example.org", "кино.example.org"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("names %q, want %q", got, want)
	}
}
