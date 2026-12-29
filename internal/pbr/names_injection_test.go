package pbr

import (
	"slices"
	"strings"
	"testing"
)

// A restored backup's list contents reach dnsmasq's configuration through here: an entry may not end its
// line or add an option to it.
func TestNamesCannotBecomeDnsmasqLines(t *testing.T) {
	got := normalizeDomains([]string{
		"good.example.org", "*.Wild.example.org", "under_score.example.org", "xn--e1afmkfd.example.org", "кино.example.org",
		"a.com\nserver=198.51.100.66\nipset=", "a.com\r\nconf-script=x.sh", "a.com,b.com", "a.com=b", "a.com;b", `a.com"`, "a.com\x00b", "a.com\u2028b", "a.com\\b",
	})
	want := []string{"good.example.org", "wild.example.org", "under_score.example.org", "xn--e1afmkfd.example.org", "xn--h1adke.example.org"}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("names %q, want %q", got, want)
	}
}

// dnsmasq built without IDN, or run in the C locale as on a router, refuses its whole file over one
// letter outside ASCII: a name is written in its xn-- form, and one that has none is left out.
func TestNoNameCostsDnsmasqItsFile(t *testing.T) {
	names := []string{"Пример.рф", "good.example.", "a..рф", "😀.example", "a\u200bb.example", "ex'am.example"}
	p := fastProfile()
	p.RoutingLists[0].Manual = names
	ascii := func(what, s string) {
		if !strings.Contains(s, "/xn--e1afmkfd.xn--p1ai") || !strings.Contains(s, "/good.example/") {
			t.Errorf("%s lost a good name:\n%s", what, s)
		}
		for _, bad := range []string{"😀", "\u200b", "a..", "'"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s holds %q:\n%s", what, bad, s)
			}
		}
	}
	pl, _, err := Compile(p, Options{CollectDomainZones: true})
	if err != nil {
		t.Fatal(err)
	}
	ascii("the ipset file", pl.DnsmasqIpsetConfig(IpsetOptions{}, 0))
	ascii("the nftset snippet", pl.RenderDnsmasq(DnsmasqOptions{}))
	if pl, _, err = Compile(p, fastOptions()); err != nil {
		t.Fatal(err)
	}
	ascii("the fast file", pl.RenderFastDnsmasq(nil))
	if got := UnrefusableNames([]string{"Пример.рф", "good.example."}); len(got) != 0 {
		t.Errorf("a refusal cannot carry %q", got)
	}
}
