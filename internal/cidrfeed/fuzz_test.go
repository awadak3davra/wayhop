package cidrfeed

import (
	"net/netip"
	"strings"
	"testing"
)

// Whatever a feed answers, each entry kept is a plain network or a plain name: they go into nft
// sets, routes and a dnsmasq file as they are.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"192.0.2.0/24\n# c\n198.51.100.7 label\n2001:db8::/32 ; x\n", "0.0.0.0/0\n::/0\n", "192.0.2.1-192.0.2.9\r\n",
		"::ffff:192.0.2.1/120\nfe80::1%eth0\n", "\ufeff192.0.2.1/33\x00", `{"data":{"prefixes":[{"prefix":"192.0.2.0/24"}]}}`,
		"example.com\n*.example.org\n||example.net^\nпример.example\n", "a/b\n.\n..\n-\n",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		list, _ := ParseList(s)
		ripe, _, _ := ParseRIPEstat([]byte(s))
		for _, c := range append(list, ripe...) {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				if a, aerr := netip.ParseAddr(c); aerr == nil {
					p, err = netip.PrefixFrom(a, a.BitLen()), nil
				}
			}
			if err != nil || p.Addr().Zone() != "" {
				t.Fatalf("kept %q of %q: %v", c, s, err)
			}
		}
		names, _ := ParseDomains(s)
		for _, d := range names {
			if d == "" || strings.ContainsAny(d, " \t\r\n/'\"\\$`;&|#,") {
				t.Fatalf("kept the name %q of %q", d, s)
			}
		}
	})
}
