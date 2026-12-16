package model

import "testing"

func TestValidDNSServerAddr(t *testing.T) {
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111", "[2606:4700:4700::1111]", "dns.google", "Cloudflare-DNS.com.",
		"dns_over.example", "localhost", " 9.9.9.9 "} {
		if !validDNSServerAddr(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{"not a host!!", "https://dns.google/dns-query", "8.8.8.8:53", "dns.google/dns-query", "-bad.example",
		"a..b", "", "user@dns.example"} {
		if validDNSServerAddr(s) {
			t.Errorf("%q accepted", s)
		}
	}
}
