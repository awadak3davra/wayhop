package generator

import (
	"slices"
	"testing"

	"wayhop/internal/model"
)

// The operator's own answer to the bootstrap loop stands: a name a rule of theirs, or their default, already asks
// a server without a tunnel is not sent to a direct copy of the tunnelled one, which the provider may block.
func TestATunnelsNameStaysWithADirectServerOfTheProfile(t *testing.T) {
	plain := model.DNSServer{Tag: "plain", Type: "udp", Server: "192.0.2.77", Enabled: true}
	byName := model.DNSServer{Tag: "by-name", Type: "https", Server: "dns.example", DomainResolver: "doh", Enabled: true}
	open := model.DNSServer{Tag: "open", Type: "https", Server: "192.0.2.54", Enabled: true}
	first := open
	first.Tag, first.Server = "first", "192.0.2.55"
	booted := byName
	booted.Tag, booted.DomainResolver = "booted", "plain"
	rule := func(server string, r model.DNSRule) model.DNSRule {
		r.ID, r.Server = "own", server
		return r
	}
	own := model.DNSRule{Domain: []string{"proxy.example.net"}}
	remote := model.RoutingList{ID: "remote", Name: "remote", Enabled: true, Outbound: "vpn", Source: "https://example.net/a.srs"}
	for _, c := range []struct {
		name, final, want string
		servers           []model.DNSServer
		rules             []model.DNSRule
	}{
		{"the default is direct", "open", "", []model.DNSServer{dnsLocal, first, open, dohVPN}, nil},
		{"a rule for the name", "doh", "", []model.DNSServer{dnsLocal, plain, dohVPN}, []model.DNSRule{rule("plain", own)}},
		{"a rule for its zone", "doh", "", []model.DNSServer{dnsLocal, plain, dohVPN}, []model.DNSRule{rule("plain", model.DNSRule{DomainSuffix: []string{"example.net"}})}},
		{"a rule for IPv4 only", "doh", "wayhop-direct", []model.DNSServer{dnsLocal, plain, dohVPN}, []model.DNSRule{rule("plain", model.DNSRule{Domain: own.Domain, QueryType: []string{"A"}})}},
		{"a rule to the router's resolver", "open", "open", []model.DNSServer{dnsLocal, plain, open, dohVPN}, []model.DNSRule{rule("dns_local", own)}},
		{"a rule to the tunnel", "open", "open", []model.DNSServer{dnsLocal, plain, open, dohVPN}, []model.DNSRule{rule("doh", own)}},
		{"a list nobody here can read, to the tunnel", "open", "open", []model.DNSServer{dnsLocal, plain, open, dohVPN}, []model.DNSRule{rule("doh", model.DNSRule{RuleSets: []string{"remote"}})}},
		{"a rule for other names", "doh", "wayhop-direct", []model.DNSServer{dnsLocal, plain, dohVPN}, []model.DNSRule{rule("plain", model.DNSRule{Domain: []string{"other.example"}})}},
		{"the only direct one is itself looked up here", "doh", "wayhop-direct", []model.DNSServer{dnsLocal, byName, dohVPN}, nil},
		{"a direct one with a direct resolver", "doh", "booted", []model.DNSServer{dnsLocal, plain, booted, dohVPN}, nil},
	} {
		p := dnsNamesProfile(c.servers, c.final, c.rules...)
		p.RoutingLists = append(p.RoutingLists, remote)
		p.DNS.ServeClients = true
		res := gen_must(t, p, Options{MixedPort: 7890, DNSPort: 5353, CoreVersion: checkedCore(t)})
		got := ""
		rules, _ := res.Config["dns"].(map[string]any)["rules"].([]map[string]any)
		if len(rules) > 0 && rules[0]["disable_cache"] == true && slices.Equal(strs(rules[0]["domain"]), own.Domain) {
			got, _ = rules[0]["server"].(string)
		}
		if got != c.want {
			t.Errorf("%s: the tunnel's name goes to %q, want %q (rules %v)", c.name, got, c.want, rules)
		}
		feedSingBoxCheck(t, res)
	}
}
