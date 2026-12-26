package generator

import (
	"encoding/json"
	"net/netip"
	"path"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func dnsNamesProfile(servers []model.DNSServer, final string, rules ...model.DNSRule) *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{{ID: "vpn", Name: "vpn", Enabled: true, Protocol: model.ProtoSOCKS,
			Engine: model.EngineSingBox, Server: "proxy.example.net", Port: 1080}},
		RoutingLists: []model.RoutingList{
			{ID: "ads", Name: "ads", Enabled: true, Outbound: model.OutboundBlock, Manual: []string{"ads.example", "203.0.113.7"},
				DomainSource: "https://example.net/d.lst", DomainCache: []string{"tracker.example"},
				CIDRSource: "https://example.net/c.lst", CIDRCache: []string{"198.51.100.0/24"}},
			{ID: "ips", Name: "ips", Enabled: true, Outbound: "vpn", Manual: []string{"203.0.113.64/26"}},
			{ID: "names", Name: "names", Enabled: true, Outbound: "vpn", Manual: []string{"plain.example"}}},
		DNS: &model.DNSSettings{Enabled: true, FakeIP: true, IndependentCache: true, Servers: servers, Final: final, Rules: rules},
	}
}

var (
	dohVPN   = model.DNSServer{Tag: "doh", Type: "https", Server: "192.0.2.53", Path: "/dns-query", Detour: "vpn", Enabled: true}
	dnsLocal = model.DNSServer{Tag: "dns_local", Type: "local", Enabled: true}
)

// sing-box lets a rule-set with prefixes in a DNS rule take every name: a blocked ad list with one address
// in it refused every question of the house, and a list sent to a resolver showed it every name.
func TestADNSRuleNamesOnlyTheNamesOfAList(t *testing.T) {
	for _, dir := range []string{"", t.TempDir()} {
		p := dnsNamesProfile([]model.DNSServer{dohVPN, dnsLocal}, "doh",
			model.DNSRule{ID: "a", RuleSets: []string{"ads"}, Server: "reject"},
			model.DNSRule{ID: "b", RuleSets: []string{"ips"}, Server: "reject"},
			model.DNSRule{ID: "c", RuleSets: []string{"names", "ads"}, GeoSite: []string{"test"}, Server: "dns_local"})
		res := gen_must(t, p, Options{MixedPort: 7890, RuleSetDir: dir, CoreVersion: checkedCore(t)})
		content := map[string]string{}
		for _, s := range res.Config["route"].(map[string]any)["rule_set"].([]map[string]any) {
			b, _ := json.Marshal(s["rules"])
			content[s["tag"].(string)] = string(b)
		}
		for _, f := range res.RuleSetFiles {
			content[f.Tag] = string(f.Content)
		}
		rules := res.Config["dns"].(map[string]any)["rules"].([]map[string]any)
		if len(rules) != 2 || rules[0]["action"] != "reject" {
			t.Fatalf("dir %q: rules %v (a list of addresses has no names to match)", dir, rules)
		}
		all := ""
		for _, r := range append(rules, rules[1]["rules"].([]map[string]any)...) {
			for _, tag := range strs(r["rule_set"]) {
				c, ok := content[tag]
				if !ok || strings.Contains(c, "ip_cidr") {
					t.Errorf("dir %q: a DNS rule names %s: defined %v, %s", dir, tag, ok, c)
				}
				all += c
			}
		}
		for _, n := range []string{"ads.example", "tracker.example", "plain.example"} {
			if !strings.Contains(all, n) {
				t.Errorf("dir %q: no DNS rule holds %s", dir, n)
			}
		}
		// The list itself still blocks its addresses.
		if !strings.Contains(content["rsm-ads"], "203.0.113.7") || dir != "" && !strings.Contains(content["rsf-ads"], "198.51.100.0/24") {
			t.Errorf("dir %q: the list lost its addresses: %v", dir, content)
		}
		feedSingBoxCheck(t, res)
	}
}

// sing-box does not start with FakeIP as the default server.
func TestAFakeIPDefaultStarts(t *testing.T) {
	fake := model.DNSServer{Tag: "fake", Type: "fakeip", Inet4Range: "198.18.0.0/15", Enabled: true}
	for _, final := range []string{"fake", ""} {
		p := dnsNamesProfile([]model.DNSServer{fake, dohVPN}, final)
		res, err := Generate(p, Options{MixedPort: 7890, TunEnabled: true, CoreVersion: checkedCore(t)})
		if err != nil {
			t.Fatal(err)
		}
		dns := res.Config["dns"].(map[string]any)
		rules := dns["rules"].([]map[string]any)
		if last := rules[len(rules)-1]; dns["final"] != "doh" || last["server"] != "fake" || !slices.Equal(strs(last["query_type"]), []string{"A", "AAAA"}) {
			t.Errorf("final %q: %v", final, dns)
		}
		res.Config["inbounds"] = res.Config["inbounds"].([]map[string]any)[:1] // check cannot set up the TUN here
		feedSingBoxCheck(t, res)
	}
}

// The core asks "local" for the tunnel's own host name, "local" is dnsmasq, dnsmasq asks the core, and the
// core asks through the tunnel: nobody in the house had DNS after a restart.
func TestATunnelsOwnNameNeedsNoTunnel(t *testing.T) {
	direct := model.DNSServer{Tag: "plain-doh", Type: "https", Server: "192.0.2.54", Enabled: true}
	for _, c := range []struct {
		name, resolver, rule string
		servers              []model.DNSServer
		serve                bool
	}{
		{"served, all detoured", "dns_local", "wayhop-direct", []model.DNSServer{dohVPN, dnsLocal}, true},
		{"served, one direct", "dns_local", "plain-doh", []model.DNSServer{dohVPN, dnsLocal, direct}, true},
		{"served, no local", "plain-doh", "plain-doh", []model.DNSServer{dohVPN, direct}, true},
		{"not served", "dns_local", "", []model.DNSServer{dohVPN, dnsLocal}, false},
		{"no local server", "wayhop-direct", "", []model.DNSServer{dohVPN}, false},
	} {
		p := dnsNamesProfile(c.servers, "doh")
		p.DNS.ServeClients = c.serve
		res := gen_must(t, p, Options{MixedPort: 7890, DNSPort: 5353, CoreVersion: checkedCore(t)})
		if got := res.Config["route"].(map[string]any)["default_domain_resolver"].(map[string]any)["server"]; got != c.resolver {
			t.Errorf("%s: default_domain_resolver %v, want %s", c.name, got, c.resolver)
		}
		dns := res.Config["dns"].(map[string]any)
		rules, _ := dns["rules"].([]map[string]any)
		if c.rule == "" && len(rules) != 0 || c.rule != "" && (len(rules) != 1 || rules[0]["server"] != c.rule || rules[0]["disable_cache"] != true || !slices.Equal(strs(rules[0]["domain"]), []string{"proxy.example.net"})) {
			t.Errorf("%s: rules %v", c.name, rules)
		}
		for _, s := range dns["servers"].([]map[string]any) {
			if s["tag"] == "wayhop-direct" && (s["detour"] != nil || s["type"] != "https" || s["server"] != "192.0.2.53" || s["path"] != "/dns-query") {
				t.Errorf("%s: %v", c.name, s)
			}
		}
		feedSingBoxCheck(t, res)
	}
	// Addresses need no resolver: nothing is added.
	p := dnsNamesProfile([]model.DNSServer{dohVPN}, "doh")
	p.Endpoints[0].Server = "203.0.113.9"
	res := gen_must(t, p, Options{MixedPort: 7890, CoreVersion: checkedCore(t)})
	if n := len(res.Config["dns"].(map[string]any)["servers"].([]map[string]any)); n != 1 {
		t.Errorf("%d servers for a tunnel dialled by address", n)
	}
}

// The operator's override is the last word: a default_domain_resolver set by hand stays, the rule still
// answers what dnsmasq sends back, and nothing names a server the override took away.
func TestATunnelsOwnNameWithAnOverride(t *testing.T) {
	gen := func(override string, servers ...model.DNSServer) (def any, dns string) {
		t.Helper()
		p := dnsNamesProfile(servers, "doh")
		p.DNS.ServeClients = true
		res := gen_must(t, p, Options{MixedPort: 7890, DNSPort: 5353, CoreOverride: override, CoreVersion: checkedCore(t)})
		feedSingBoxCheck(t, res)
		b, err := json.Marshal(res.Config["dns"])
		if err != nil {
			t.Fatal(err)
		}
		def = res.Config["route"].(map[string]any)["default_domain_resolver"]
		if m, ok := def.(map[string]any); ok {
			def = m["server"]
		}
		return def, string(b)
	}
	const rule = `"domain":["proxy.example.net"]`
	def, dns := gen(`{"route":{"default_domain_resolver":{"server":"mine"}},"prepend":{"dns.servers":[{"tag":"mine","type":"udp","server":"192.0.2.99"}]}}`, dohVPN, dnsLocal)
	if def != "mine" || !strings.Contains(dns, rule) || !strings.Contains(dns, `"tag":"wayhop-direct"`) {
		t.Errorf("by hand: default %v, %s", def, dns)
	}
	// By hand to the router's own resolver, where the profile's default would not have been it.
	def, dns = gen(`{"route":{"default_domain_resolver":"sys"},"prepend":{"dns.servers":[{"tag":"sys","type":"local"}]}}`,
		dohVPN, model.DNSServer{Tag: "plain-doh", Type: "https", Server: "192.0.2.54", Enabled: true})
	if def != "sys" || !strings.Contains(dns, rule) {
		t.Errorf("by hand to local: default %v, %s", def, dns)
	}
	def, dns = gen(`{"dns":{"servers":[{"tag":"doh","type":"https","server":"192.0.2.53"}]}}`, dohVPN)
	if def != "doh" || strings.Contains(dns, "wayhop-direct") || strings.Contains(dns, rule) {
		t.Errorf("servers replaced: default %v, %s", def, dns)
	}
}

// What the profile sends to a tunnel stays in the TUN however it is written, and what it sends out
// directly needs no place there.
func TestRoutedPrivateNetworksStayInTheTUN(t *testing.T) {
	excluded := func(t *testing.T, p *model.Profile, o Options) (map[string]any, func(string) bool) {
		t.Helper()
		o.TunEnabled, o.RouterDNS, o.MixedPort = true, true, 7890
		res, err := Generate(p, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range res.Config["inbounds"].([]map[string]any) {
			if in["type"] == "tun" {
				return in, func(a string) bool {
					return slices.ContainsFunc(strs(in["route_exclude_address"]), func(c string) bool {
						return netip.MustParsePrefix(c).Contains(netip.MustParseAddr(a))
					})
				}
			}
		}
		t.Fatal("no TUN")
		return nil, nil
	}
	fake := model.DNSServer{Tag: "fake", Type: "fakeip", Inet4Range: "172.24.0.0/14", Inet6Range: "fc00::/18", Enabled: true}
	_, out := excluded(t, dnsNamesProfile([]model.DNSServer{dohVPN, fake}, "doh"), Options{})
	for a, want := range map[string]bool{"fc00::5": false, "172.25.1.1": false, "fd00::1": true, "172.16.0.1": true} {
		if out(a) != want {
			t.Errorf("FakeIP: %s left out of the TUN = %v, want %v", a, out(a), want)
		}
	}

	p := dnsNamesProfile([]model.DNSServer{dohVPN}, "doh")
	p.RoutingLists = append(p.RoutingLists,
		model.RoutingList{ID: "office", Name: "office", Enabled: true, Outbound: "vpn", CIDRSource: "https://example.net/o.lst", CIDRCache: []string{"10.44.0.0/16"}},
		model.RoutingList{ID: "home", Name: "home", Enabled: true, Outbound: model.OutboundDirect, Manual: []string{"172.16.0.0/12"}})
	p.Rules = []model.Rule{{ID: "r", Outbound: "vpn", IPCIDR: []string{"10.30.0.0/16"}, GeoSite: []string{"a"}, GeoIP: []string{"b"}}}
	_, out = excluded(t, p, Options{RuleSetDir: path.Join(t.TempDir(), "rs")})
	for a, want := range map[string]bool{"10.44.1.1": false, "10.30.1.1": false, "10.40.1.1": true, "172.16.0.1": true} {
		if out(a) != want {
			t.Errorf("lists: %s left out of the TUN = %v, want %v", a, out(a), want)
		}
	}

	// An office reached by name: no rule says its prefix. And one behind a proxy that uses the range the
	// home uses. The router's own addresses stay out by themselves, on every core and in the same form, so
	// that a core put back by a firmware upgrade starts.
	byName := dnsNamesProfile([]model.DNSServer{dohVPN, {Tag: "office", Type: "udp", Server: "10.44.0.53", Detour: "vpn", Enabled: true}}, "doh")
	byRange := dnsNamesProfile([]model.DNSServer{dohVPN}, "doh")
	byRange.RoutingLists = append(byRange.RoutingLists, model.RoutingList{ID: "office", Name: "office", Enabled: true, Outbound: "vpn",
		Manual: []string{"192.168.0.0/16", "10.0.0.0/8", "fd00::/8"}})
	own := []netip.Addr{netip.MustParseAddr("192.168.77.1"), netip.MustParseAddr("fd12:3456::1")}
	for name, p := range map[string]*model.Profile{"by name": byName, "by range": byRange} {
		for _, core := range []string{"", "1.13.21", "1.14.3"} {
			tun, out := excluded(t, p, Options{CoreVersion: core, RouterAddrs: own})
			if tun["dns_mode"] != nil || tun["dns_address"] != nil {
				t.Errorf("%s, core %q: %v stops 1.13", name, core, tun)
			}
			for a, want := range map[string]bool{"192.168.77.1": true, "fd12:3456::1": true, "fe80::1": true, "192.168.77.2": false, "10.44.0.53": false, "fd12:3456::2": false} {
				if out(a) != want {
					t.Errorf("%s, core %q: %s left out of the TUN = %v, want %v", name, core, a, out(a), want)
				}
			}
		}
	}
	// A home range sent out directly needs nothing of the kind: it is out as a whole.
	home := dnsNamesProfile([]model.DNSServer{dohVPN}, "doh")
	home.RoutingLists = append(home.RoutingLists, model.RoutingList{ID: "home", Name: "home", Enabled: true, Outbound: model.OutboundDirect, Manual: []string{"192.168.0.0/16"}})
	home.Rules = []model.Rule{{ID: "r", Outbound: model.OutboundDirect, IPCIDR: []string{"10.0.0.0/8"}}}
	if tun, out := excluded(t, home, Options{CoreVersion: "1.14.3", RouterAddrs: own}); !out("192.168.77.2") || !out("10.1.1.1") || slices.Contains(strs(tun["route_exclude_address"]), "192.168.77.1/32") {
		t.Errorf("home range to direct: %v", tun)
	}
}
