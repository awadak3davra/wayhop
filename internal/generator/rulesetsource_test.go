package generator

import (
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// TestSingboxConsumableSource locks which remote sources sing-box can actually load. Getting this
// wrong is catastrophic rather than cosmetic: a non-loadable rule-set aborts the ENTIRE core at
// startup ("unknown version: NN" when ASCII is read as a binary header), so the daemon never runs.
func TestSingboxConsumableSource(t *testing.T) {
	cases := []struct {
		name, src, format string
		want              bool
	}{
		{"compiled srs", "https://example.test/list.srs", "", true},
		{"rule-set json", "https://example.test/list.json", "", true},
		{"srs with query", "https://example.test/list.srs?v=2", "", true},
		// The extension is read as the model and the panel read it (model.RuleSetURLKind), whatever
		// its case: read here case-sensitively, a list both of them call a rule set was left out of
		// the core with no word said, and matched nothing.
		{"upper-case srs", "https://example.test/LIST.SRS", "", true},
		{"mixed-case json with query", "https://example.test/list.Json?token=x", "", true},
		{"upper-case text list", "https://example.test/domains.TXT", "", false},
		// Real-world plain-text lists that MUST be skipped (these bricked a live router).
		{"v2fly text list, no extension", "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic", "", false},
		{"itdoginfo .lst", "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Categories/news.lst", "", false},
		{"plain .txt", "https://example.test/domains.txt", "", false},
		{"bare path", "https://example.test/Categories/geoblock", "", false},
		// An explicit Format is the user overriding the guess — trust it either way.
		{"explicit binary wins", "https://example.test/whatever", "binary", true},
		{"explicit source wins", "https://example.test/whatever", "source", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rl := &model.RoutingList{Source: c.src, Format: c.format}
			if got := singboxConsumableSource(rl); got != c.want {
				t.Errorf("singboxConsumableSource(%q, format=%q) = %v, want %v", c.src, c.format, got, c.want)
			}
		})
	}
}

// TestRoutingFrom_SkipsUnloadableSource: a text-list source produces NO remote rule_set (so the core
// still starts), while a .srs source in the same profile is still emitted.
func TestRoutingFrom_SkipsUnloadableSource(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "vps", Name: "vps", Engine: model.EngineSingBox,
			Protocol: model.ProtoTrojan, Server: "203.0.113.9", Port: 443, Enabled: true,
			Params: map[string]any{"password": "x"}}},
		RoutingLists: []model.RoutingList{
			{ID: "textlist", Name: "text", Enabled: true, Outbound: "vps",
				Source: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/anthropic"},
			{ID: "srslist", Name: "srs", Enabled: true, Outbound: "vps",
				Source: "https://example.test/good.srs"},
		},
	}
	sets, _ := routingFrom(p, false, "")

	var haveText, haveSRS bool
	for _, s := range sets {
		switch s["tag"] {
		case "rs-textlist":
			haveText = true
		case "rs-srslist":
			haveSRS = true
		}
	}
	if haveText {
		t.Error("a plain-text list source must NOT become a sing-box rule_set (it aborts the whole core)")
	}
	if !haveSRS {
		t.Error("a .srs source must still be emitted")
	}
}

// A text-list source WITH manual entries still contributes its manual inline set — skipping the
// remote set must not silently drop the whole list.
func TestRoutingFrom_TextSourceKeepsManualEntries(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "vps", Name: "vps", Engine: model.EngineSingBox,
			Protocol: model.ProtoTrojan, Server: "203.0.113.9", Port: 443, Enabled: true,
			Params: map[string]any{"password": "x"}}},
		RoutingLists: []model.RoutingList{{
			ID: "mixed", Name: "mixed", Enabled: true, Outbound: "vps",
			Source: "https://example.test/list.lst",
			Manual: []string{"example.com"},
		}},
	}
	sets, rules := routingFrom(p, false, "")
	var haveManual bool
	for _, s := range sets {
		if s["tag"] == "rsm-mixed" {
			haveManual = true
		}
		if s["tag"] == "rs-mixed" {
			t.Error("text source must be skipped")
		}
	}
	if !haveManual {
		t.Error("manual entries must still produce an inline rule_set")
	}
	if len(rules) == 0 {
		t.Error("the list should still route via its manual entries")
	}
}

// A typed entry with a "/" that is not an IP prefix is no name either (no name holds one). It
// was emitted as a domain suffix; it is left out, as the kernel plane leaves it out.
func TestSplitDomainsIPsLeavesOutASlashEntryThatIsNoPrefix(t *testing.T) {
	domains, ips := splitDomainsIPs([]string{"example.com", "10.0.0.0/99", "192.0.2.0/24", "example.org/path", "192.0.2.7"})
	if len(domains) != 1 || domains[0] != "example.com" {
		t.Errorf("domains = %v, want only example.com", domains)
	}
	if len(ips) != 2 || ips[0] != "192.0.2.0/24" || ips[1] != "192.0.2.7/32" {
		t.Errorf("ips = %v, want the prefix and the address", ips)
	}
	// A dot in front is the subdomains alone to the core; to a list, as in the kernel plane, it is the site
	// with them. A lone dot is dropped: an empty suffix matches every name.
	if domains, _ = splitDomainsIPs([]string{".example.com", "."}); len(domains) != 1 || domains[0] != "example.com" {
		t.Errorf("domains = %q, want example.com", domains)
	}
	p := &model.Profile{RoutingLists: []model.RoutingList{{ID: "r", Enabled: true, Outbound: "direct", Manual: []string{"10.0.0.0/99"}}}}
	if sets, rules := routingFrom(p, false, ""); len(sets) != 0 || len(rules) != 0 {
		t.Errorf("a list of one unreadable entry gave sets=%v rules=%v, want none", sets, rules)
	}
}

// sing-box compares a rule's name with the lower-case xn-- form a query and a TLS hello carry, letter by
// letter: "Example.com" as a phone types it, or "пример.рф", matched nothing and the site went past the VPN.
func TestNamesReachTheCoreAsDNSCarriesThem(t *testing.T) {
	d, ips := splitDomainsIPs([]string{"Example.com", "example.org.", ".Dot.example", "*.Star.example", "Пример.рф", "::ffff:192.0.2.1", "10.0.0.0/08"})
	if got, want := strings.Join(d, " "), "example.com example.org dot.example star.example xn--e1afmkfd.xn--p1ai"; got != want {
		t.Errorf("a list's names: %s, want %s", got, want)
	}
	if got := strings.Join(ips, " "); got != "192.0.2.1/32" { // the core refuses its whole config over "/08"
		t.Errorf("a list's addresses: %s", got)
	}
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "v", Name: "v", Engine: model.EngineSingBox, Protocol: "trojan", Enabled: true, Server: "203.0.113.9", Port: 443, Params: map[string]any{"password": "x"}}},
		Rules:     []model.Rule{{ID: "r", Domain: []string{"Кино.рф"}, DomainSuffix: []string{".Example.NET."}, Outbound: "v"}},
		DNS: &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{{Tag: "d", Type: "udp", Server: "192.0.2.53", Enabled: true}}, Final: "d",
			Rules: []model.DNSRule{{ID: "q", Domain: []string{"Кино.рф"}, DomainSuffix: []string{".Example.NET."}, Server: "d"}}},
	}
	r, err := Generate(p, Options{MixedPort: 2080, CoreVersion: "1.13.13"})
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"route", "dns"} {
		b, _ := json.Marshal(r.Config[part])
		for _, want := range []string{`"domain":["xn--h1adke.xn--p1ai"]`, `"domain_suffix":[".example.net"]`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s has no %s: %s", part, want, b)
			}
		}
	}
}

// One value the core cannot read and it refuses its whole config; one it reads otherwise matches nothing.
func TestOddRuleAndDNSValuesReachTheCoreInItsOwnForm(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "v", Name: "v", Engine: model.EngineSingBox, Protocol: "trojan", Enabled: true, Server: "203.0.113.9", Port: 443, Params: map[string]any{"password": "x"}}},
		Rules: []model.Rule{{ID: "r", IPCIDR: []string{" 192.0.2.1 ", "::ffff:198.51.100.0/120", "::ffff:0.0.0.0/96", "2001:db8::/32"}, SourceIPCIDR: []string{"::ffff:192.0.2.7"},
			GeoSite: []string{"Google", "geosite:youtube", "geosite-google.srs", "geosite"}, GeoIP: []string{"GeoIP:RU"}, Outbound: "v"}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "v", Source: "https://lists.example/a.srs", RefreshHours: 1 << 40, ScopeMode: "only", ScopeGroups: []string{"d"}}},
		DeviceGroups: []model.DeviceGroup{{ID: "d", Name: "d", Members: []model.DeviceMember{{IP: "::ffff:192.0.2.9"}}}},
		DNS: &model.DNSSettings{Enabled: true, Final: "d", Servers: []model.DNSServer{{Tag: "d", Type: "https", Server: " [2001:db8::53] ", Path: "/a%", SNI: "Пример.рф", Enabled: true}},
			Rules: []model.DNSRule{{ID: "q", Domain: []string{"a.example"}, QueryType: []string{"28", "HTTPS", " "}, Server: "d"}}},
	}
	r, err := Generate(p, Options{MixedPort: 2080, CoreVersion: "1.13.13"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.Config)
	for _, want := range []string{`"ip_cidr":["192.0.2.1","198.51.100.0/24","0.0.0.0/0","2001:db8::/32"]`, `"source_ip_cidr":["192.0.2.7"]`, `"source_ip_cidr":["192.0.2.9"]`,
		`/geosite-google.srs"`, `/geosite-youtube.srs"`, `/geosite-geosite.srs"`, `/geoip-ru.srs"`, `"update_interval":"8760h"`,
		`"query_type":[28,"HTTPS"]`, `"server":"2001:db8::53"`, `"path":"/a%25"`, `"server_name":"xn--e1afmkfd.xn--p1ai"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if strings.Count(string(b), `/geosite-google.srs"`) != 1 || strings.Contains(string(b), ".srs.srs") {
		t.Error("one category written two ways is downloaded twice")
	}
	for in, want := range map[string]string{"geosite:": "geosite:", "GeoIP-DE": "de", "geositely": "geositely", " Google.SRS ": "google"} {
		if got := geoName(in); got != want {
			t.Errorf("geoName(%q) = %q, want %q", in, got, want)
		}
	}
}
