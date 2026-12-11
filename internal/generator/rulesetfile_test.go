package generator

import (
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// Options.RuleSetDir: a list's downloaded feed goes to a local rule-set file the core reloads by
// itself, so a feed update leaves the config untouched and needs no core restart.

func rsfConfig(t *testing.T, res *Result) []byte {
	t.Helper()
	b, err := json.MarshalIndent(res.Config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func rsfFile(res *Result, tag string) *RuleSetFile {
	for i := range res.RuleSetFiles {
		if res.RuleSetFiles[i].Tag == tag {
			return &res.RuleSetFiles[i]
		}
	}
	return nil
}

// The feed part goes to the file, the typed entries stay inline, and the list's route rule names both.
func TestRuleSetDirSplitsTheFeedOut(t *testing.T) {
	dir := t.TempDir()
	p := hybridProfile()
	lists := feedLists("p-vless")
	lists[0].Manual = []string{"typed.example", "203.0.113.7"}
	p.RoutingLists = append(p.RoutingLists, lists...)
	res := gen_must(t, p, Options{MixedPort: 7890, RuleSetDir: dir}) // no TUN: CI's check cannot init auto_redirect

	inline := feedSet(res, "rsm-feed-dom")
	if !feedSetHas(inline, "domain_suffix", "typed.example") || !feedSetHas(inline, "ip_cidr", "203.0.113.7/32") {
		t.Fatalf("typed entries left the inline set: %v", inline)
	}
	if feedSetHas(inline, "domain_suffix", "example.org") {
		t.Fatalf("downloaded names stayed inline: %v", inline)
	}
	local := feedSet(res, "rsf-feed-dom")
	if local == nil || local["type"] != "local" || local["format"] != "source" ||
		local["path"] != path.Join(dir, "rsf-feed-dom.json") {
		t.Fatalf("the feed's local set: %v", local)
	}
	if feedSet(res, "rsm-feed-cidr") != nil {
		t.Error("a feed-only list still got an inline set")
	}
	file := rsfFile(res, "rsf-feed-dom")
	if file == nil || file.Path != local["path"] {
		t.Fatalf("no file for rsf-feed-dom: %+v", res.RuleSetFiles)
	}
	var body struct {
		Version int              `json:"version"`
		Rules   []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(file.Content, &body); err != nil || body.Version != 3 || len(body.Rules) != 1 {
		t.Fatalf("file content %s: %v", file.Content, err)
	}
	if cidr := rsfFile(res, "rsf-feed-cidr"); cidr == nil || !bytes.Contains(cidr.Content, []byte(`"ip_cidr":["198.51.100.0/24"]`)) {
		t.Fatalf("the IP feed's file: %+v", cidr)
	}
	for _, want := range [][]string{{"rsm-feed-dom", "rsf-feed-dom"}, {"rsf-feed-cidr"}} {
		found := false
		for _, r := range gen_routeRules(res) {
			if sets, _ := r["rule_set"].([]string); slices.Equal(sets, want) && r["outbound"] == "p-vless" {
				found = true
			}
		}
		if !found {
			t.Errorf("no route rule names %v together", want)
		}
	}
	feedSingBoxCheck(t, res)
}

// A feed update changes the file only: the config is byte-identical, so the record's Core.Config is.
func TestRuleSetDirFeedUpdateLeavesTheConfig(t *testing.T) {
	dir := t.TempDir()
	build := func(names []string) *Result {
		p := hybridProfile()
		lists := feedLists("p-vless")
		lists[0].DomainCache = names
		p.RoutingLists = append(p.RoutingLists, lists...)
		p.DNS = &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{{Tag: "local", Type: "local", Enabled: true}},
			Rules: []model.DNSRule{{ID: "d", RuleSets: []string{"feed-dom"}, Server: "local"}}, Final: "local"}
		return gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true, RuleSetDir: dir})
	}
	a, b := build([]string{"example.org"}), build([]string{"example.org", "example.net", "example.com"})
	if !bytes.Equal(rsfConfig(t, a), rsfConfig(t, b)) {
		t.Fatal("a feed-only change changed the config")
	}
	if bytes.Equal(rsfFile(a, "rsf-feed-dom").Content, rsfFile(b, "rsf-feed-dom").Content) {
		t.Fatal("the file did not change with the feed")
	}
}

// Without downloaded content the option changes nothing: the config is byte-identical to one generated
// without it, and no file is named.
func TestRuleSetDirWithoutFeedsIsByteIdentical(t *testing.T) {
	for name, p := range map[string]*model.Profile{"all protocols": allProtocolProfile(), "hybrid": hybridProfile()} {
		base := gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true})
		with := gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true, RuleSetDir: t.TempDir()})
		if !bytes.Equal(rsfConfig(t, base), rsfConfig(t, with)) || len(with.RuleSetFiles) != 0 {
			t.Errorf("%s: the option changed a profile without feeds", name)
		}
	}
	// A feed list generated without the option is exactly as before: one inline set.
	p := hybridProfile()
	p.RoutingLists = append(p.RoutingLists, feedLists("p-vless")...)
	res := gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true})
	if len(res.RuleSetFiles) != 0 || feedSet(res, "rsf-feed-dom") != nil || !feedSetHas(feedSet(res, "rsm-feed-dom"), "domain_suffix", "example.org") {
		t.Error("without the option the feed must stay inline")
	}
}

// DNS rules name every set the list emits (list tags OR'd in one field), and keep a geosite ANDed.
func TestRuleSetDirDNSReferences(t *testing.T) {
	dir := t.TempDir()
	p := hybridProfile()
	lists := feedLists("p-vless")
	lists[0].Manual = []string{"typed.example"}
	p.RoutingLists = append(p.RoutingLists, lists...)
	p.DNS = &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{{Tag: "local", Type: "local", Enabled: true}},
		Rules: []model.DNSRule{
			{ID: "plain", RuleSets: []string{"feed-dom", "feed-cidr"}, Server: "local"},
			{ID: "geo", RuleSets: []string{"feed-dom"}, GeoSite: []string{"category-ads"}, Server: "local"},
		}, Final: "local"}
	res := gen_must(t, p, Options{MixedPort: 7890, RuleSetDir: dir})
	rules, _ := res.Config["dns"].(map[string]any)["rules"].([]map[string]any)
	var plain, logical map[string]any
	for _, r := range rules {
		if r["type"] == "logical" {
			logical = r
		} else if _, ok := r["rule_set"]; ok {
			plain = r
		}
	}
	if got, _ := plain["rule_set"].([]string); !slices.Equal(got, []string{"rsm-feed-dom", "rsf-feed-dom", "rsf-feed-cidr"}) {
		t.Errorf("plain DNS rule names %v", got)
	}
	sub, _ := logical["rules"].([]map[string]any)
	if len(sub) != 2 || !slices.Equal(sub[0]["rule_set"].([]string), []string{"rsm-feed-dom", "rsf-feed-dom"}) ||
		!strings.HasPrefix(sub[1]["rule_set"].([]string)[0], "geosite-") {
		t.Errorf("list tags and geosite must stay ANDed in separate fields: %v", logical)
	}
	// Every tag a DNS rule names exists among the route's sets.
	have := map[string]bool{}
	for _, s := range res.Config["route"].(map[string]any)["rule_set"].([]map[string]any) {
		have[s["tag"].(string)] = true
	}
	for _, tag := range []string{"rsm-feed-dom", "rsf-feed-dom", "rsf-feed-cidr"} {
		if !have[tag] {
			t.Errorf("DNS names %s, which the route does not define", tag)
		}
	}
	feedSingBoxCheck(t, res)
}

// The hybrid split stays as it was: a fetched IP feed at a kernel egress is the kernel's, so the file
// holds only the list's downloaded names, and a pure IP feed there emits nothing at all.
func TestRuleSetDirKeepsTheHybridSplit(t *testing.T) {
	dir := t.TempDir()
	p := hybridProfile()
	p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "mixed", Name: "M", Enabled: true, Outbound: "k-ext",
		Manual: []string{"typed.example"}, DomainSource: "https://example.net/d.lst", DomainCache: []string{"example.org"},
		CIDRSource: "https://example.net/c.lst", CIDRCache: []string{"198.51.100.0/24"}})
	p.RoutingLists = append(p.RoutingLists, feedLists("k-ext")[1])
	v4, v6 := hybridExclude(t, p)
	res := gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true, Hybrid: true, KernelExcludeV4: v4, KernelExcludeV6: v6, RuleSetDir: dir})
	file := rsfFile(res, "rsf-mixed")
	if file == nil || !bytes.Contains(file.Content, []byte("example.org")) || bytes.Contains(file.Content, []byte("198.51.100.0")) {
		t.Fatalf("hybrid file for the mixed list: %+v", file)
	}
	if feedSet(res, "rsf-feed-cidr") != nil || feedSet(res, "rsm-feed-cidr") != nil {
		t.Error("a pure IP feed at a kernel egress reached the core")
	}
}

// File names stay inside the directory whatever a list id holds.
func TestRuleSetFileNameIsSafe(t *testing.T) {
	if got := ruleSetFileName("ru-outside"); got != "rsf-ru-outside.json" {
		t.Errorf("plain id: %q", got)
	}
	a, b := ruleSetFileName("../x"), ruleSetFileName("__x")
	if strings.ContainsAny(a, "/\\") || !strings.HasPrefix(a, "rsf-") || !strings.HasSuffix(a, ".json") || a == b {
		t.Errorf("unsafe id: %q vs %q", a, b)
	}
}
