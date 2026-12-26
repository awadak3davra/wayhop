package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

const dnsReviewDHCP = "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].domain='lan'\n"

// dnsReviewServer is an OpenWrt router whose /etc/resolv.conf names nameserver and whose dnsmasq has conf
// besides the usual section.
func dnsReviewServer(t *testing.T, nameserver, conf string) (*Server, config.Config) {
	t.Helper()
	s := opshandlers_server(t)
	s.cfg.Demo, s.cfg.RoutingMode = false, "tun"
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.allowInternalFetch = true
	s.dnsRunnerOf = func(name string, args ...string) (string, error) {
		if name == "uci" && strings.Contains(strings.Join(args, " "), "show dhcp") {
			return dnsReviewDHCP + conf, nil
		}
		return "", os.ErrNotExist
	}
	dir := t.TempDir()
	oldResolv, oldConf := lookupResolvConf, lookupDnsmasqConf
	t.Cleanup(func() { s.stopBackground(); lookupResolvConf, lookupDnsmasqConf = oldResolv, oldConf })
	lookupResolvConf, lookupDnsmasqConf = filepath.Join(dir, "resolv.conf"), []string{filepath.Join(dir, "dnsmasq.conf*")}
	if err := os.WriteFile(lookupResolvConf, []byte("search lan\nnameserver "+nameserver+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "dnsmasq.conf.a"), []byte("domain=lan\nserver=/split.example/192.0.2.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, s.config()
}

func dnsForwardLines(noresolv bool, more string) string {
	out := "dhcp.@dnsmasq[0].server='127.0.0.1#" + strconv.Itoa(config.Default().Ports.DNS) + "'" + more + "\n"
	if noresolv {
		out += "dhcp.@dnsmasq[0].noresolv='1'\n"
	}
	return out
}

func foundItems(t *testing.T, fs []PlanFinding, id string) string {
	t.Helper()
	var items []string
	for _, f := range fs {
		if _, title, detail, remedy := findingTemplate(f); title == "" || detail == "" || remedy == "" {
			t.Errorf("%s has no words", f.ID)
		}
		if f.ID == id {
			items = append(items, f.Item)
		}
	}
	return strings.Join(items, "; ")
}

var (
	reviewDoH   = model.DNSServer{Tag: "secure", Type: "https", Server: "192.0.2.53", Enabled: true}
	reviewLocal = model.DNSServer{Tag: "router", Type: "local", Enabled: true}
)

// A list the core downloads is read once for the Review, and only one with a rule of addresses alone is
// named: a rule-set whose single rule has names and addresses (itdoginfo's service lists) is asked for
// its names only (proven on sing-box 1.13.13 and 1.14.3).
func TestDNSReview_DownloadedList(t *testing.T) {
	var hits atomic.Int32 // the lists are read several at a time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/split.json" {
			_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain_suffix":["in.example"]},{"ip_cidr":["203.0.113.0/24"]}]}`))
			return
		}
		http.ServeFile(w, r, filepath.Join("../srs/testdata", filepath.Base(r.URL.Path)))
	}))
	defer srv.Close()
	s, cfg := dnsReviewServer(t, "127.0.0.1", "")
	s.cfg.RuleSetDetour = ""
	names := []string{"discord-voice-ip-list.srs", "discord-voice-ip-list.json", "split.json", "twitter.srs", "twitter.json", "geosite-netflix.srs", "telegram-voice-chats.srs", "geosite-netflix.json", "missing.srs"}
	dns := &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{reviewDoH}}
	for i, n := range names {
		id := "l" + strconv.Itoa(i)
		if err := s.store.UpsertRoutingList(model.RoutingList{ID: id, Name: n, Source: srv.URL + "/" + n, Outbound: "direct", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		server := "reject"
		if i%2 == 1 {
			server = "secure"
		}
		dns.Rules = append(dns.Rules, model.DNSRule{ID: "r" + id, RuleSets: []string{id}, Server: server})
	}
	if err := s.store.SetDNS(dns); err != nil {
		t.Fatal(err)
	}
	prof := s.store.Profile()
	const id = "dns.rule.takes_every_name"
	if got := foundItems(t, s.dnsReviewFindings(cfg, &prof, true), id); got != "" || hits.Load() != 0 {
		t.Fatalf("before a Review read them: %q, %d downloads (an Apply must make none)", got, hits.Load())
	}
	rec := httptest.NewRecorder()
	s.handleApplyPlan(rec, httptest.NewRequest("GET", "/api/apply/plan", nil))
	if !strings.Contains(rec.Body.String(), "DNS_RULE_TAKES_EVERY_NAME") {
		t.Fatalf("the Review does not name them: %s", rec.Body.String()[:min(rec.Body.Len(), 1500)])
	}
	if got := foundItems(t, s.dnsReviewFindings(cfg, &prof, true), id); got != "discord-voice-ip-list.srs; discord-voice-ip-list.json; split.json" {
		t.Fatalf("named: %q", got)
	}
	if int(hits.Load()) != len(names) {
		t.Fatalf("%d downloads for %d lists", hits.Load(), len(names))
	}
	s.learnDNSLists(t.Context())
	if int(hits.Load()) != len(names) {
		t.Fatal("a list that was read, or failed a moment ago, was downloaded again")
	}
	// Another source has not been read; a rule switched off, or a plan without a core, asks nothing.
	moved := prof
	moved.RoutingLists = append([]model.RoutingList(nil), prof.RoutingLists...)
	moved.RoutingLists[0].Source = srv.URL + "/other.srs"
	off := *prof.DNS
	off.Rules = append([]model.DNSRule(nil), prof.DNS.Rules...)
	off.Rules[1].Disabled, off.Rules[2].GeoSite = true, []string{"netflix"}
	moved.DNS = &off
	if got := foundItems(t, s.dnsReviewFindings(cfg, &moved, true), id); got != "" {
		t.Fatalf("silent cases: %q", got)
	}
	if got := foundItems(t, s.dnsReviewFindings(cfg, &prof, false), id); got != "" {
		t.Fatalf("without a core: %q", got)
	}
}

func TestDNSReview_LocalLoop(t *testing.T) {
	wired := dnsForwardLines(true, "")
	rule := func(r model.DNSRule) *model.DNSSettings {
		r.ID, r.Server = "r", "router"
		return &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{reviewDoH, reviewLocal}, Rules: []model.DNSRule{r}, Final: "secure"}
	}
	corp := rule(model.DNSRule{DomainSuffix: []string{"corp.example"}})
	notServed, def := *corp, *corp
	notServed.ServeClients = false
	def.Rules, def.Final = nil, "router"
	for _, c := range []struct {
		name, nameserver, conf string
		dns                    *model.DNSSettings
		want                   string
	}{
		{"a name of the internet", "127.0.0.1", wired, corp, "corp.example"},
		{"a list of names", "127.0.0.1", wired, rule(model.DNSRule{RuleSets: []string{"work"}}), "Work"},
		{"the default server", "127.0.0.1", wired, &def, "router"},
		{"the router's own names", "127.0.0.1", wired, rule(model.DNSRule{DomainSuffix: []string{".lan", "a.split.example"}}), ""},
		{"reverse lookups", "127.0.0.1", wired, rule(model.DNSRule{QueryType: []string{"PTR"}}), ""},
		{"dnsmasq keeps the provider's resolvers", "127.0.0.1", dnsForwardLines(false, " '192.0.2.1'"), corp, ""},
		{"dnsmasq does not ask WayHop", "127.0.0.1", "dhcp.@dnsmasq[0].server='192.0.2.1'\ndhcp.@dnsmasq[0].noresolv='1'\n", corp, ""},
		{"the router asks elsewhere itself", "192.0.2.1", wired, corp, ""},
		{"devices are not answered", "127.0.0.1", wired, &notServed, ""},
	} {
		s, cfg := dnsReviewServer(t, c.nameserver, c.conf)
		prof := &model.Profile{DNS: c.dns, RoutingLists: []model.RoutingList{{ID: "work", Name: "Work", Enabled: true, Outbound: "direct", Manual: []string{"203.0.113.7", "work.example"}}}}
		if got := foundItems(t, s.dnsReviewFindings(cfg, prof, true), "dns.rule.local_loop"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDNSReview_Rebind(t *testing.T) {
	wired := dnsForwardLines(true, "")
	office := model.DNSServer{Tag: "office", Type: "udp", Server: "10.77.0.53", Detour: "wg", Enabled: true}
	for _, c := range []struct {
		name, conf, server string
		want               string
	}{
		{"an office domain", wired, "office", "corp.example"},
		{"allowed", wired + "dhcp.@dnsmasq[0].rebind_domain='/corp.example/'\n", "office", ""},
		{"a parent allowed", wired + "dhcp.@dnsmasq[0].rebind_domain='x.example' 'example'\n", "office", ""},
		{"protection off", wired + "dhcp.@dnsmasq[0].rebind_protection='0'\n", "office", ""},
		{"not forwarded to WayHop", "", "office", ""},
		{"a public resolver", wired, "secure", ""},
	} {
		s, cfg := dnsReviewServer(t, "127.0.0.1", c.conf)
		prof := &model.Profile{DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{reviewDoH, office},
			Rules: []model.DNSRule{{ID: "r", DomainSuffix: []string{"corp.example", "host.lan"}, Server: c.server}}}}
		if got := foundItems(t, s.dnsReviewFindings(cfg, prof, true), "dns.rule.rebind"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDNSReview_ResolverLoop(t *testing.T) {
	s, cfg := dnsReviewServer(t, "127.0.0.1", dnsForwardLines(true, ""))
	p := owDNSProfile(model.DNSServer{Tag: "vpn", Type: "https", Server: "192.0.2.53", Detour: "awg-a", Enabled: true})
	node := &p
	node.Endpoints[0] = model.Endpoint{ID: "awg-a", Name: "Node", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: "vpn.example.com", Port: 443, Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"}}
	if got := foundItems(t, s.dnsReviewFindings(cfg, node, true), "dns.resolver_loop"); got != "" {
		t.Errorf("generated: %q", got)
	}
	cfg.CoreOverride = `{"route":{"default_domain_resolver":"vpn"}}`
	if got := foundItems(t, s.dnsReviewFindings(cfg, node, true), "dns.resolver_loop"); got != "vpn (Node)" {
		t.Errorf("by hand: %q", got)
	}
}

func TestDNSReview_UpstreamInKillSwitchedList(t *testing.T) {
	s, cfg := dnsReviewServer(t, "127.0.0.1", "dhcp.@dnsmasq[0].noresolv='1'\ndhcp.@dnsmasq[0].server='192.0.2.1' '198.51.100.1#53' '203.0.113.1@wan' '127.0.0.1#5353'\n")
	list := model.RoutingList{ID: "l", Name: "Held", Enabled: true, Outbound: "held", Manual: []string{"192.0.2.0/24", "203.0.113.0/24", "127.0.0.0/8"}, CIDRCache: []string{"198.51.100.1"}}
	prof := func(kill bool, scope string) *model.Profile {
		rl := list
		rl.ScopeMode = scope
		return &model.Profile{Endpoints: []model.Endpoint{{ID: "wg", Enabled: true, Engine: model.EngineAmneziaWG}},
			Groups: []model.Group{{ID: "held", Members: []string{"wg"}, KillSwitch: kill}}, RoutingLists: []model.RoutingList{rl}}
	}
	const id = "dns.upstream_in_kill_switch"
	if got := foundItems(t, s.upstreamHeldFindings(cfg, prof(true, "")), id); got != "192.0.2.1 (Held); 198.51.100.1 (Held)" {
		t.Errorf("held: %q", got)
	}
	if got := foundItems(t, s.upstreamHeldFindings(cfg, prof(false, "")), id); got != "" {
		t.Errorf("no kill switch: %q", got)
	}
	if got := foundItems(t, s.upstreamHeldFindings(cfg, prof(true, "only")), id); got != "" {
		t.Errorf("a list for some devices: %q", got)
	}
}

// The defaults WayHop itself writes have none of these findings, wired into dnsmasq or not.
func TestDNSReview_DefaultsAreSilent(t *testing.T) {
	for _, conf := range []string{"", dnsForwardLines(true, "")} {
		s, cfg := dnsReviewServer(t, "127.0.0.1", conf)
		p := owDNSProfile()
		p.Endpoints[0].Server = "vpn.example.com"
		p.DNS = secureDNSTemplate(&p)
		p.DNS.ServeClients = true
		for _, core := range []bool{true, false} {
			if fs := append(s.dnsReviewFindings(cfg, &p, core), s.upstreamHeldFindings(cfg, &p)...); len(fs) != 0 {
				t.Errorf("core %v: %+v", core, fs)
			}
		}
	}
}
