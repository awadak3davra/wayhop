package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func listDNSProfile() *Profile {
	return &Profile{
		Endpoints: []Endpoint{
			{ID: "nl", Engine: EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true},
			{ID: "de", Engine: EngineExternal, Params: map[string]any{"interface": "awg1"}, Enabled: true},
			{ID: "ssh", Engine: EngineSingBox, Protocol: ProtoSSH, Server: "203.0.113.9", Port: 22, Params: map[string]any{"user": "u", "password": "dummy"}, Enabled: true},
		},
		Groups: []Group{{ID: "grp", Type: GroupURLTest, Members: []string{"nl", "de"}}},
		RoutingLists: []RoutingList{
			{ID: "video", Manual: []string{"video.example"}, Outbound: "grp", Enabled: true, OwnDNS: true},
			{ID: "work", Manual: []string{"work.example"}, Outbound: "de", Enabled: true},
			{ID: "chat", Manual: []string{"chat.example"}, Outbound: "nl", Enabled: true, OwnDNS: true},
		},
		DNS: &DNSSettings{
			Enabled: true, ServeClients: true, Final: "doh",
			Servers: []DNSServer{
				{Tag: "plain", Type: "udp", Server: "198.51.100.53", Enabled: true},
				{Tag: "doh", Type: "https", Server: "dns.example.com", DomainResolver: "plain", Enabled: true},
				{Tag: "home", Type: "local", Enabled: true},
			},
			Rules: []DNSRule{{ID: "mine", DomainSuffix: []string{"lan.example"}, Server: "home"}},
		},
	}
}

func TestWithListDNS(t *testing.T) {
	p := listDNSProfile()
	before, _ := json.Marshal(p)
	q := p.WithListDNS()
	if after, _ := json.Marshal(p); string(after) != string(before) || p.DNS.ListDNS() != nil {
		t.Fatal("the stored profile was changed")
	}
	if err := q.Validate(); err != nil {
		t.Fatalf("the derived settings are not valid: %v", err)
	}
	want := []ListDNS{{"video", "list-dns:video", "doh"}, {"chat", "list-dns:chat", "doh"}}
	if got := q.DNS.ListDNS(); !reflect.DeepEqual(got, want) {
		t.Fatalf("derived = %+v, want %+v", got, want)
	}
	// The user's rules first, then one per ticked list in the order of the lists; the default stays.
	var rules []string
	for _, r := range q.DNS.Rules {
		rules = append(rules, r.ID+">"+r.Server)
	}
	if got := strings.Join(rules, " "); got != "mine>home list-dns:video>list-dns:video list-dns:chat>list-dns:chat" {
		t.Errorf("rules = %s", got)
	}
	if d := q.DNS.DefaultServer(true); d == nil || d.Tag != "doh" || d.Detour != "" {
		t.Errorf("the default resolver moved: %+v", d)
	}
	for tag, exit := range map[string]string{"list-dns:video": "grp", "list-dns:chat": "nl"} {
		sv := q.DNS.Servers[len(q.DNS.Servers)-1]
		if tag == "list-dns:video" {
			sv = q.DNS.Servers[len(q.DNS.Servers)-2]
		}
		if sv.Tag != tag || sv.Detour != exit || sv.Server != "dns.example.com" || sv.DomainResolver != "plain" {
			t.Errorf("server for %s = %+v, want doh through %s", tag, sv, exit)
		}
	}
	if q.WithListDNS() != q {
		t.Error("asking again derived again")
	}
	// A list moved to another exit takes its lookups along.
	p.RoutingLists[2].Outbound = "de"
	if s := p.WithListDNS().DNS.Servers; s[len(s)-1].Detour != "de" {
		t.Errorf("the lookups stayed behind: %+v", s[len(s)-1])
	}
}

// Without a list that has the tick, or with one it means nothing on, the profile is not even copied: every
// consumer sees what it saw before the tick existed.
func TestWithListDNSLeavesOthersAlone(t *testing.T) {
	for name, change := range map[string]func(*Profile){
		"no tick":        func(p *Profile) { p.RoutingLists[0].OwnDNS = false },
		"list off":       func(p *Profile) { p.RoutingLists[0].Enabled = false },
		"direct":         func(p *Profile) { p.RoutingLists[0].Outbound = OutboundDirect },
		"block":          func(p *Profile) { p.RoutingLists[0].Outbound = OutboundBlock },
		"exit gone":      func(p *Profile) { p.RoutingLists[0].Outbound = "removed" },
		"exit off":       func(p *Profile) { p.RoutingLists[0].Outbound = "de"; p.Endpoints[1].Enabled = false },
		"some devices":   func(p *Profile) { p.RoutingLists[0].ScopeMode = "only" },
		"dns off":        func(p *Profile) { p.DNS.Enabled = false },
		"dns missing":    func(p *Profile) { p.DNS = nil },
		"not answering":  func(p *Profile) { p.DNS.ServeClients = false },
		"addresses only": func(p *Profile) { p.RoutingLists[0].Manual = []string{"198.51.100.0/24", "2001:db8::1"} },
	} {
		p := listDNSProfile()
		p.RoutingLists[2].OwnDNS = false
		change(p)
		if q := p.WithListDNS(); q != p {
			t.Errorf("%s: derived %+v", name, q.DNS.ListDNS())
		}
	}
	if b, _ := json.Marshal(RoutingList{ID: "a"}); strings.Contains(string(b), "own_dns") {
		t.Errorf("an unticked list is stored with the field: %s", b)
	}
}

func TestListDNSProblem(t *testing.T) {
	only := func(servers ...DNSServer) func(*Profile, *RoutingList) {
		return func(p *Profile, _ *RoutingList) { p.DNS.Servers, p.DNS.Final = servers, "" }
	}
	for _, c := range []struct {
		name   string
		change func(*Profile, *RoutingList)
		want   string
		from   string
	}{
		{"default resolver", func(*Profile, *RoutingList) {}, "", "doh"},
		{"some devices", func(_ *Profile, rl *RoutingList) { rl.ScopeMode = "except" }, ListDNSScoped, ""},
		{"addresses only", func(_ *Profile, rl *RoutingList) { rl.Manual = []string{"# note", "198.51.100.7"} }, ListDNSNoNames, ""},
		{"address feed", func(_ *Profile, rl *RoutingList) { rl.Manual, rl.CIDRSource = nil, "https://example.com/a.txt" }, ListDNSNoNames, ""},
		{"name feed", func(_ *Profile, rl *RoutingList) { rl.Manual, rl.DomainSource = nil, "https://example.com/d.txt" }, "", "doh"},
		{"rule set", func(_ *Profile, rl *RoutingList) { rl.Manual, rl.Source = nil, "https://example.com/a.srs" }, "", "doh"},
		{"text source", func(_ *Profile, rl *RoutingList) { rl.Manual, rl.Source = nil, "https://example.com/a.lst" }, ListDNSTextSource, ""},
		{"text source and names", func(_ *Profile, rl *RoutingList) { rl.Source = "https://example.com/a.lst" }, "", "doh"},
		{"dns off", func(p *Profile, _ *RoutingList) { p.DNS.Enabled = false }, ListDNSOff, ""},
		{"not answering", func(p *Profile, _ *RoutingList) { p.DNS.ServeClients = false }, ListDNSNotServing, ""},
		{"router's own only", only(DNSServer{Tag: "l", Type: "local", Enabled: true}), ListDNSNoResolver, ""},
		{"local default, encrypted second", only(DNSServer{Tag: "l", Type: "local", Enabled: true},
			DNSServer{Tag: "p", Type: "udp", Server: "198.51.100.1", Enabled: true},
			DNSServer{Tag: "off", Type: "tls", Server: "198.51.100.2"},
			DNSServer{Tag: "t", Type: "tls", Server: "198.51.100.3", Enabled: true}), "", "t"},
		{"a VPN server's DNS", only(DNSServer{Tag: "o", Type: "openvpn", Endpoint: "x", Enabled: true}), ListDNSNoResolver, ""},
		{"the provider's box", only(DNSServer{Tag: "r", Type: "udp", Server: "10.77.0.1", Enabled: true}), ListDNSNoResolver, ""},
		{"an address inside the tunnel", only(DNSServer{Tag: "r", Type: "udp", Server: "10.77.0.1", Detour: "grp", Enabled: true}), "", "r"},
		{"carrier address", only(DNSServer{Tag: "r", Type: "udp", Server: "100.64.0.1", Enabled: true}), ListDNSNoResolver, ""},
		{"plain over SSH", func(p *Profile, rl *RoutingList) {
			rl.Outbound = "ssh"
			only(DNSServer{Tag: "u", Type: "udp", Server: "198.51.100.1", Enabled: true},
				DNSServer{Tag: "q", Type: "h3", Server: "198.51.100.2", Enabled: true})(p, rl)
		}, ListDNSNoResolver, ""},
		{"encrypted over SSH", func(p *Profile, rl *RoutingList) {
			rl.Outbound = "ssh"
			only(DNSServer{Tag: "u", Type: "udp", Server: "198.51.100.1", Enabled: true},
				DNSServer{Tag: "h", Type: "https", Server: "198.51.100.2", Enabled: true})(p, rl)
		}, "", "h"},
	} {
		p := listDNSProfile()
		rl := &p.RoutingLists[0]
		c.change(p, rl)
		if got := p.ListDNSProblem(rl); got != c.want {
			t.Errorf("%s: problem %q, want %q", c.name, got, c.want)
			continue
		}
		own := p.WithListDNS().DNS.ListDNSOf("video")
		if (own != nil) != (c.want == "") || own != nil && own.From != c.from {
			t.Errorf("%s: derived %+v, want from %q", c.name, own, c.from)
		}
	}
}

func TestListDNSNamesDoNotClash(t *testing.T) {
	p := listDNSProfile()
	p.DNS.Servers = append(p.DNS.Servers, DNSServer{Tag: "list-dns:video", Type: "local", Enabled: true})
	p.DNS.Rules = append(p.DNS.Rules, DNSRule{ID: "list-dns:video-", DomainSuffix: []string{"x.example"}, Server: "home"})
	q := p.WithListDNS()
	if err := q.Validate(); err != nil {
		t.Fatal(err)
	}
	if own := q.DNS.ListDNSOf("video"); own == nil || own.Tag != "list-dns:video--" {
		t.Errorf("tag = %+v", own)
	}
}

func TestListExits(t *testing.T) {
	p := listDNSProfile()
	p.Endpoints = p.Endpoints[:2]
	rl := RoutingList{ID: "a", Outbound: "nl", Enabled: true}
	got := func(rl RoutingList) string { return strings.Join(ListExits(p, rl), " ") }
	if g := got(rl); g != "nl direct" {
		t.Errorf("one tunnel: %q", g)
	}
	rl.Candidates = []string{"nl", "de"}
	if g := got(rl); g != "nl direct" {
		t.Errorf("candidates without the choice: %q", g)
	}
	rl.Fastest = &FastestPolicy{Enabled: true}
	if g := got(rl); g != "nl de direct" {
		t.Errorf("fastest: %q", g)
	}
	rl.Fastest.OnAllDown = OnAllDownBlock
	if g := got(rl); g != "nl de" {
		t.Errorf("kill switch: %q", g)
	}
	p.Endpoints[0].Enabled = false
	if g := got(rl); g != "de" {
		t.Errorf("a switched-off tunnel: %q", g)
	}
	if g := got(RoutingList{ID: "b", Outbound: "grp", Enabled: true}); g != "de direct" {
		t.Errorf("group: %q", g)
	}
	p.Groups[0].KillSwitch = true
	if g := got(RoutingList{ID: "b", Outbound: "grp", Enabled: true}); g != "de" {
		t.Errorf("group with a kill switch: %q", g)
	}
}
