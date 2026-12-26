package generator

import (
	"testing"

	"wayhop/internal/model"
)

func TestResolverLoop(t *testing.T) {
	node := func(id, host string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
			Server: host, Port: 443, Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"}}
	}
	doh := model.DNSServer{Tag: "vpn", Type: "https", Server: "192.0.2.53", Detour: "node", Enabled: true}
	udp := model.DNSServer{Tag: "vpn", Type: "udp", Server: "192.0.2.53", Detour: "node", Enabled: true}
	const byHand = `{"route":{"default_domain_resolver":{"server":"vpn"}}}`
	for _, c := range []struct {
		name, override string
		server         model.DNSServer
		detour, host   string
		loop           bool
	}{
		{"generated, encrypted server", "", doh, "node", "vpn.example.com", false},
		{"set by hand", byHand, doh, "node", "vpn.example.com", true},
		{"set by hand, short form", `{"route":{"default_domain_resolver":"vpn"}}`, doh, "node", "vpn.example.com", true},
		{"set by hand, server by address", byHand, doh, "node", "198.51.100.9", false},
		{"set by hand, group ending in direct", byHand, doh, "auto", "vpn.example.com", false},
		{"set by hand, group of the same tunnel", byHand, doh, "only", "vpn.example.com", true},
		{"plain server behind the tunnel and nothing else", "", udp, "node", "vpn.example.com", true},
		{"plain server, tunnel by address", "", udp, "node", "198.51.100.9", false},
	} {
		c.server.Detour = c.detour
		p := &model.Profile{
			Endpoints: []model.Endpoint{node("node", c.host)},
			Groups: []model.Group{{ID: "auto", Name: "auto", Type: model.GroupURLTest, Members: []string{"node", "direct"}},
				{ID: "only", Name: "only", Type: model.GroupURLTest, Members: []string{"node"}}},
			Rules: []model.Rule{{ID: "all", Default: true, Outbound: "node"}},
			DNS:   &model.DNSSettings{Enabled: true, ServeClients: c.server.Type != "udp", Servers: []model.DNSServer{c.server}},
		}
		res, err := Generate(p, Options{TunEnabled: true, DNSPort: 5353, CoreOverride: c.override})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		resolver, through, loop := ResolverLoop(res.Config)
		if loop != c.loop || loop && (resolver != "vpn" || through != c.detour) {
			t.Errorf("%s: loop %v (%q through %q), want %v", c.name, loop, resolver, through, c.loop)
		}
	}
	if _, _, loop := ResolverLoop(map[string]any{}); loop {
		t.Error("an empty config is no loop")
	}
}

// Which DNS rules a downloaded list can widen to every name: the cases asked of sing-box 1.13.13 and 1.14.3.
func TestDNSRemoteLists(t *testing.T) {
	for _, c := range []struct {
		name, core string
		rule       model.DNSRule
		want       int
	}{
		{"block", "1.14.3", model.DNSRule{Server: "reject"}, 1},
		{"resolver", "1.13.13", model.DNSRule{Server: "doh"}, 1},
		{"query type before 1.14", "1.13.13", model.DNSRule{Server: "reject", QueryType: []string{"A"}}, 1},
		{"query type from 1.14", "1.14.3", model.DNSRule{Server: "reject", QueryType: []string{"A"}}, 0},
		{"names of its own", "1.13.13", model.DNSRule{Server: "reject", DomainSuffix: []string{"x.example"}}, 0},
		{"a geosite category", "1.13.13", model.DNSRule{Server: "reject", GeoSite: []string{"netflix"}}, 0},
		{"FakeIP", "1.13.13", model.DNSRule{Server: "fake"}, 0},
		{"switched off", "1.13.13", model.DNSRule{Server: "reject", Disabled: true}, 0},
	} {
		c.rule.RuleSets = []string{"remote", "typed", "text", "off"}
		p := &model.Profile{
			RoutingLists: []model.RoutingList{
				{ID: "remote", Enabled: true, Source: "https://example.com/a.srs", Outbound: "direct"},
				{ID: "typed", Enabled: true, Manual: []string{"in.example", "203.0.113.0/24"}, Outbound: "direct"},
				{ID: "text", Enabled: true, Source: "https://example.com/a.lst", Outbound: "direct"},
				{ID: "off", Source: "https://example.com/b.srs", Outbound: "direct"},
			},
			DNS: &model.DNSSettings{Enabled: true, Rules: []model.DNSRule{c.rule, c.rule},
				Servers: []model.DNSServer{{Tag: "doh", Type: "https", Server: "192.0.2.53", Enabled: true}, {Tag: "fake", Type: "fakeip", Enabled: true}}},
		}
		if got := DNSRemoteLists(p, Options{CoreVersion: c.core}); len(got) != c.want || c.want == 1 && got[0].ID != "remote" {
			t.Errorf("%s on %s: %d lists, want %d", c.name, c.core, len(got), c.want)
		}
	}
}
