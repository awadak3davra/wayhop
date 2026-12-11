package keenetic

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

func nativeResolverProfile(servers ...model.DNSServer) *model.Profile {
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg-a", Engine: model.EngineAmneziaWG, Server: "198.51.100.21", Port: 51820, Enabled: true},
			{ID: "awg-b", Engine: model.EngineAmneziaWG, Server: "198.51.100.22", Port: 51820, Enabled: true},
			{ID: "vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "198.51.100.23", Port: 443, Enabled: true},
		},
		Groups: []model.Group{
			{ID: "grp-native", Members: []string{"awg-a", "awg-b"}},
			{ID: "grp-mixed", Members: []string{"awg-a", "vless"}},
		},
		DNS: &model.DNSSettings{Enabled: true, Servers: servers},
	}
}

var withNativeResolver = RoutePlanes{NativeResolver: true}

func TestNativeResolverCarriesEncryptedDirectResolvers(t *testing.T) {
	p := nativeResolverProfile(
		model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true},
		model.DNSServer{Tag: "dot", Type: "tls", Server: "9.9.9.9", SNI: "dns.quad9.net", Enabled: true},
		model.DNSServer{Tag: "local", Type: "local", Enabled: true},
	)
	if got := dnsPlaneCoreReasons(p, withNativeResolver); len(got) != 0 {
		t.Fatalf("DoH and DoT by address are WayHop's resolver's to carry, got %q", got)
	}
	if got := dnsPlaneCoreReasons(p, RoutePlanes{}); len(got) != 2 {
		t.Fatalf("without the native resolver both encrypted resolvers need the core, got %q", got)
	}
}

func TestNativeResolverCarriesNativeDetours(t *testing.T) {
	for _, detour := range []string{"awg-a", "grp-native"} {
		p := nativeResolverProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: detour, Enabled: true})
		if got := dnsPlaneCoreReasons(p, withNativeResolver); len(got) != 0 {
			t.Fatalf("detour %q has a kernel interface, got %q", detour, got)
		}
	}
	for _, detour := range []string{"vless", "grp-mixed", "missing"} {
		p := nativeResolverProfile(model.DNSServer{Tag: "plain", Type: "udp", Server: "1.1.1.1", Detour: detour, Enabled: true})
		got := dnsPlaneCoreReasons(p, withNativeResolver)
		if len(got) != 1 || !strings.Contains(got[0], "resolves through") {
			t.Fatalf("detour %q is not natively routable, want the detour reason, got %q", detour, got)
		}
	}
}

func TestNativeResolverNeedsAnAddress(t *testing.T) {
	p := nativeResolverProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "cloudflare-dns.com", Enabled: true})
	got := dnsPlaneCoreReasons(p, withNativeResolver)
	if len(got) != 1 || !strings.Contains(got[0], "hostname") {
		t.Fatalf("a DoH resolver named by hostname needs the core's bootstrap, got %q", got)
	}
	// A plain resolver going direct never needed the core, by hostname or not; the native resolver
	// must not add a reason that was not there.
	plain := nativeResolverProfile(model.DNSServer{Tag: "isp", Type: "udp", Server: "resolver.example.net", Enabled: true})
	if got := dnsPlaneCoreReasons(plain, withNativeResolver); len(got) != 0 {
		t.Fatalf("plain direct resolver gained a reason: %q", got)
	}
}

func TestNativeResolverLeavesCoreOnlyFeatures(t *testing.T) {
	for _, typ := range []string{"quic", "h3"} {
		p := nativeResolverProfile(model.DNSServer{Tag: "q", Type: typ, Server: "1.1.1.1", Enabled: true})
		if got := dnsPlaneCoreReasons(p, withNativeResolver); len(got) != 1 {
			t.Fatalf("%s is not spoken by WayHop's resolver, got %q", typ, got)
		}
	}
	fake := nativeResolverProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Enabled: true})
	fake.DNS.FakeIP = true
	if got := dnsPlaneCoreReasons(fake, withNativeResolver); len(got) != 1 || !strings.Contains(got[0], "fakeip") {
		t.Fatalf("fakeip still needs the core, got %q", got)
	}
	ruled := nativeResolverProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Enabled: true})
	ruled.DNS.Rules = []model.DNSRule{{ID: "r", DomainSuffix: []string{"example.org"}, Server: "doh"}}
	if got := dnsPlaneCoreReasons(ruled, withNativeResolver); len(got) != 1 || !strings.Contains(got[0], "per-name") {
		t.Fatalf("per-name rules still need the core, got %q", got)
	}
}

// The shape measured on a live Keenetic: native AmneziaWG tunnels, two DoH resolvers by address going
// direct and the local resolver. The DNS plane was the only reason the core ran.
func TestCoreReasonsLiveShapeWithNativeResolver(t *testing.T) {
	p := nativeResolverProfile(
		model.DNSServer{Tag: "dns_secure", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true},
		model.DNSServer{Tag: "dns_secure_bk", Type: "https", Server: "9.9.9.9", Detour: "direct", Enabled: true},
		model.DNSServer{Tag: "dns_local", Type: "local", Enabled: true},
	)
	p.Endpoints = p.Endpoints[:2]
	p.Groups = p.Groups[:1]
	planes := RoutePlanes{DomainsViaDNSMasq: true, ListsViaIpset: true, NativeResolver: true}
	if got := CoreReasons(p, planes); len(got) != 0 {
		t.Fatalf("want no core, got %q", got)
	}
	planes.NativeResolver = false
	if got := CoreReasons(p, planes); len(got) != 2 {
		t.Fatalf("without the native resolver the two DoH resolvers keep the core, got %q", got)
	}
}

// Serving clients needs a listener on loopback: the core's DNS inbound, or WayHop's own resolver.
func TestServeClientsNeedsAListener(t *testing.T) {
	p := nativeResolverProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Enabled: true})
	p.DNS.ServeClients = true
	if got := dnsPlaneCoreReasons(p, withNativeResolver); len(got) != 0 {
		t.Fatalf("WayHop's resolver answers clients, got %q", got)
	}
	plain := nativeResolverProfile(model.DNSServer{Tag: "isp", Type: "udp", Server: "1.1.1.1", Enabled: true})
	plain.DNS.ServeClients = true
	got := dnsPlaneCoreReasons(plain, RoutePlanes{})
	if len(got) != 1 || !strings.Contains(got[0], "serves clients") {
		t.Fatalf("without WayHop's resolver only the core listens, got %q", got)
	}
}

// Clients are answered by the default server; when WayHop's resolver cannot carry that one the core
// must stay, even though every other server would be fine.
func TestServeClientsNeedsACarriableDefault(t *testing.T) {
	for name, srv := range map[string]model.DNSServer{
		"local":    {Tag: "loc", Type: "local", Enabled: true},
		"hostname": {Tag: "name", Type: "https", Server: "dns.example.net", Enabled: true},
	} {
		p := nativeResolverProfile(srv, model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Enabled: true})
		p.DNS.ServeClients = true
		p.DNS.Final = srv.Tag
		got := dnsPlaneCoreReasons(p, withNativeResolver)
		found := false
		for _, r := range got {
			found = found || strings.Contains(r, "cannot answer them")
		}
		if !found {
			t.Fatalf("%s default: want the serve-clients reason, got %q", name, got)
		}
	}
}
