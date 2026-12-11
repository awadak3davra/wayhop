package server

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// An OpenWrt router that routes only through AmneziaWG and serves its LAN encrypted DNS: the profile
// that, before WayHop's own resolver ran on OpenWrt, kept sing-box installed for its DNS alone.
func owDNSProfile(servers ...model.DNSServer) model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg-a", Name: "Stealth Hamster", Engine: model.EngineAmneziaWG, Server: "198.51.100.21", Port: 51820, Enabled: true},
		},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: servers},
	}
}

func owFast() config.Config { return config.Config{RoutingMode: "fast"} }

func TestOpenWrtNativeDNS_CarriesEncryptedDNSWithoutTheCore(t *testing.T) {
	doh := model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true}
	prof := owDNSProfile(doh)
	if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof) {
		t.Fatal("DoH by address, direct, in fast mode: WayHop's resolver carries it on OpenWrt")
	}
	// The DNS plane is then no reason for the core.
	if generator.FastPlaneCoreFree(&prof) {
		t.Fatal("without the native resolver a plane that serves clients needs the core")
	}
	if !generator.FastPlaneCoreFreeWith(&prof, true) {
		t.Fatal("with the native resolver answering, the plane is core-free")
	}

	off := false
	cases := []struct {
		name string
		plat platform.Platform
		cfg  config.Config
		prof model.Profile
	}{
		{"another platform's own rule applies there", platform.Keenetic, config.Config{RoutingMode: "tun"}, prof},
		{"mixed mode runs a core on OpenWrt", platform.OpenWrt, config.Config{RoutingMode: "mixed"}, prof},
		{"native_resolver switched off", platform.OpenWrt, config.Config{RoutingMode: "fast", NativeResolver: &off}, prof},
		{"a resolver named by hostname needs the core's bootstrap", platform.OpenWrt, owFast(),
			owDNSProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "dns.example", Enabled: true})},
		{"DoQ is not spoken by the forwarder", platform.OpenWrt, owFast(),
			owDNSProfile(model.DNSServer{Tag: "doq", Type: "quic", Server: "1.1.1.1", Enabled: true})},
		{"fakeip is the core's", platform.OpenWrt, owFast(), func() model.Profile {
			p := owDNSProfile(doh)
			p.DNS.FakeIP = true
			return p
		}()},
	}
	for _, c := range cases {
		if openwrtNativeDNS(c.plat, c.cfg, c.prof) {
			t.Errorf("%s: openwrtNativeDNS = true, want false", c.name)
		}
	}
}

func TestOpenWrtNativeDNS_ATunnelDetourIsCarried(t *testing.T) {
	prof := owDNSProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "awg-a", Enabled: true})
	if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof) {
		t.Fatal("a resolver through an AmneziaWG connection is dialled bound to its interface")
	}
}

func TestOpenwrtKernelBindings(t *testing.T) {
	if _, ok := openwrtKernelBindings(nil); ok {
		t.Fatal("no plan: no bindings")
	}
	got, ok := openwrtKernelBindings(&pbr.Plan{Egresses: []pbr.Egress{
		{Tag: "direct", Kind: pbr.EgressWAN},
		{Tag: "awg-a", Kind: pbr.EgressInterface, Iface: "wr_awg_a"},
		{Tag: "nameless", Kind: pbr.EgressInterface},
	}})
	if !ok || len(got) != 1 || got["awg-a"] != "wr_awg_a" {
		t.Fatalf("bindings = %v, want only awg-a -> wr_awg_a", got)
	}
}

// The decision Apply and the Components page read: an OpenWrt fast plan of AmneziaWG with an encrypted
// DNS plane for its clients runs no core once WayHop's own resolver carries the plane.
func TestDatapathRequiresCore_OpenWrtEncryptedDNSNoLongerNeedsTheCore(t *testing.T) {
	cfg := owFast()
	s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.OpenWrt }}
	prof := owDNSProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true})
	if s.datapathRequiresCore(cfg, prof) {
		t.Fatal("encrypted DNS by address on OpenWrt: the native resolver answers, no core is needed")
	}
	off := false
	cfg.NativeResolver = &off
	if !s.datapathRequiresCore(cfg, prof) {
		t.Fatal("with native_resolver off the DNS plane still needs the core")
	}
}

// WayHop's own resolver applies the DNS plane's address-family strategy (dnsfwd/strategy.go), so on
// OpenWrt a strategy no longer keeps the core for the plane; a client subnet, which it does not send,
// still does.
func TestOpenWrtNativeDNS_StrategyIsCarriedClientSubnetIsNot(t *testing.T) {
	doh := model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true}
	for _, strategy := range []string{"ipv4_only", "ipv6_only", "prefer_ipv4", "prefer_ipv6"} {
		prof := owDNSProfile(doh)
		prof.DNS.Strategy = strategy
		if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof) {
			t.Errorf("strategy %s: the native resolver must carry the plane", strategy)
		}
		cfg := owFast()
		s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.OpenWrt }}
		if s.datapathRequiresCore(cfg, prof) {
			t.Errorf("strategy %s: the plane must not need the core", strategy)
		}
	}
	prof := owDNSProfile(doh)
	prof.DNS.Strategy = "ipv4_only"
	prof.DNS.ClientSubnet = "203.0.113.0/24"
	if openwrtNativeDNS(platform.OpenWrt, owFast(), prof) {
		t.Fatal("a client subnet is the core's: the native resolver must not be judged to carry it")
	}
}

// The forwarder is started with the applied plane's strategy, and a strategy change restarts it.
func TestNativeResolverStrategyReachesTheForwarder(t *testing.T) {
	if got := nativeResolverStrategy(&model.Profile{DNS: &model.DNSSettings{Strategy: " IPv4_Only "}}); got != "ipv4_only" {
		t.Fatalf("strategy = %q", got)
	}
	if got := nativeResolverStrategy(&model.Profile{}); got != "" {
		t.Fatalf("no DNS block: strategy = %q", got)
	}
	cfg := *config.Default()
	cfg.Demo, cfg.RoutingMode = false, "fast"
	s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.OpenWrt }}
	prof := owDNSProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "direct", Enabled: true})
	prof.DNS.Strategy = "ipv6_only"
	rev := func(p model.Profile) *appliedRevision {
		return &appliedRevision{Rev: "r", Desired: &appliedDesired{Profile: p, Config: cfg},
			Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1,
				Core: executionCoreArtifactV1{Action: ExecutionEnsureAbsent}}}
	}
	got, key, _, ok := s.nativeResolverWantedFor(rev(prof), true)
	if !ok || got.Strategy != "ipv6_only" {
		t.Fatalf("wanted = %+v ok=%v", got, ok)
	}
	plain := prof
	dns := *prof.DNS
	dns.Strategy = ""
	plain.DNS = &dns
	_, keyPlain, _, ok := s.nativeResolverWantedFor(rev(plain), true)
	if !ok || keyPlain == key {
		t.Fatalf("a strategy change must change the forwarder's identity: %q vs %q", key, keyPlain)
	}
}
