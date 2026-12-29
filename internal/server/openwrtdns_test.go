package server

import (
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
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
	if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof, openwrtResolverBindings(&prof, nil)) {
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
		if openwrtNativeDNS(c.plat, c.cfg, c.prof, openwrtResolverBindings(&c.prof, nil)) {
			t.Errorf("%s: openwrtNativeDNS = true, want false", c.name)
		}
	}
}

func TestOpenWrtNativeDNS_ATunnelDetourIsCarried(t *testing.T) {
	prof := owDNSProfile(model.DNSServer{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: "awg-a", Enabled: true})
	if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof, openwrtResolverBindings(&prof, nil)) {
		t.Fatal("a resolver through an AmneziaWG connection is dialled bound to its interface")
	}
}

func TestOpenwrtResolverBindings(t *testing.T) {
	prof := model.Profile{Endpoints: []model.Endpoint{
		{ID: "awg-a", Engine: model.EngineAmneziaWG, Enabled: true},
		{ID: "awg-off", Engine: model.EngineAmneziaWG},
		{ID: "vless", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true},
	}}
	got := openwrtResolverBindings(&prof, nil)
	if len(got) != 1 || got["awg-a"] != pbr.KernelIface(&prof.Endpoints[0]) {
		t.Fatalf("derived bindings = %v, want only awg-a", got)
	}
	native := &nativeplan.Plan{Decisions: []nativeplan.EndpointDecision{
		{EndpointID: "awg-a", Interface: "wr_native_a"},
		{EndpointID: "vless", Path: nativeplan.PathCompatibility},
	}}
	got = openwrtResolverBindings(&prof, native)
	if len(got) != 1 || got["awg-a"] != "wr_native_a" {
		t.Fatalf("native bindings = %v, want only awg-a -> wr_native_a", got)
	}
}

// owTwoTunnels is the reviewer's reproduction: two AmneziaWG tunnels in a group, a DoH resolver whose
// detour is one of them or the group, and lists that use the tunnel, the group, or nothing.
func owTwoTunnels(detour, listVia string) model.Profile {
	p := model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg-a", Name: "A", Engine: model.EngineAmneziaWG, Server: "198.51.100.21", Port: 51820, Enabled: true},
			{ID: "awg-b", Name: "B", Engine: model.EngineAmneziaWG, Server: "198.51.100.22", Port: 51820, Enabled: true},
		},
		Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupSelector, Members: []string{"awg-a", "awg-b"}}},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Servers: []model.DNSServer{
			{Tag: "doh", Type: "https", Server: "1.1.1.1", Detour: detour, Enabled: true}}},
	}
	if listVia != "" {
		p.RoutingLists = []model.RoutingList{{ID: "l", Name: "L", Manual: []string{"8.8.8.0/24"}, Outbound: listVia, Enabled: true}}
	}
	return p
}

// A detour through a tunnel no list uses, or through a group, used to leave the forwarder with no
// upstream while Apply judged the plane carried and stopped sing-box: nothing then answered on
// ports.dns. The bindings now come from the native plan's decisions, which bring every tunnel up.
func TestNativeResolver_DetourThroughUnusedTunnelOrGroupHasUpstreams(t *testing.T) {
	native := &nativeplan.Plan{Decisions: []nativeplan.EndpointDecision{
		{EndpointID: "awg-a", Path: nativeplan.PathEnginePlugin, Interface: "wr_a"},
		{EndpointID: "awg-b", Path: nativeplan.PathEnginePlugin, Interface: "wr_b"},
	}}
	for _, tc := range []struct {
		name, detour, listVia string
		want                  []string
	}{
		{"detour endpoint, no list", "awg-a", "", []string{"wr_a"}},
		{"detour endpoint, list via group", "awg-a", "g", []string{"wr_a"}},
		{"detour group, list via group", "g", "g", []string{"wr_a", "wr_b"}},
		{"detour group, no list", "g", "", []string{"wr_a", "wr_b"}},
		{"detour endpoint, list via endpoint", "awg-a", "awg-a", []string{"wr_a"}},
	} {
		p := owTwoTunnels(tc.detour, tc.listVia)
		for _, plan := range []*nativeplan.Plan{native, nil} {
			b := openwrtResolverBindings(&p, plan)
			if !openwrtNativeDNS(platform.OpenWrt, owFast(), p, b) {
				t.Fatalf("%s (native=%v): the forwarder carries the plane", tc.name, plan != nil)
			}
			ups, _ := nativeResolverUpstreams(&p, b)
			if plan == nil {
				if len(ups) != len(tc.want) {
					t.Fatalf("%s (derived): %d upstreams, want %d", tc.name, len(ups), len(tc.want))
				}
				continue
			}
			var got []string
			for _, u := range ups {
				got = append(got, u.Iface)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("%s: upstream devices %v, want %v", tc.name, got, tc.want)
			}
		}
	}
}

// When the plan names no device for the detour, the plane is not the forwarder's: the core keeps
// answering and the Apply says why, instead of stopping sing-box with nothing on ports.dns.
func TestOpenWrtNativeDNS_NoDeviceKeepsTheCore(t *testing.T) {
	p := owTwoTunnels("g", "")
	native := &nativeplan.Plan{Decisions: []nativeplan.EndpointDecision{{EndpointID: "other", Interface: "wr_x"}}}
	ok, why := openwrtNativeDNSWhy(platform.OpenWrt, owFast(), p, openwrtResolverBindings(&p, native))
	if ok || !strings.Contains(why, "no interface") {
		t.Fatalf("ok=%v why=%q, want refused with the reason", ok, why)
	}
	cfg := *config.Default()
	cfg.Demo, cfg.RoutingMode = false, "fast"
	s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.OpenWrt }}
	rev := &appliedRevision{Rev: "r", Desired: &appliedDesired{Profile: p, Config: cfg},
		Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1,
			Core:   executionCoreArtifactV1{Action: ExecutionEnsureAbsent},
			Native: &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{Reconcile: nativeplan.Reconciliation{Target: native}}}}}
	if _, _, _, want := s.nativeResolverWantedFor(rev, true); want {
		t.Fatal("no device: the forwarder must not be wanted")
	}
	// The same revision with the tunnels' decisions: wanted, bound to the members in order.
	rev.Materialization.Native.Delta.Reconcile.Target = &nativeplan.Plan{Decisions: []nativeplan.EndpointDecision{
		{EndpointID: "awg-a", Interface: "wr_a"}, {EndpointID: "awg-b", Interface: "wr_b"}}}
	got, _, _, want := s.nativeResolverWantedFor(rev, true)
	if !want || len(got.Upstreams) != 2 || got.Upstreams[0].Iface != "wr_a" || got.Upstreams[1].Iface != "wr_b" {
		t.Fatalf("wanted=%v upstreams=%+v", want, got.Upstreams)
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
		if !openwrtNativeDNS(platform.OpenWrt, owFast(), prof, openwrtResolverBindings(&prof, nil)) {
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
	if openwrtNativeDNS(platform.OpenWrt, owFast(), prof, openwrtResolverBindings(&prof, nil)) {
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

// A resolver through an imported WireGuard .conf (engine sing-box) is dialled through the device the
// router makes for it. Asked before that device was planned, the answer was sing-box: a router without
// it said "the fast routing mode still needs it" and could not switch routing on.
func TestOpenWrtAResolverThroughPlainWireGuardNeedsNoCore(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(c *config.Config, p *model.Profile) {
		c.NativeFirewallZone = "vpn"
		p.RoutingLists = p.RoutingLists[:1]
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: "wg-conf", Name: "wg", Engine: model.EngineSingBox,
			Protocol: model.ProtoWireGuard, Server: "198.51.100.40", Port: 443, Enabled: true, Params: executionAWGEndpoint("k").Params})
		p.DNS = &model.DNSSettings{Enabled: true, ServeClients: true, Final: "ads", Servers: []model.DNSServer{
			{Tag: "ads", Type: "https", Server: "192.0.2.53", SNI: "dns.example", Detour: "wg-conf", Enabled: true}}}
	})
	f.server.caps.set = openWrtWireGuardCapabilities()
	if f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatalf("a resolver through plain WireGuard asks for the core: %v", f.server.datapathCoreReasons(f.desired.Config, f.desired.Profile))
	}
	b := openwrtReviewBindings(&f.desired.Profile, f.server.openwrtWireGuardDevices(f.desired.Config, &f.desired.Profile))
	if want := netvpn.InterfaceName(*f.desired.Profile.EndpointByID("wg-conf")); b["wg-conf"] != want {
		t.Fatalf("bindings = %v, want wg-conf on %s", b, want)
	}
	// Through a proxy the core is needed, and the refusal says for what.
	p := f.desired.Profile
	dns := *p.DNS
	dns.Servers = []model.DNSServer{{Tag: "doq", Type: "quic", Server: "192.0.2.53", Enabled: true}}
	dns.Final, p.DNS = "doq", &dns
	if !f.server.datapathRequiresCore(f.desired.Config, p) {
		t.Fatal("DoQ needs the core")
	}
	if why := strings.Join(f.server.datapathCoreReasons(f.desired.Config, p), "; "); !strings.Contains(why, "DNS: ") || !strings.Contains(why, "doq") {
		t.Fatalf("reasons = %q", why)
	}
}
