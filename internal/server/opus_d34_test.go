package server

import (
	"strings"
	"syscall"
	"testing"

	"wayhop/internal/dnsfwd"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
)

// OPUS-D34: the KeeneticOS native DNS forwarder decision (keenetic.CoreReasons / NativeResolverCarriesDefault)
// against the upstream list the forwarder is then built from (nativeResolverUpstreams). The invariant that
// matters on a router: when the decision runs no core for a serve_clients plane, the forwarder must get at
// least one upstream, and a tunnel detour must bind that tunnel's device (never "" = the WAN).

func d34Profile(def model.DNSServer, endpoints []model.Endpoint, groups []model.Group, extra ...model.DNSServer) *model.Profile {
	return &model.Profile{
		Endpoints: endpoints,
		Groups:    groups,
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true,
			Servers: append([]model.DNSServer{def}, extra...)},
	}
}

func d34DoH(tag, server, detour string) model.DNSServer {
	return model.DNSServer{Tag: tag, Type: "https", Server: server, Detour: detour, Enabled: true}
}

// d34Check asserts the decision and the forwarder agree: no core => upstreams, each bound to one of want.
func d34Check(t *testing.T, p *model.Profile, planes keenetic.RoutePlanes, bindings map[string]string, wantIfaces ...string) []dnsfwd.Upstream {
	t.Helper()
	reasons := keenetic.CoreReasons(p, planes)
	ups, skipped := nativeResolverUpstreams(p, bindings)
	if len(reasons) != 0 {
		t.Fatalf("core required, want core-free: %v", reasons)
	}
	if len(ups) == 0 {
		t.Fatalf("decision runs no core but the forwarder has no upstream (household DNS down): skipped=%v", skipped)
	}
	got := make([]string, 0, len(ups))
	for _, u := range ups {
		got = append(got, u.Iface)
	}
	if strings.Join(got, ",") != strings.Join(wantIfaces, ",") {
		t.Fatalf("upstream devices = %v, want %v", got, wantIfaces)
	}
	if _, err := dnsfwd.New(dnsfwd.Config{Listen: "127.0.0.1:0", Upstreams: ups,
		Control: func(string) func(string, string, syscall.RawConn) error { return nil }}); err != nil {
		t.Fatalf("forwarder refuses the built config: %v", err)
	}
	return ups
}

// (1a) Detour to an endpoint WayHop runs on its userspace AmneziaWG: carried, bound to that device.
func TestOpusD34UserspaceDetourCarriedAndBound(t *testing.T) {
	eps := []model.Endpoint{{ID: "us", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true, AWGUserspace: true}}
	p := d34Profile(d34DoH("cf", "1.1.1.1", "us"), eps, nil)
	planes := keenetic.RoutePlanes{NativeResolver: true, Userspace: map[string]string{"us": "whawg0"}}
	if ok, why := keenetic.NativeResolverCarriesDefault(p, planes); !ok {
		t.Fatalf("not carried: %s", why)
	}
	d34Check(t, p, planes, map[string]string{"us": "whawg0"}, "whawg0")
}

// (1b) Detour to a tunnel run outside KeeneticOS (Foreign, adopted external): carried, bound to its device,
// from the applied plan's binding or, without one, from the endpoint's recorded interface.
func TestOpusD34ForeignDetourCarriedAndBound(t *testing.T) {
	eps := []model.Endpoint{{ID: "external-awg1", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
		Owner: model.OwnerExternal, Enabled: true, Params: map[string]any{"interface": "awg1"}}}
	p := d34Profile(d34DoH("cf", "1.1.1.1", "external-awg1"), eps, nil)
	planes := keenetic.RoutePlanes{NativeResolver: true, Foreign: map[string]string{"external-awg1": "awg1"}}
	d34Check(t, p, planes, map[string]string{"external-awg1": "awg1"}, "awg1")
	d34Check(t, p, planes, nil, "awg1")
}

// (1c) An adopted NDM tunnel of a protocol the native plan does not write (OpenVPN): its decision carries
// no interface, so the device comes from the recorded interface. Still carried and bound.
func TestOpusD34ExternalNonWireGuardDetourBound(t *testing.T) {
	eps := []model.Endpoint{{ID: "external-ovpn0", Engine: model.EngineExternal, Protocol: model.ProtoOpenVPN,
		Owner: model.OwnerExternal, Enabled: true, Params: map[string]any{"interface": "ovpn_br0"}}}
	p := d34Profile(model.DNSServer{Tag: "q9", Type: "udp", Server: "9.9.9.9", Detour: "external-ovpn0", Enabled: true}, eps, nil)
	d34Check(t, p, keenetic.RoutePlanes{NativeResolver: true}, map[string]string{}, "ovpn_br0")
}

// (2) Group detours: a disabled member, all members disabled, a nested group, a userspace member. Each keeps
// the core (the plan-level group reason fires as well), and the forwarder never binds a disabled member.
func TestOpusD34GroupDetourShapes(t *testing.T) {
	awg := func(id string, on bool) model.Endpoint {
		return model.Endpoint{ID: id, Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: on}
	}
	bindings := map[string]string{"a": "nwg1", "b": "nwg2"} // the applied plan has no decision for a disabled endpoint
	planes := keenetic.RoutePlanes{NativeResolver: true}
	cases := []struct {
		name   string
		eps    []model.Endpoint
		groups []model.Group
		ups    []string // forwarder devices if it ran anyway
	}{
		{"disabled member", []model.Endpoint{awg("a", true), awg("b", false)},
			[]model.Group{{ID: "g", Members: []string{"a", "b"}}}, []string{"nwg1"}},
		{"all disabled", []model.Endpoint{awg("a", false), awg("b", false)},
			[]model.Group{{ID: "g", Members: []string{"a", "b"}}}, nil},
		{"nested group", []model.Endpoint{awg("a", true), awg("b", true)},
			[]model.Group{{ID: "g", Members: []string{"a", "inner"}}, {ID: "inner", Members: []string{"b"}}}, []string{"nwg1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := d34Profile(d34DoH("cf", "1.1.1.1", "g"), c.eps, c.groups)
			if ok, _ := keenetic.NativeResolverCarriesDefault(p, planes); ok {
				t.Fatalf("group detour %q carried natively; want the core", c.name)
			}
			if len(keenetic.CoreReasons(p, planes)) == 0 {
				t.Fatalf("no core and no forwarder-carriable default: DNS plane unserved")
			}
			b := map[string]string{}
			for id, dev := range bindings {
				if e := p.EndpointByID(id); e != nil && e.Enabled {
					b[id] = dev
				}
			}
			ups, _ := nativeResolverUpstreams(p, b)
			var got []string
			for _, u := range ups {
				if u.Iface == "" {
					t.Fatalf("group detour produced an unbound (WAN) upstream: %+v", u)
				}
				got = append(got, u.Iface)
			}
			if strings.Join(got, ",") != strings.Join(c.ups, ",") {
				t.Fatalf("upstream devices = %v, want %v", got, c.ups)
			}
		})
	}
	// A group of userspace members: each has a device the forwarder could bind, but the group cannot sit on
	// the NDM ladder, so the plan keeps the core anyway. Conservative, recorded as such.
	p := d34Profile(d34DoH("cf", "1.1.1.1", "g"),
		[]model.Endpoint{{ID: "us", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true, AWGUserspace: true}},
		[]model.Group{{ID: "g", Members: []string{"us"}}})
	if len(keenetic.CoreReasons(p, keenetic.RoutePlanes{NativeResolver: true, Userspace: map[string]string{"us": "whawg0"}})) == 0 {
		t.Fatal("userspace group expected to keep the core (plan-level group reason)")
	}
}

// (3) IPv6 default server through an IPv4-only tunnel. The decision does not look at address families: the
// forwarder gets [2606:4700::1111] bound to the tunnel. Recorded as current behaviour, not a regression of
// the forwarder: the core reaches the same tunnel by a direct outbound with bind_interface on the same
// device (generator/singbox.go), so it would fail the same way.
func TestOpusD34IPv6DefaultThroughIPv4Tunnel(t *testing.T) {
	eps := []model.Endpoint{{ID: "external-nwg0", Engine: model.EngineExternal, Protocol: model.ProtoWireGuard,
		Owner: model.OwnerExternal, Enabled: true, Params: map[string]any{"interface": "nwg0"}}}
	s := d34DoH("cf6", "2606:4700::1111", "external-nwg0")
	s.ServerPort = 443
	p := d34Profile(s, eps, nil)
	ups := d34Check(t, p, keenetic.RoutePlanes{NativeResolver: true}, map[string]string{"external-nwg0": "nwg0"}, "nwg0")
	if ups[0].Addr != "[2606:4700::1111]:443" || ups[0].SNI != "2606:4700::1111" {
		t.Fatalf("upstream = %+v", ups[0])
	}
}

// (4) DoH by hostname with a bootstrap resolver (domain_resolver): the forwarder dials addresses only, so the
// core keeps the plane and the forwarder builds nothing.
func TestOpusD34DoHHostnameWithBootstrapKeepsCore(t *testing.T) {
	def := d34DoH("cf", "cloudflare-dns.com", "")
	def.DomainResolver = "boot"
	boot := model.DNSServer{Tag: "boot", Type: "udp", Server: "1.1.1.1", Enabled: true}
	p := d34Profile(def, nil, nil, boot)
	planes := keenetic.RoutePlanes{NativeResolver: true}
	if ok, why := keenetic.NativeResolverCarriesDefault(p, planes); ok || !strings.Contains(why, "hostname") {
		t.Fatalf("carried=%v why=%q; want refused for hostname", ok, why)
	}
	if len(keenetic.CoreReasons(p, planes)) == 0 {
		t.Fatal("hostname DoH default ran without a core")
	}
	if ups, _ := nativeResolverUpstreams(p, nil); len(ups) != 0 {
		t.Fatalf("forwarder built upstreams for a hostname server: %+v", ups)
	}
}

// (5) The configured default (final) is disabled while another server is enabled: the decision and the
// forwarder both use the first enabled server, the same one the generator makes sing-box's default (a
// disabled final is dropped from the emitted block).
func TestOpusD34DisabledFinalFallsToEnabledServer(t *testing.T) {
	t.Run("enabled fallback is carriable", func(t *testing.T) {
		final := d34DoH("dead", "cloudflare-dns.com", "")
		final.Enabled = false
		live := model.DNSServer{Tag: "q9", Type: "tls", Server: "9.9.9.9", Enabled: true}
		p := d34Profile(final, nil, nil, live)
		p.DNS.Final = "dead"
		ups := d34Check(t, p, keenetic.RoutePlanes{NativeResolver: true}, nil, "")
		if ups[0].Tag != "q9" || ups[0].Addr != "9.9.9.9" {
			t.Fatalf("upstream = %+v, want q9", ups[0])
		}
	})
	t.Run("enabled fallback needs the core", func(t *testing.T) {
		final := d34DoH("dead", "1.1.1.1", "")
		final.Enabled = false
		live := d34DoH("host", "dns.google", "")
		p := d34Profile(final, nil, nil, live)
		p.DNS.Final = "dead"
		planes := keenetic.RoutePlanes{NativeResolver: true}
		if len(keenetic.CoreReasons(p, planes)) == 0 {
			t.Fatal("decision read the disabled final (an IP) and ran no core for the hostname server that answers")
		}
		if ups, _ := nativeResolverUpstreams(p, nil); len(ups) != 0 {
			t.Fatalf("forwarder used the disabled final: %+v", ups)
		}
	})
}
