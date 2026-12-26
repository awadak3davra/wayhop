package server

import (
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// The forwarder of a plan without a core gets a direct way to the tunnel's own name, and only to it.
func TestNativeResolverAsksTunnelNamesDirectly(t *testing.T) {
	cfg := *config.Default()
	cfg.Demo, cfg.RoutingMode = false, "fast"
	s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.OpenWrt }}
	wanted := func(host, typ, detour string) string {
		typ, more, _ := strings.Cut(typ, "+")
		p := owDNSProfile(model.DNSServer{Tag: "dns", Type: typ, Server: "192.0.2.53", Detour: detour, Enabled: true},
			model.DNSServer{Tag: "off", Type: "https", Server: "192.0.2.55"},
			model.DNSServer{Tag: "second", Type: more, Server: "192.0.2.54", Detour: detour, Enabled: more != ""})
		p.Endpoints[0].Server = host
		rev := &appliedRevision{Rev: "r", Desired: &appliedDesired{Profile: p, Config: cfg},
			Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1, Core: executionCoreArtifactV1{Action: ExecutionEnsureAbsent}}}
		got, _, _, ok := s.nativeResolverWantedFor(rev, true)
		if !ok {
			t.Fatalf("%s %s %s: not wanted", host, typ, detour)
		}
		var out []string
		for _, u := range got.Upstreams {
			link := u.Iface
			if link != "" {
				link = "tunnel"
			}
			if len(u.Names) > 0 && u.Type != "https" && u.Type != "tls" {
				t.Errorf("%s: the direct question goes out as %s", typ, u.Type)
			}
			out = append(out, link+"["+strings.Join(u.Names, " ")+"]")
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct{ host, typ, detour, want string }{
		{"VPN.example.com", "https", "awg-a", "[vpn.example.com] tunnel[]"},
		{"vpn.example.com", "tls", "awg-a", "[vpn.example.com] tunnel[]"},
		{"198.51.100.21", "https", "awg-a", "tunnel[]"},
		{"vpn.example.com", "https", "direct", "[]"},
		{"vpn.example.com", "udp+https", "awg-a", "[vpn.example.com] tunnel[]"},
		{"vpn.example.com", "udp", "awg-a", "tunnel[]"}, // no plain question about it at the provider
	} {
		if got := wanted(c.host, c.typ, c.detour); got != c.want {
			t.Errorf("%s over %s via %s: %q, want %q", c.host, c.typ, c.detour, got, c.want)
		}
	}
}
