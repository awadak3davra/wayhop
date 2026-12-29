package generator

import (
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func gen_tunInbound(res *Result) map[string]any {
	ins, _ := res.Config["inbounds"].([]map[string]any)
	for _, in := range ins {
		if in["type"] == "tun" {
			return in
		}
	}
	return nil
}

func gen_must(t *testing.T, p *model.Profile, o Options) *Result {
	t.Helper()
	res, err := Generate(p, o)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	return res
}

// TestTunGatewayMode: TunEnabled emits a complete tun inbound (address + auto_route
// + auto_redirect); the default mixed-only mode emits none. This is the gateway
// flag that the cutover flips (config.Gateway → Options.TunEnabled).
func TestTunGatewayMode(t *testing.T) {
	p := &model.Profile{}
	if in := gen_tunInbound(gen_must(t, p, Options{MixedPort: 7890})); in != nil {
		t.Fatalf("tun inbound present without TunEnabled: %v", in)
	}
	in := gen_tunInbound(gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true}))
	if in == nil {
		t.Fatal("TunEnabled but no tun inbound")
	}
	if in["auto_route"] != true || in["auto_redirect"] != true {
		t.Fatalf("tun inbound missing auto_route/auto_redirect: %v", in)
	}
	if addr, _ := in["address"].([]string); len(addr) == 0 {
		t.Fatalf("tun inbound missing address: %v", in)
	}

	// Gateway mode must sniff (first route rule) so domain rule_sets match raw TUN
	// traffic; mixed mode (domain comes from the proxy CONNECT) must NOT add it.
	tunRes := gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true})
	rules, _ := tunRes.Config["route"].(map[string]any)["rules"].([]map[string]any)
	if len(rules) == 0 || rules[0]["action"] != "sniff" {
		t.Fatalf("TUN mode: rules[0] must be sniff, got %v", rules)
	}
	mixedRes := gen_must(t, p, Options{MixedPort: 7890})
	if mr, _ := mixedRes.Config["route"].(map[string]any)["rules"].([]map[string]any); len(mr) > 0 && mr[0]["action"] == "sniff" {
		t.Error("mixed mode must not add a sniff rule")
	}
}

// TestTunGatewayMTUAddr: the TUN mtu/address are config-driven (Config.GatewayMTU/
// GatewayAddr → Options) rather than hardcoded — defaults when unset, the override
// when set (so a constrained tunnel exit can lower the MTU, e.g. 1280).
func TestTunGatewayMTUAddr(t *testing.T) {
	p := &model.Profile{}
	def := gen_tunInbound(gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true}))
	if def["mtu"] != 1500 {
		t.Errorf("default tun mtu = %v, want 1500", def["mtu"])
	}
	// Pure-tun mode is DUAL-STACK: the v4 host net + an IPv6 ULA so auto_route installs the v6
	// defaults too and captures v6 LAN traffic instead of leaking it out the WAN.
	if a, _ := def["address"].([]string); len(a) != 2 || a[0] != "172.31.3.1/30" || a[1] != "fdfe:dcba:9876::1/126" {
		t.Errorf("default tun address = %v, want [172.31.3.1/30 fdfe:dcba:9876::1/126]", def["address"])
	}

	over := gen_tunInbound(gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true, TunMTU: 1280, TunAddr: "10.255.0.1/30"}))
	if over["mtu"] != 1280 {
		t.Errorf("override tun mtu = %v, want 1280", over["mtu"])
	}
	if a, _ := over["address"].([]string); len(a) != 2 || a[0] != "10.255.0.1/30" || a[1] != "fdfe:dcba:9876::1/126" {
		t.Errorf("override tun address = %v, want [10.255.0.1/30 fdfe:dcba:9876::1/126]", over["address"])
	}
}

// The kernel refuses an IPv6 address on an interface under 1280 bytes, and the core then exits at start.
func TestTunWithAnIPv6AddressIsNeverUnder1280(t *testing.T) {
	for _, c := range []struct {
		hybrid    bool
		mtu, want int
	}{{false, 576, 1280}, {false, 1279, 1280}, {false, 1400, 1400}, {true, 576, 576}} {
		if in := gen_tunInbound(gen_must(t, &model.Profile{}, Options{MixedPort: 7890, TunEnabled: true, Hybrid: c.hybrid, TunMTU: c.mtu})); in["mtu"] != c.want {
			t.Errorf("hybrid %v, mtu %d: %v, want %d", c.hybrid, c.mtu, in["mtu"], c.want)
		}
	}
}

// A connection named for list downloads and deleted since stopped the core: "detour not found".
func TestADeletedDownloadExitIsNotNamed(t *testing.T) {
	p := &model.Profile{Endpoints: []model.Endpoint{{ID: "v", Name: "v", Engine: model.EngineSingBox, Protocol: "trojan", Enabled: true, Server: "203.0.113.9", Port: 443, Params: map[string]any{"password": "x"}}},
		Groups:       []model.Group{{ID: "g", Name: "g", Type: model.GroupURLTest, Members: []string{"v"}}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "l", Enabled: true, Outbound: "v", Source: "https://lists.example/a.srs"}}}
	for in, want := range map[string]string{"gone": "direct", "": "direct", "direct": "direct", "v": "v", "g": "g"} {
		b, _ := json.Marshal(gen_must(t, p, Options{MixedPort: 7890, RuleSetDetour: in}).Config)
		if !strings.Contains(string(b), `"download_detour":"`+want+`"`) {
			t.Errorf("%q: want a download through %s in %s", in, want, b)
		}
	}
}

// TestTunHybridStaysV4Only: in HYBRID mode the kernel PBR plane owns IPv6 (fwmark rules +
// KernelExcludeV6 route_exclude), so the TUN must stay v4-only — adding a v6 TUN address would
// double-route what the kernel already steers. (Pure-tun mode is dual-stack; see above.)
func TestTunHybridStaysV4Only(t *testing.T) {
	p := &model.Profile{}
	in := gen_tunInbound(gen_must(t, p, Options{MixedPort: 7890, TunEnabled: true, Hybrid: true}))
	if in == nil {
		t.Fatal("hybrid + TunEnabled but no tun inbound")
	}
	if a, _ := in["address"].([]string); len(a) != 1 || a[0] != "172.31.3.1/30" {
		t.Errorf("hybrid tun address = %v, want the v4-only [172.31.3.1/30] (kernel plane owns v6)", in["address"])
	}
}
