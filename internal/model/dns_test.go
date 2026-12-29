package model

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestProfileDNSNilByteIdentical is the backward-compat guarantee: a Profile with no DNS plane
// marshals WITHOUT a "dns" key (pointer + omitempty), so every existing profile is byte-identical.
func TestProfileDNSNilByteIdentical(t *testing.T) {
	p := Profile{
		Endpoints: []Endpoint{{ID: "nl", Engine: EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true}},
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "\"dns\"") {
		t.Fatalf("a nil DNS plane must not emit a \"dns\" key, got: %s", b)
	}
	var back Profile
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if back.DNS != nil {
		t.Errorf("nil DNS must round-trip as nil, got %+v", back.DNS)
	}
}

// dnsBase builds a valid Profile skeleton (an enabled external endpoint, a failover group ending in
// direct, and a routing list) so DNS detours/rule_sets have something to resolve against.
func dnsBase(dns *DNSSettings) *Profile {
	return &Profile{
		Endpoints:    []Endpoint{{ID: "nl", Engine: EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true}},
		Groups:       []Group{{ID: "grp", Members: []string{"nl", "direct"}}},
		RoutingLists: []RoutingList{{ID: "ru-list", Manual: []string{"example.ru"}, Outbound: "direct", Enabled: true}},
		DNS:          dns,
	}
}

// TestValidateDNS_DecoupledFromProfile: ValidateDNS gates on DNS-plane correctness ONLY — it accepts a
// valid DNS plane even when an unrelated part of the profile is structurally broken (a routing list
// pointing at a missing endpoint, as the demo seed does), yet still rejects a genuinely bad DNS plane.
// This is what lets the DNS section save without being blocked by pre-existing profile issues.
func TestValidateDNS_DecoupledFromProfile(t *testing.T) {
	p := dnsBase(&DNSSettings{
		Enabled: true,
		Servers: []DNSServer{{Tag: "dns_secure", Type: "https", Server: "1.1.1.1", Detour: "grp", Enabled: true}, {Tag: "dns_local", Type: "local", Enabled: true}},
		Final:   "dns_secure", Strategy: "ipv4_only", LeakProof: true,
	})
	// Corrupt an UNRELATED plane: a routing list routed via a non-existent endpoint. Whole-profile
	// Validate must reject this; ValidateDNS must NOT care.
	p.RoutingLists = append(p.RoutingLists, RoutingList{ID: "rl-broken", Manual: []string{"x.example"}, Outbound: "ghost-endpoint", Enabled: true})
	if err := p.Validate(); err == nil {
		t.Fatal("whole-profile Validate should reject a routing list with a dangling outbound")
	}
	if err := p.ValidateDNS(); err != nil {
		t.Fatalf("ValidateDNS must ignore the unrelated routing-list breakage, got: %v", err)
	}
	// But a real DNS fault (leak-proof + plaintext final) is still caught.
	p.DNS.Servers = append(p.DNS.Servers, DNSServer{Tag: "leaky", Type: "udp", Server: "8.8.8.8", Enabled: true})
	p.DNS.Final = "leaky"
	if err := p.ValidateDNS(); err == nil {
		t.Fatal("ValidateDNS must still reject a leak-proof plane with a plaintext final")
	}
}

func TestValidateDNS_SecureFailoverAware(t *testing.T) {
	// The secure, failover-aware default: DoH pinned by IP, detour = the failover group (rides the
	// tunnel while up, falls to direct-DoH when all VPN down), local for in-country, leak-proof.
	dns := &DNSSettings{
		Enabled: true,
		Servers: []DNSServer{
			{Tag: "secure", Type: "https", Server: "1.1.1.1", Detour: "grp", Enabled: true},
			{Tag: "secure_bk", Type: "https", Server: "9.9.9.9", Detour: "grp", Enabled: true},
			{Tag: "local", Type: "local", Enabled: true},
		},
		Rules:     []DNSRule{{ID: "ru", RuleSets: []string{"ru-list"}, Server: "local"}},
		Final:     "secure",
		Strategy:  "ipv4_only",
		LeakProof: true,
	}
	if err := dnsBase(dns).Validate(); err != nil {
		t.Fatalf("valid secure failover-aware DNS rejected: %v", err)
	}
}

// A resolver stored with the tag "reject" before that tag was reserved still validates: the
// reservation is enforced where DNS settings are written, so it cannot fail every Apply of a
// profile that already holds one.
func TestValidateDNS_AStoredRejectTagStillValidates(t *testing.T) {
	dns := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "reject", Type: "local"}}}
	if err := dnsBase(dns).Validate(); err != nil {
		t.Errorf("a stored resolver tagged reject fails validation, and with it every Apply: %v", err)
	}
}

func TestValidateDNS_Errors(t *testing.T) {
	srv := func(s ...DNSServer) *DNSSettings { return &DNSSettings{Enabled: true, Servers: s} }
	cases := []struct {
		name string
		dns  *DNSSettings
		want string
	}{
		{"unknown type", srv(DNSServer{Tag: "a", Type: "doh"}), "unknown type"},
		{"duplicate tag", srv(DNSServer{Tag: "a", Type: "local"}, DNSServer{Tag: "a", Type: "local"}), "duplicate server tag"},
		{"empty tag", srv(DNSServer{Tag: "", Type: "local"}), "empty tag"},
		{"network server needs address", srv(DNSServer{Tag: "a", Type: "https", Server: ""}), "empty server address"},
		{"hostname needs bootstrap", srv(DNSServer{Tag: "a", Type: "https", Server: "cloudflare-dns.com"}), "needs a bootstrap"},
		// Not a host at all: said as such, before the bootstrap question, bootstrap or not.
		{"server with spaces", srv(DNSServer{Tag: "a", Type: "https", Server: "not a host!!", DomainResolver: "b"}), "not an IP address or a host name"},
		{"server as a URL", srv(DNSServer{Tag: "a", Type: "https", Server: "https://dns.google/dns-query"}), "not an IP address or a host name"},
		{"server with a port", srv(DNSServer{Tag: "a", Type: "udp", Server: "8.8.8.8:53"}), "not an IP address or a host name"},
		{"fakeip needs range", srv(DNSServer{Tag: "a", Type: "fakeip"}), "needs an inet4_range"},
		{"fakeip range must be a CIDR not a bare IP", srv(DNSServer{Tag: "a", Type: "fakeip", Inet4Range: "198.18.0.1"}), "must be a CIDR"},
		{"leakproof rejects plaintext", &DNSSettings{Enabled: true, LeakProof: true, Servers: []DNSServer{{Tag: "a", Type: "udp", Server: "8.8.8.8"}}}, "not allowed with leak protection"},
		{"fakeip requires independent_cache", &DNSSettings{Enabled: true, FakeIP: true}, "requires independent_cache"},
		{"unknown strategy", &DNSSettings{Enabled: true, Strategy: "fastest"}, "unknown strategy"},
		{"final unknown tag", &DNSSettings{Enabled: true, Final: "ghost", Servers: []DNSServer{{Tag: "a", Type: "local"}}}, "final \"ghost\" is not a defined"},
		{"leakproof final must be encrypted", &DNSSettings{Enabled: true, LeakProof: true, Final: "loc", Servers: []DNSServer{{Tag: "loc", Type: "local"}}}, "ENCRYPTED final"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := dnsBase(c.dns).Validate()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestValidateDNSTakesAnIPv6AddressInBracketsWithoutABootstrap(t *testing.T) {
	if err := dnsBase(&DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "https", Server: " [2001:db8::7] ", Enabled: true}}}).Validate(); err != nil {
		t.Error(err)
	}
}

// TestValidateDNS_RejectsReferenceToDisabledServer guards against silently dropped references. The generator DROPS a
// disabled server and, silently, any `final` or enabled rule that named it — so an enabled reference
// to a disabled resolver has to be refused at save, not discovered as broken resolution. A disabled
// rule, or an unreferenced disabled server, stays fine.
func TestValidateDNS_RejectsReferenceToDisabledServer(t *testing.T) {
	pair := func() []DNSServer {
		return []DNSServer{
			{Tag: "off", Type: "https", Server: "1.1.1.1", Enabled: false},
			{Tag: "on", Type: "local", Enabled: true},
		}
	}

	finalOff := &DNSSettings{Enabled: true, Servers: pair(), Final: "off"}
	if err := dnsBase(finalOff).Validate(); err == nil || !strings.Contains(err.Error(), `final "off" targets a disabled server`) {
		t.Fatalf("final on a disabled server must be rejected: got %v", err)
	}

	ruleOff := &DNSSettings{Enabled: true, Servers: pair(), Final: "on",
		Rules: []DNSRule{{ID: "r", GeoSite: []string{"cn"}, Server: "off"}}}
	if err := dnsBase(ruleOff).Validate(); err == nil || !strings.Contains(err.Error(), `rule "r": server "off" is a disabled resolver`) {
		t.Fatalf("an enabled rule on a disabled server must be rejected: got %v", err)
	}

	// A DISABLED rule targeting the disabled server is inert on both sides — allowed.
	bothOff := &DNSSettings{Enabled: true, Servers: pair(), Final: "on",
		Rules: []DNSRule{{ID: "r", GeoSite: []string{"cn"}, Server: "off", Disabled: true}}}
	if err := dnsBase(bothOff).Validate(); err != nil {
		t.Fatalf("a disabled rule on a disabled server should be inert, got %v", err)
	}

	// A disabled server nobody references is a saved-but-inactive draft — allowed.
	unref := &DNSSettings{Enabled: true, Servers: pair(), Final: "on"}
	if err := dnsBase(unref).Validate(); err != nil {
		t.Fatalf("an unreferenced disabled server should be fine, got %v", err)
	}
}

func TestValidateDNS_RuleAndDetourResolution(t *testing.T) {
	// hostname WITH a bootstrap resolver is fine.
	okBoot := &DNSSettings{Enabled: true, Servers: []DNSServer{
		{Tag: "boot", Type: "https", Server: "1.1.1.1", Enabled: true},
		{Tag: "byhost", Type: "https", Server: "dns.google", DomainResolver: "boot", Enabled: true},
	}}
	if err := dnsBase(okBoot).Validate(); err != nil {
		t.Fatalf("hostname+bootstrap rejected: %v", err)
	}
	// detour to a non-existent id fails.
	badDetour := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: "ghost"}}}
	if err := dnsBase(badDetour).Validate(); err == nil || !strings.Contains(err.Error(), "detour \"ghost\" does not resolve") {
		t.Fatalf("bad detour: got %v", err)
	}
	// detour "block" is a route ACTION (reject) in sing-box >=1.12, not an outbound: the generator
	// emits a DNS detour verbatim, so this would be a dangling dns.servers[].detour="block" that
	// sing-box check FATALs on (bricking all routing). isBuiltin alone would accept it.
	blockDetour := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: OutboundBlock, Enabled: true}}}
	if err := dnsBase(blockDetour).Validate(); err == nil || !strings.Contains(err.Error(), "route action (reject)") {
		t.Fatalf("block detour must be rejected: got %v", err)
	}
	// detour "direct" (a real builtin outbound) stays valid.
	directDetour := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "https", Server: "1.1.1.1", Detour: OutboundDirect, Enabled: true}}}
	if err := dnsBase(directDetour).Validate(); err != nil {
		t.Fatalf("direct detour must stay valid: %v", err)
	}
	// rule referencing an undefined server tag fails.
	badRule := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "local"}}, Rules: []DNSRule{{ID: "r", GeoSite: []string{"cn"}, Server: "nope"}}}
	if err := dnsBase(badRule).Validate(); err == nil || !strings.Contains(err.Error(), "not a defined tag") {
		t.Fatalf("bad rule server: got %v", err)
	}
	// rule_set that isn't a routing list fails.
	badSet := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "local"}}, Rules: []DNSRule{{ID: "r", RuleSets: []string{"nl"}, Server: "a"}}}
	if err := dnsBase(badSet).Validate(); err == nil || !strings.Contains(err.Error(), "is not a routing list") {
		t.Fatalf("bad rule_set: got %v", err)
	}
	// reject-action rule with a matcher is fine (DNS-level adblock).
	adblock := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "local"}}, Rules: []DNSRule{{ID: "b", RuleSets: []string{"ru-list"}, Server: "reject"}}}
	if err := dnsBase(adblock).Validate(); err != nil {
		t.Fatalf("reject rule rejected: %v", err)
	}
	// condition-less rule fails (would shadow everything).
	noMatch := &DNSSettings{Enabled: true, Servers: []DNSServer{{Tag: "a", Type: "local"}}, Rules: []DNSRule{{ID: "c", Server: "a"}}}
	if err := dnsBase(noMatch).Validate(); err == nil || !strings.Contains(err.Error(), "no match condition") {
		t.Fatalf("condition-less rule: got %v", err)
	}
}
