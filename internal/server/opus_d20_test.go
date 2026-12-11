package server

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// OPUS-D20 #1. On KeeneticOS the Apply review reads the DNS plane with TUN on in every mode
// (dnsPlaneTUN), so a leading fakeip server is taken as the default resolver and every tunnelled list
// with no DNS rule is judged "coherent" (fakeip sends no query). On a core-free KeeneticOS plan there is
// no core and no TUN: WayHop's own resolver answers clients with DefaultServer(false), here a DoH
// server dialled DIRECT, so the tunnelled list's lookups leave from the WAN address and the review
// says nothing.
func TestOpusD20_KeeneticCoreFreeFakeIPDefaultHidesDirectLookups(t *testing.T) {
	p := model.Profile{
		Endpoints: []model.Endpoint{{ID: "wg1", Name: "wg1", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "198.51.100.20", Port: 51820, Enabled: true,
			Params: map[string]any{"private_key": "k", "peer_public_key": "pk"}}},
		RoutingLists: []model.RoutingList{{ID: "list-1", Name: "list-1", Outbound: "wg1", Enabled: true,
			Manual: []string{"203.0.113.0/24"}}},
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true,
			Servers: []model.DNSServer{
				{Tag: "fake", Type: "fakeip", Inet4Range: "198.18.0.0/15", Enabled: true},
				{Tag: "cf", Type: "https", Server: "1.1.1.1", Path: "/dns-query", Enabled: true},
			}},
	}
	// Precondition: this profile runs no core on KeeneticOS (the native resolver carries the plane).
	c := config.Default()
	c.RoutingMode = "fast"
	if r := keenetic.CoreReasons(&p, keenetic.RoutePlanes{NativeResolver: keeneticNativeResolver(*c)}); len(r) != 0 {
		t.Fatalf("fixture must be core-free on KeeneticOS, core reasons: %v", r)
	}
	if def := p.DNS.DefaultServer(false); def == nil || def.Tag != "cf" {
		t.Fatalf("the native resolver's upstream must be cf, got %+v", def)
	}
	caps := platform.Capabilities{Platform: string(platform.Keenetic), Accel: platform.Accel{Kind: "ppe", HW: true}}
	// Control: the same plane without the fakeip server (same resolver answering) is reported.
	q := p
	dns := *p.DNS
	dns.Servers = dns.Servers[1:]
	q.DNS = &dns
	if got := opusD20DNSExitFindings(t, q, c, caps); len(got) == 0 {
		t.Fatalf("control: a direct DoH default for a tunnelled list must be reported")
	}
	if got := opusD20DNSExitFindings(t, p, c, caps); len(got) == 0 {
		t.Errorf("list-1 is tunnelled through wg1 but every lookup goes to cf directly over the WAN; the review raised nothing")
	}
}

// OPUS-D20 #2. A KeeneticOS FakeIP list (RoutingList.FakeIP, fast mode): dnsmasq sends its names only
// to WayHop's FakeIP resolver (render_ipset.go `server=/names/127.0.0.1#5359`), which asks the real
// address through the list's own device. No lookup for those names leaves by the WAN. The DNS audit
// does not know the list's FakeIP zone, sees a tunnelled list with no DNS rule and a plaintext direct
// default, and refuses Apply with "the lookup names the destination before the traffic enters the
// tunnel" - false for that list, and the refusal cannot be acknowledged away.
func TestOpusD20_KeeneticFakeIPListIsNotAPlaintextLeak(t *testing.T) {
	p := model.Profile{
		Endpoints: []model.Endpoint{{ID: "wg1", Name: "wg1", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "198.51.100.20", Port: 51820, Enabled: true,
			Params: map[string]any{"private_key": "k", "peer_public_key": "pk"}}},
		RoutingLists: []model.RoutingList{{ID: "list-1", Name: "list-1", Outbound: "wg1", Enabled: true, FakeIP: true,
			Manual: []string{"example.com"}}},
		DNS: &model.DNSSettings{Enabled: true, Final: "plain",
			Servers: []model.DNSServer{{Tag: "plain", Type: "udp", Server: "198.51.100.53", Enabled: true}}},
	}
	c := config.Default()
	c.RoutingMode = "fast"
	planes := keenetic.RoutePlanes{DomainsViaDNSMasq: true, ListsViaIpset: true, NativeResolver: keeneticNativeResolver(*c)}
	if r := keenetic.CoreReasons(&p, planes); len(r) != 0 {
		t.Fatalf("fixture must be core-free on a KeeneticOS router with the kernel plane, core reasons: %v", r)
	}
	caps := platform.Capabilities{Platform: string(platform.Keenetic), Accel: platform.Accel{Kind: "ppe", HW: true}}
	for _, f := range opusD20DNSExitFindings(t, p, c, caps) {
		if f.Blocks == platform.BlocksApply {
			t.Errorf("a FakeIP list's names are resolved through its own tunnel; Apply refused with %s: %s", f.Code, f.Detail)
		}
	}
}

// opusD20DNSExitFindings is the review's DNS-path findings (every code, encrypted mismatch included).
func opusD20DNSExitFindings(t *testing.T, p model.Profile, c *config.Config, caps platform.Capabilities) []Finding {
	t.Helper()
	if err := p.Validate(); err != nil {
		t.Fatalf("fixture must be a valid profile: %v", err)
	}
	s := opshandlers_server(t)
	var out []Finding
	for _, f := range foldFindings(evaluatePlanFindings(platform.CapabilitySet{}, s.preflightFor(*c, p, caps, platform.OffloadState{})), nil) {
		switch f.Code {
		case "DNS_PATH_EXPOSED", "DNS_PATH_MISMATCH", "DNS_EXIT_MISMATCH_ENCRYPTED", "DNS_KILLSWITCH_LEAK":
			out = append(out, f)
		}
	}
	return out
}
