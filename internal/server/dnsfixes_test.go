package server

import (
	"strings"
	"testing"

	"wayhop/internal/nativedns"
)

// A redirect that leaves a LAN bridge out, or is for IPv4 alone on a LAN that also has IPv6, shuts
// nothing for the client that uses the way left open.
func TestFirewallShutsLAN53(t *testing.T) {
	for _, tc := range []struct {
		name string
		ep   nativedns.EffectivePath
		want bool
	}{
		{"redirect, nothing left open", nativedns.EffectivePath{Hijack53: true}, true},
		{"no redirect", nativedns.EffectivePath{}, false},
		{"firewall unread", nativedns.EffectivePath{Hijack53: true, RulesUnknown: true}, false},
		{"a LAN bridge the redirect does not see", nativedns.EffectivePath{Hijack53: true, Hijack53Gaps: []string{"br1"}}, false},
		{"plain DNS open over IPv6", nativedns.EffectivePath{Hijack53: true, IPv6Gaps: []string{nativedns.GapPlain53}}, false},
		{"only DoT open over IPv6", nativedns.EffectivePath{Hijack53: true, IPv6Gaps: []string{nativedns.GapDoT}}, true},
	} {
		if got := firewallShutsLAN53(tc.ep); got != tc.want {
			t.Errorf("%s: firewallShutsLAN53 = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The answer that decides whether a chain write is rolled back must come from dnsmasq. Another
// resolver holding 127.0.0.1:53 answered for it while dnsmasq, on the LAN address, answered nothing.
func TestDnsmasqListeners(t *testing.T) {
	other := nativedns.DNSListener{Proto: "udp", Addr: "127.0.0.1:53", Process: "ndnproxy"}
	own := nativedns.DNSListener{Proto: "udp", Addr: "10.66.0.1:53", Process: "dnsmasq"}
	if addr := nativedns.ListenerProbeAddr(dnsmasqListeners([]nativedns.DNSListener{other, own})); addr != "10.66.0.1:53" {
		t.Errorf("asked %q, want dnsmasq's own address", addr)
	}
	// A listing that names no process, or no dnsmasq, is read as before.
	unnamed := []nativedns.DNSListener{{Proto: "udp", Addr: "0.0.0.0:53"}}
	if addr := nativedns.ListenerProbeAddr(dnsmasqListeners(unnamed)); addr != "127.0.0.1:53" {
		t.Errorf("asked %q, want the listener there is", addr)
	}
	if got := dnsmasqListeners([]nativedns.DNSListener{other}); len(got) != 1 {
		t.Errorf("with no dnsmasq named the listing is kept whole: %+v", got)
	}
}

func TestChainWarnings_NamesFilesThisPageDoesNotRead(t *testing.T) {
	rows := []nativedns.ChainRow{{Address: "10.9.0.1", Iface: "nwg1"}}
	plan := nativedns.ChainPlan{Included: []string{"servers-file=/opt/etc/upstreams.list"}}
	got := strings.Join(chainWarnings(rows, plan, nativedns.Answering{Plane: nativedns.PlaneNative, Process: "dnsmasq"}, 5353), " | ")
	if !strings.Contains(got, "servers-file=/opt/etc/upstreams.list") || !strings.Contains(got, "stays in dnsmasq's chain") {
		t.Errorf("the review does not name the included file: %s", got)
	}
	if quiet := strings.Join(chainWarnings(rows, nativedns.ChainPlan{}, nativedns.Answering{Plane: nativedns.PlaneNative, Process: "dnsmasq"}, 5353), " | "); strings.Contains(quiet, "other files this page does not") {
		t.Errorf("warned with nothing included: %s", quiet)
	}
}
