package nativedns

import (
	"slices"
	"testing"
)

// dnsmasq pointed at WayHop's own resolver, as Review advises on OpenWrt, was read as a plaintext
// upstream on the provider's line, and the DNS page warned that the provider reads every lookup.
func TestReadUCI_LoopbackForwardIsOnThisRouter(t *testing.T) {
	const out = `dhcp.@dnsmasq[0]=dnsmasq
dhcp.@dnsmasq[0].noresolv='1'
dhcp.@dnsmasq[0].server='127.0.0.1#5353' '::1#5335' '192.0.2.7' '127.0.0.1'
`
	nd := ReadUCI("", out)
	want := []NativeResolver{
		{Kind: KindLocal, Address: "127.0.0.1", Port: 5353, Tier: TierWANEnc, Source: "dnsmasq.server"},
		{Kind: KindLocal, Address: "::1", Port: 5335, Tier: TierWANEnc, Source: "dnsmasq.server"},
		{Kind: KindPlain, Address: "192.0.2.7", Tier: TierFallback, Source: "dnsmasq.server"},
		{Kind: KindPlain, Address: "127.0.0.1", Tier: TierFallback, Source: "dnsmasq.server"},
	}
	if !slices.Equal(nd.Resolvers, want) {
		t.Fatalf("resolvers = %+v, want %+v", nd.Resolvers, want)
	}
	plan := RenderUCI(nd)
	for _, ref := range []string{"127.0.0.1#5353", "::1#5335", "192.0.2.7"} {
		if !slices.Contains(plan, "uci add_list dhcp.@dnsmasq[0].server='"+ref+"'") {
			t.Errorf("the write-back loses the forward to %s: %q", ref, plan)
		}
	}
}
