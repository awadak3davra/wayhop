package pbr

import (
	"strings"
	"testing"
)

// The router's own questions to its upstream pass by the core's redirect, whichever program asks; without
// a TUN there is no redirect and no chain.
func TestTheRoutersOwnQuestionsPassByTheRedirect(t *testing.T) {
	pl := &Plan{Table: "wayhop", Mask: 0xff0000}
	if nft := pl.RenderNft(); strings.Contains(nft, "wr_dns_out") {
		t.Fatalf("no TUN, no redirect to pass by:\n%s", nft)
	}
	pl.CoreTun = "wh-tun"
	want := []string{
		"type nat hook output priority mangle - 1; policy accept;", // the core's own is at mangle: not a tie
		"oifname \"lo\" return",
		"meta l4proto != { tcp, udp } return",
		"th dport != 53 return",
		"meta nfproto ipv4 dnat ip to ip daddr",
		"meta nfproto ipv6 dnat ip6 to ip6 daddr",
	}
	var got []string
	for _, l := range strings.Split(nftChain(t, pl.RenderNft(), "wr_dns_out"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			got = append(got, l)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("chain:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
