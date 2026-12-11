package pbr

import (
	"strings"
	"testing"
)

// OPUS-D28: since 7912769d the nat jump to WH_FAKEIP names no interface, and the mangle chain that
// sets a list's mark is jumped from PREROUTING for every ingress too (the FakeIP address sits in the
// list's set). A packet arriving on the WAN (or from a tunnel peer) addressed to a live fake is
// therefore marked and DNATed to the real address, then routed into the list's tunnel: the router
// relays non-LAN senders. Before the commit the jump carried -i <LAN>. The refusals (REJECT, gap
// DROP) may stay interface-free; the DNAT must not take packets from the WAN.
func TestOpusD28FakeIPDNATFromWAN(t *testing.T) {
	pl, io := fakeIPPlan(t, true), fakeIPOptions()
	io.WanIface = "eth3"
	script := pl.RenderKeeneticScript(Options{}, io)
	jump := "PREROUTING -d " + FakeIPPrefix + " -j " + FakeIPChain
	guard := "PREROUTING -i eth3 -d " + FakeIPPrefix + " -j RETURN"
	if strings.Contains(script, "-I "+jump) && !strings.Contains(script, guard) {
		t.Fatalf("nat PREROUTING sends WAN ingress to %s (no -i, no WAN RETURN):\n%s", FakeIPChain, fakeIPLines(script))
	}
}

func fakeIPLines(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, FakeIPPrefix) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
