package pbr

import (
	"strings"
	"testing"
)

// OPUS-D29: the D28 fix is a deny-list of ingress devices (the ONE uplink probeWANInterface picked:
// the highest-metric default, plus the plan's tunnels) above an interface-free jump into WH_FAKEIP.
// Any other outside-facing device still reaches the DNAT: a second ISP or LTE uplink, the IPoE side
// of a PPPoE WAN (ppp0 is the default, ethN carries the provider's LAN), a Keenetic tunnel no list
// uses. A sender there that targets a mapped fake is marked (the fake is in the list's set), DNATed
// and, through NDM's "ctstate DNAT" FORWARD accept, relayed into the list's tunnel.
func TestOpusD29FakeIPDNATFromSecondUplink(t *testing.T) {
	pl, io := fakeIPPlan(t, true), fakeIPOptions()
	io.WanIface = "eth3"
	script := pl.RenderKeeneticScript(Options{}, io)
	for _, ingress := range []string{"ppp0", "usb0", "eth2.4"} {
		if fakeIPJumpReaches(script, ingress) {
			t.Errorf("a packet arriving on %s to a FakeIP address is sent to %s:\n%s", ingress, FakeIPChain, fakeIPLines(script))
		}
	}
	// The LAN must still reach it (Home and a segment created after the Apply).
	for _, lan := range []string{"br0", "br3", "br7"} {
		if !fakeIPJumpReaches(script, lan) {
			t.Errorf("LAN %s no longer reaches %s:\n%s", lan, FakeIPChain, fakeIPLines(script))
		}
	}
}

// fakeIPJumpReaches evaluates the nat PREROUTING rules the program inserts for the FakeIP range
// (inserted with -I, so a later line stands above an earlier one) for a packet arriving on iface.
func fakeIPJumpReaches(script, iface string) bool {
	var rules []string // top first
	for _, l := range strings.Split(script, "\n") {
		i := strings.LastIndex(l, "iptables -t nat -I PREROUTING ")
		if i < 0 || !strings.Contains(l, FakeIPPrefix) {
			continue
		}
		rules = append([]string{l[i+len("iptables -t nat -I "):]}, rules...)
	}
	for _, r := range rules {
		f := strings.Fields(r)
		in := ""
		for k := 0; k+1 < len(f); k++ {
			if f[k] == "-i" {
				in = f[k+1]
			}
		}
		if in != "" && in != iface && !(strings.HasSuffix(in, "+") && strings.HasPrefix(iface, strings.TrimSuffix(in, "+"))) {
			continue
		}
		return strings.HasSuffix(r, "-j "+FakeIPChain)
	}
	return false
}
