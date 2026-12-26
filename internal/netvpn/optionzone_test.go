package netvpn

import (
	"slices"
	"strings"
	"testing"
)

// optionZones is a firewall carried over from an older OpenWrt: a zone's networks are one `option
// network 'wan wan6'`, which `uci show` prints as a single quoted value and the firewall splits on
// the space. An element of a LIST is one name and is not split.
const optionZones = `firewall.@zone[0]=zone
firewall.@zone[0].name='lan'
firewall.@zone[0].network='lan'
firewall.@zone[1]=zone
firewall.@zone[1].name='wan'
firewall.@zone[1].network='wan wan6'
firewall.@zone[1].device='tun0 tun1'
firewall.@zone[1].masq='1'
`

// firewallMembers reads a zone's list the way fw3 and fw4 do: one value is split on spaces, the
// elements of a list are names as they are.
func firewallMembers(t *testing.T, fw, key string) []string {
	t.Helper()
	for _, ln := range strings.Split(fw, "\n") {
		if rhs, ok := strings.CutPrefix(ln, "firewall."+key+"="); ok {
			v := splitUCIValues(rhs)
			if len(v) == 1 {
				return strings.Fields(v[0])
			}
			return v
		}
	}
	return nil
}

// `uci add_list` on such an option makes a list of its whole text and the new name, 'wan wan6' and
// 'wr_abc': no network is called "wan wan6", so the reload took the WAN out of its zone, and with it
// the masquerading of the whole house.
func TestAttachKeepsAZoneWrittenAsOneOption(t *testing.T) {
	sim := newUCISim(liveUCIShow, optionZones)
	p, err := BuildPlanFor(simTunnel(), testRouterProtos, "wan", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := p.Apply(sim); err != nil || !res.Applied {
		t.Fatalf("apply: %v, applied %v", err, res.Applied)
	}
	if got := firewallMembers(t, sim.saved("firewall"), "@zone[1].network"); !slices.Equal(got, []string{"wan", "wan6", "wr_abc"}) {
		t.Errorf("the wan zone holds %q after the attach\n%s", got, sim.saved("firewall"))
	}

	b, err := BuildDeviceBinding("awgu0", "wan", sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	if res, err := b.Apply(sim); err != nil || !res.Applied {
		t.Fatalf("bind: %v, applied %v", err, res.Applied)
	}
	if got := firewallMembers(t, sim.saved("firewall"), "@zone[1].device"); !slices.Equal(got, []string{"tun0", "tun1", "awgu0"}) {
		t.Errorf("the wan zone holds devices %q after the bind\n%s", got, sim.saved("firewall"))
	}
}

// optionUCI is a uciSim whose one-value members are options: `uci del_list` leaves those alone and
// succeeds.
type optionUCI struct{ *uciSim }

func (o optionUCI) Run(in, name string, args ...string) (string, error) {
	if edit, ok := strings.CutPrefix(args[len(args)-1], "uci del_list firewall."); ok {
		key, _, _ := strings.Cut(edit, "=")
		for _, ln := range o.staged["firewall"] {
			if rhs, ok := strings.CutPrefix(ln, "firewall."+key+"="); ok && len(splitUCIValues(rhs)) == 1 {
				return "", nil
			}
		}
	}
	return o.uciSim.Run(in, name, args...)
}

// `uci del_list` does nothing to an option that is not a list, so the member stayed, and the removal
// was refused as not clean on every attempt.
func TestDetachFromAZoneWrittenAsOneOption(t *testing.T) {
	for option, left := range map[string][]string{"wan wan6 wr_abc": {"wan", "wan6"}, "wr_abc": nil} {
		sim := newUCISim(liveUCIShow, liveFirewallShow)
		if _, _, err := sim.apply(t, simTunnel()); err != nil {
			t.Fatal(err)
		}
		sim.committed["firewall"] = strings.Split(strings.TrimSpace(strings.Replace(optionZones, "wan wan6", option, 1)), "\n")
		sim.staged["firewall"] = slices.Clone(sim.committed["firewall"])
		p, err := BuildRemovalPlan("wr_abc", sim.show("network"), sim.show("firewall"))
		if err != nil {
			t.Fatal(err)
		}
		if res, err := p.Apply(optionUCI{sim}); err != nil || !res.Applied {
			t.Errorf("option %q: remove: %v, applied %v", option, err, res.Applied)
			continue
		}
		if got := firewallMembers(t, sim.saved("firewall"), "@zone[1].network"); !slices.Equal(got, left) {
			t.Errorf("option %q: the zone holds %q after the removal, want %q", option, got, left)
		}
	}
}
