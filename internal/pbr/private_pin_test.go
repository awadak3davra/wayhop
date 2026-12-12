package pbr

import (
	"errors"
	"strings"
	"testing"
)

func pinPlan() *Plan {
	return &Plan{Table: "wayhop_pbr", Mask: 0x00ff0000,
		Egresses: []Egress{{Tag: "direct", Kind: EgressWAN, Mark: 0x10000, Table: 254},
			{Tag: "wg1", Kind: EgressInterface, Iface: "wr_wg1", Mark: 0x20000, Table: 151},
			{Tag: "blk", Kind: EgressBlackhole, Mark: 0x30000, Table: 152}},
		Zones: []Zone{{Name: "list_media", EgressTag: "wg1", Mark: 0x20000, V4: []string{"203.0.113.0/24"}, V6: []string{"2001:db8:7::/48"}}},
	}
}

// TestPrivatePinScoped: the nft plane pins private destinations to main only for packets carrying one
// of its marks, so foreign routing (netifd ip4table, mwan3, the pbr package) still decides for
// everything the plane never marked. Marked traffic meets the pin at the same point as before.
func TestPrivatePinScoped(t *testing.T) {
	pl := pinPlan()
	ip := pl.RenderIP(Options{})
	join := strings.Join(ip, "\n")
	for _, c := range append(append([]string(nil), planePrivateV4...), planePrivateV6...) {
		fam := "ip"
		if strings.Contains(c, ":") {
			fam = "ip -6"
		}
		for _, m := range []string{"0x00010000", "0x00020000", "0x00030000"} {
			want := fam + " rule add to " + c + " fwmark " + m + "/0x00ff0000 lookup main priority 146"
			if !strings.Contains(join, want+"\n") {
				t.Errorf("missing %q\n%s", want, join)
			}
		}
	}
	pin, egress := -1, -1
	for i, l := range ip {
		// No rule of this plane takes a private destination to main without a mark, except the unpin
		// guard (suppress_prefixlength 0), which needs no fwmark by design.
		if strings.Contains(l, " lookup main") && !strings.Contains(l, " fwmark ") && !strings.Contains(l, "suppress_prefixlength") {
			t.Errorf("unscoped main-table rule: %q", l)
		}
		if pin < 0 && strings.Contains(l, " lookup main priority 146") {
			pin = i
		}
		if egress < 0 && strings.HasPrefix(l, "ip rule add fwmark ") {
			egress = i
		}
	}
	if pin < 0 || egress < 0 || pin > egress {
		t.Errorf("the pin (%d) must be installed before the egress rules (%d)", pin, egress)
	}
	// The pin's priority sits between the unpin carve-out and the egress rules, and never on the
	// legacy RulePref-3..-1, where an older build's del (no fwmark: a wildcard) would remove it.
	var opt Options
	opt.withDefaults()
	if p := privatePinPref(opt); p <= unpinRoutePref(opt) || p >= opt.RulePref {
		t.Errorf("pin pref %d outside (%d, %d)", p, unpinRoutePref(opt), opt.RulePref)
	}
	for _, x := range append(privateExcludes(opt), privateExcludesV6(opt)...) {
		if x.Priority == privatePinPref(opt) {
			t.Errorf("pin pref %d collides with legacy %s", x.Priority, x.CIDR)
		}
	}
	// Teardown removes exactly what was added.
	down := strings.Join(pl.ipTeardown(Options{}), "\n")
	for _, l := range ip {
		if strings.Contains(l, " lookup main priority 146") {
			if del := strings.Replace(l, " rule add ", " rule del ", 1); !strings.Contains(down, del) {
				t.Errorf("teardown lacks %q", del)
			}
		}
	}
}

// TestPrivatePinScopedDirectAndV4Only: the device-scoped direct names' mark is pinned too, and a
// v4-only plan still emits no ip -6 command.
func TestPrivatePinScopedDirectAndV4Only(t *testing.T) {
	pl := pinPlan()
	pl.Zones[0].V6 = nil
	join := strings.Join(pl.RenderIP(Options{}), "\n")
	if strings.Contains(join, "ip -6") {
		t.Errorf("v4-only plan emitted ip -6:\n%s", join)
	}
	plan := pinPlan()
	plan.Zones = append(plan.Zones, Zone{Name: "list_kid_direct", EgressTag: "direct", Mark: 0x10000,
		SrcScoped: true, SrcV4: []string{"192.168.1.50/32"}, Domains: []string{"example.com"}})
	if !plan.scopedDirectNames() {
		t.Fatal("setup: no device-scoped direct names")
	}
	want := "ip rule add to 10.0.0.0/8 fwmark " + hexMark(ScopedDirectMark) + "/" + hexMark(plan.Mask) + " lookup main priority 146"
	if !strings.Contains(strings.Join(plan.RenderIP(Options{}), "\n"), want) {
		t.Errorf("missing %q", want)
	}
}

// TestPrivatePinUpgrade: Apply removes an earlier build's unscoped pins BEFORE it installs the scoped
// ones (their del names no fwmark), and a teardown removes them too.
func TestPrivatePinUpgrade(t *testing.T) {
	pl := pinPlan()
	rr := &RecordRunner{}
	if err := pl.Apply(rr, Options{}); err != nil {
		t.Fatal(err)
	}
	legacy := []string{
		"ip rule del to 10.0.0.0/8 lookup main priority 147",
		"ip rule del to 172.16.0.0/12 lookup main priority 148",
		"ip rule del to 192.168.0.0/16 lookup main priority 149",
		"ip -6 rule del to fc00::/7 lookup main priority 148",
		"ip -6 rule del to fe80::/10 lookup main priority 149",
	}
	firstAdd := -1
	for i, c := range rr.Calls {
		if strings.HasPrefix(c, "ip rule add to ") && firstAdd < 0 {
			firstAdd = i
		}
	}
	for _, want := range legacy {
		at := -1
		for i, c := range rr.Calls {
			if c == want {
				at = i
			}
		}
		if at < 0 || firstAdd < 0 || at > firstAdd {
			t.Errorf("legacy del %q at %d, the first pin add at %d", want, at, firstAdd)
		}
	}
	absent := errors.New("RTNETLINK answers: No such file or directory")
	td := &RecordRunner{Fail: map[string]error{"lookup main priority 14": absent}}
	res := pl.TeardownVerified(td, Options{})
	if !res.Clean() {
		t.Errorf("absent legacy pins reported as failures: %v", res.Failed)
	}
	calls := strings.Join(td.Calls, "\n")
	for _, want := range legacy {
		if !strings.Contains(calls, want) {
			t.Errorf("teardown lacks %q", want)
		}
	}
	// The exact-artifact teardown is not widened: a legacy del there would mark the old rules as
	// "covered" and keep them out of the retire list that removes them after an upgrade.
	for _, c := range pl.RenderTeardown(Options{}) {
		if strings.Contains(c, "priority 147") || strings.Contains(c, "priority 148") || strings.Contains(c, "priority 149") {
			t.Errorf("RenderTeardown carries a legacy pin: %q", c)
		}
	}
}

// TestSweepScopedPin: a stranded scoped pin is swept by its full selector.
func TestSweepScopedPin(t *testing.T) {
	dump := "0:\tfrom all lookup local\n" +
		"146:\tfrom all to 10.0.0.0/8 fwmark 0x20000/0xff0000 lookup main\n" +
		"1001:\tfrom all fwmark 0x100/0x3f00 lookup 1\n" +
		"32766:\tfrom all lookup main\n"
	rr := &sweepRunner{v4: dump}
	n, err := SweepStrandedRules(rr, Options{})
	if err != nil || n != 1 {
		t.Fatalf("swept %d, %v; calls %v", n, err, rr.calls)
	}
	want := "ip rule del to 10.0.0.0/8 fwmark 0x00020000/0x00ff0000 lookup main priority 146"
	if !strings.Contains(strings.Join(rr.calls, "\n"), want) {
		t.Errorf("calls %v, want %q", rr.calls, want)
	}
}

type sweepRunner struct {
	v4    string
	calls []string
}

func (s *sweepRunner) Run(_, name string, args ...string) (string, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	switch line {
	case "ip rule":
		return s.v4, nil
	case "ip -6 rule":
		return "", errors.New("no v6")
	}
	s.calls = append(s.calls, line)
	return "", nil
}
