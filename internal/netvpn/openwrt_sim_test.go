package netvpn

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// uciSim is a router's uci in miniature, for the paths a scripted answer cannot follow: a staged
// copy beside the committed one, set / add_list / del_list / delete applied to the staged copy,
// commit and revert per config. A delete of something that is not there fails, as measured on the
// reference router (`-q` hides the message, not the status).
type uciSim struct {
	committed, staged map[string][]string
	fail              map[string]error
	cmds              []string
}

func newUCISim(network, firewall string) *uciSim {
	lines := func(s string) []string {
		var out []string
		for _, ln := range strings.Split(s, "\n") {
			if strings.TrimSpace(ln) != "" {
				out = append(out, strings.TrimSpace(ln))
			}
		}
		return out
	}
	s := &uciSim{committed: map[string][]string{"network": lines(network), "firewall": lines(firewall)}, staged: map[string][]string{}, fail: map[string]error{}}
	for cfg, l := range s.committed {
		s.staged[cfg] = slices.Clone(l)
	}
	return s
}

func (s *uciSim) show(cfg string) string     { return strings.Join(s.staged[cfg], "\n") + "\n" }
func (s *uciSim) saved(cfg string) string    { return strings.Join(s.committed[cfg], "\n") + "\n" }
func (s *uciSim) dirty(cfg string) bool      { return !slices.Equal(s.staged[cfg], s.committed[cfg]) }
func (s *uciSim) ran(prefix string) []string { return filterPrefix(s.cmds, prefix) }

func filterPrefix(in []string, prefix string) []string {
	var out []string
	for _, c := range in {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func (s *uciSim) Run(_, name string, args ...string) (string, error) {
	cmd := name
	if len(args) > 0 {
		cmd = args[len(args)-1]
	}
	s.cmds = append(s.cmds, cmd)
	if err, ok := s.fail[cmd]; ok {
		return "", err
	}
	cfgOf := func(key string) string { c, _, _ := strings.Cut(key, "."); return c }
	switch {
	case cmd == "uci changes":
		if s.dirty("network") || s.dirty("firewall") {
			return "staged", nil
		}
		return "", nil
	case strings.HasPrefix(cmd, "uci changes "):
		if s.dirty(strings.TrimPrefix(cmd, "uci changes ")) {
			return "staged", nil
		}
		return "", nil
	case strings.HasPrefix(cmd, "uci show "):
		return s.show(strings.TrimPrefix(cmd, "uci show ")), nil
	case strings.HasPrefix(cmd, "uci commit "):
		cfg := strings.TrimPrefix(cmd, "uci commit ")
		s.committed[cfg] = slices.Clone(s.staged[cfg])
		return "", nil
	case strings.HasPrefix(cmd, "uci revert "):
		cfg := strings.TrimPrefix(cmd, "uci revert ")
		s.staged[cfg] = slices.Clone(s.committed[cfg])
		return "", nil
	case strings.HasPrefix(cmd, "uci set "), strings.HasPrefix(cmd, "uci add_list "):
		add := strings.HasPrefix(cmd, "uci add_list ")
		kv := strings.TrimPrefix(strings.TrimPrefix(cmd, "uci set "), "uci add_list ")
		key, val, _ := strings.Cut(kv, "=")
		cfg := cfgOf(key)
		for i, ln := range s.staged[cfg] {
			if strings.HasPrefix(ln, key+"=") {
				if add {
					s.staged[cfg][i] = ln + " " + val
				} else {
					s.staged[cfg][i] = kv
				}
				return "", nil
			}
		}
		s.staged[cfg] = append(s.staged[cfg], kv)
		return "", nil
	case strings.HasPrefix(cmd, "uci del_list "):
		key, val, _ := strings.Cut(strings.TrimPrefix(cmd, "uci del_list "), "=")
		cfg := cfgOf(key)
		for i, ln := range s.staged[cfg] {
			if strings.HasPrefix(ln, key+"=") {
				vals := slices.DeleteFunc(strings.Fields(strings.TrimPrefix(ln, key+"=")), func(v string) bool { return v == val })
				s.staged[cfg][i] = key + "=" + strings.Join(vals, " ")
			}
		}
		return "", nil
	case strings.HasPrefix(cmd, "uci -q delete "):
		key := strings.TrimPrefix(cmd, "uci -q delete ")
		cfg := cfgOf(key)
		n := len(s.staged[cfg])
		s.staged[cfg] = slices.DeleteFunc(s.staged[cfg], func(ln string) bool {
			return strings.HasPrefix(ln, key+"=") || strings.HasPrefix(ln, key+".")
		})
		if len(s.staged[cfg]) == n {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	return "", nil // ifdown, the reloads
}

// applied builds a plan for iface against the simulated router as it stands and applies it.
func (s *uciSim) apply(t *testing.T, iface AWGInterface) (Plan, ApplyResult, error) {
	t.Helper()
	p, err := BuildPlanFor(iface, testRouterProtos, "vpn", s.show("network"), s.show("firewall"))
	if err != nil {
		t.Fatalf("BuildPlanFor: %v", err)
	}
	res, err := p.Apply(s)
	return p, res, err
}

func simTunnel() AWGInterface {
	i := liveShapedIface()
	i.Name = "wr_abc"
	i.PrivateKey = "private-key-of-the-tunnel"
	i.Peers[0].PublicKey = "public-key-A-of-the-server"
	i.Peers[0].PresharedKey = "preshared-key-A"
	return i
}

// A peer's rotated key. The comparison was made on the redacted text, "(present, 44 chars)", and
// every WireGuard key is 44 characters: the new key read as the old one, Apply called the tunnel
// converged, and the router kept a key the server no longer answers. (The keys here are plain words
// of one length: the publish gate takes anything key-shaped in the tree for a real key.)
func TestDiffInterface_AKeyOfTheSameLengthIsStillAnotherKey(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	on := simTunnel()
	if _, res, err := sim.apply(t, on); err != nil || !res.Applied {
		t.Fatalf("creating the tunnel on the simulated router: %v", err)
	}
	for field, change := range map[string]func(*AWGInterface){
		"peer1.public_key":    func(i *AWGInterface) { i.Peers[0].PublicKey = "public-key-B-of-the-server" },
		"peer1.preshared_key": func(i *AWGInterface) { i.Peers[0].PresharedKey = "preshared-key-B" },
	} {
		want := simTunnel()
		change(&want)
		p, err := BuildPlanFor(want, testRouterProtos, "vpn", sim.saved("network"), sim.saved("firewall"))
		if err != nil {
			t.Fatal(err)
		}
		d := p.VerifyAgainst(sim.saved("network"))
		if len(d) != 1 || d[0].Field != field {
			t.Fatalf("%s rotated: differences %v, want that one field; the router still has the old key", field, d)
		}
		if s := d[0].String(); strings.Contains(s, "public-key") || strings.Contains(s, "preshared-key") || d[0].Want == d[0].Got {
			t.Errorf("%s: the difference shows key material, or reads as no difference: %s", field, s)
		}
	}
	// And the write of the new key goes through and is what the router then has.
	rotated := simTunnel()
	rotated.Peers[0].PublicKey = "public-key-B-of-the-server"
	if _, res, err := sim.apply(t, rotated); err != nil || !res.Applied {
		t.Fatalf("applying the rotated key: %v", err)
	}
	if got := ParseUCIShow(sim.saved("network"))["wr_abc"].Peers[0].PublicKey; got != rotated.Peers[0].PublicKey {
		t.Fatalf("the router has %q", got)
	}
}

// The zone is written by an index fixed when the plan was built, and a stored plan runs later. A
// zone deleted in LuCI in between moved every index after it: the plan's @zone[2], which was vpn,
// is lan now, and the tunnel was attached to lan and committed.
func TestApply_AZoneThatMovedIsNotWrittenTo(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	p, err := BuildPlanFor(simTunnel(), testRouterProtos, "vpn", sim.show("network"), sim.show("firewall"))
	if err != nil || p.ZoneRef != "@zone[2]" {
		t.Fatalf("plan: %v, zone ref %q", err, p.ZoneRef)
	}
	moved := `firewall.@zone[0]=zone
firewall.@zone[0].name='wan'
firewall.@zone[0].network='wan'
firewall.@zone[1]=zone
firewall.@zone[1].name='vpn'
firewall.@zone[1].network='awg0' 'awg1'
firewall.@zone[2]=zone
firewall.@zone[2].name='lan'
firewall.@zone[2].network='lan'
`
	sim = newUCISim(liveUCIShow, moved)
	res, err := p.Apply(sim)
	if err == nil || res.Applied || len(res.Preflight) == 0 {
		t.Fatalf("applied %v, err %v, preflight %v; want a refusal before anything is written", res.Applied, err, res.Preflight)
	}
	if strings.Contains(sim.saved("firewall"), "wr_abc") || strings.Contains(sim.saved("network"), "wr_abc") ||
		sim.dirty("firewall") || sim.dirty("network") || len(sim.ran("uci set ")) != 0 {
		t.Fatalf("the refused plan wrote something:\n%s", sim.saved("firewall"))
	}
	// The two halves of the check, each on its own.
	if d := p.ZonePreflightAgainst(liveFirewallShow); len(d) != 0 {
		t.Errorf("the zone where the plan found it: %v", d)
	}
	listed := strings.Replace(liveFirewallShow, "'awg0' 'awg1'", "'awg0' 'awg1' 'wr_abc'", 1)
	if d := p.ZoneVerifyAgainst(listed); len(d) != 0 {
		t.Errorf("the tunnel in its zone: %v", d)
	}
	for name, fw := range map[string]string{"not attached": liveFirewallShow, "the zone gone": moved[:strings.Index(moved, "firewall.@zone[1]")]} {
		if d := p.ZoneVerifyAgainst(fw); len(d) != 1 {
			t.Errorf("%s: %v, want one difference", name, d)
		}
	}
	// A zone that lists the tunnel already: the attach is not staged a second time.
	sim = newUCISim(liveUCIShow, listed)
	if res, err := p.Apply(sim); err != nil || !res.Applied {
		t.Fatalf("the plan on a router whose zone already lists the tunnel: %v", err)
	}
	if len(sim.ran("uci add_list firewall.")) != 0 || strings.Count(sim.saved("firewall"), "'wr_abc'") != 1 {
		t.Fatalf("the tunnel was attached again:\n%s", sim.saved("firewall"))
	}
}

// The zone checks are about what a plan adds to the firewall. A plan that adds nothing there (the
// tunnel was in its zone when the plan was built) was held to them all the same: a zone listing the
// tunnel twice, or one the operator had taken the tunnel out of, reverted every Apply of that
// tunnel, a stored plan's replay at boot included, which runs before the core's start.
func TestApply_APlanThatAddsNothingToTheFirewallIsNotHeldToIt(t *testing.T) {
	rotated := simTunnel()
	rotated.Peers[0].PublicKey = "public-key-B-of-the-server"
	for name, change := range map[string]func(fw string) string{
		"the zone lists the tunnel twice": func(fw string) string {
			return strings.Replace(fw, "'wr_abc'", "'wr_abc' 'wr_abc'", 1)
		},
	} {
		sim := newUCISim(liveUCIShow, liveFirewallShow)
		if _, res, err := sim.apply(t, simTunnel()); err != nil || !res.Applied {
			t.Fatal(err)
		}
		fw := change(sim.saved("firewall"))
		sim = newUCISim(sim.saved("network"), fw)
		p, res, err := sim.apply(t, rotated)
		if p.StagesFirewall() {
			t.Fatalf("%s: the plan stages a firewall change; this test covers nothing", name)
		}
		if err != nil || !res.Applied {
			t.Fatalf("%s: the rotated key was not applied: %v", name, err)
		}
		if sim.saved("firewall") != fw {
			t.Errorf("%s: the firewall was changed by a plan that stages nothing there", name)
		}
	}
	// A stored plan, replayed after the operator took the tunnel out of its zone.
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	if _, res, err := sim.apply(t, simTunnel()); err != nil || !res.Applied {
		t.Fatal(err)
	}
	stored, err := BuildPlanFor(rotated, testRouterProtos, "vpn", sim.saved("network"), sim.saved("firewall"))
	if err != nil || stored.StagesFirewall() {
		t.Fatalf("stored plan: %v, stages firewall %v", err, stored.StagesFirewall())
	}
	for name, fw := range map[string]string{
		"taken out of the zone": strings.Replace(sim.saved("firewall"), " 'wr_abc'", "", 1),
		"the zone deleted":      sim.saved("firewall")[:strings.Index(sim.saved("firewall"), "firewall.@zone[2]")],
	} {
		replay := newUCISim(sim.saved("network"), fw)
		if res, err := stored.Apply(replay); err != nil || !res.Applied {
			t.Errorf("%s: the stored plan's replay failed, as it would at every boot: %v", name, err)
		}
	}
}

// A peer section is the one the parse read under that name, wherever it stood in the router's
// order, and only WayHop's own sections are deleted. Taken by position, a tunnel whose first peer
// on the router was a hand-made one had the section the batch had just written deleted at its end.
func TestPlan_PeerSectionsAreMatchedByNameAndOnlyOwnOnesDeleted(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	if _, res, err := sim.apply(t, simTunnel()); err != nil || !res.Applied {
		t.Fatal(err)
	}
	// The operator's own peer, standing BEFORE WayHop's in the router's order.
	hand := []string{
		"network.@amneziawg_wr_abc[0]=amneziawg_wr_abc",
		"network.@amneziawg_wr_abc[0].public_key='hand-made-peer-added-in-LuCI'",
		"network.@amneziawg_wr_abc[0].allowed_ips='10.77.0.0/24'",
	}
	net := sim.committed["network"]
	at := slices.Index(net, "network.wr_abc_peer1=amneziawg_wr_abc")
	sim = newUCISim(strings.Join(slices.Concat(net[:at], hand, net[at:]), "\n"), sim.saved("firewall"))
	if got := ParseUCIShow(sim.show("network"))["wr_abc"].Peers; len(got) != 2 || got[0].Ref != "@amneziawg_wr_abc[0]" {
		t.Fatalf("the fixture's peers: %+v", got)
	}
	rotated := simTunnel()
	rotated.Peers[0].PublicKey = "public-key-B-of-the-server"
	p, err := BuildPlanFor(rotated, testRouterProtos, "vpn", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p.Commands, "\n")
	if strings.Contains(joined, "uci -q delete network.wr_abc_peer1\n") || strings.HasSuffix(joined, "uci -q delete network.wr_abc_peer1") {
		t.Fatalf("the plan deletes the section it writes:\n%s", joined)
	}
	if strings.Contains(joined, "@amneziawg_wr_abc[0]") {
		t.Fatalf("the plan touches the operator's own peer:\n%s", joined)
	}
	if i, j := strings.Index(joined, "uci -q delete network.wr_abc_peer1.allowed_ips"), strings.Index(joined, "uci add_list network.wr_abc_peer1.allowed_ips"); i < 0 || j < i {
		t.Errorf("WayHop's own peer's allowed_ips are not cleared before they are filled again:\n%s", joined)
	}
	if w := strings.Join(p.Warnings, "\n"); !strings.Contains(w, "@amneziawg_wr_abc[0]") || !strings.Contains(w, "not written by WayHop") {
		t.Errorf("nothing in the plan says a peer of the operator's stands in the way: %q", p.Warnings)
	}
	// Applied, it is refused at the read-back and the operator's peer is still there.
	res, err := p.Apply(sim)
	if err == nil || res.Applied || !strings.Contains(sim.saved("network"), "hand-made-peer-added-in-LuCI") || sim.dirty("network") {
		t.Fatalf("applied %v, err %v; want the refusal 0.6.0 gave, with nothing deleted", res.Applied, err)
	}

	// WayHop's own second peer, no longer in the profile, goes, and the plan says so.
	sim = newUCISim(liveUCIShow, liveFirewallShow)
	two := simTunnel()
	two.Peers = append(two.Peers, AWGPeer{PublicKey: "second-peer-of-the-tunnel", AllowedIPs: []string{"10.50.0.0/24"}})
	if _, res, err := sim.apply(t, two); err != nil || !res.Applied {
		t.Fatal(err)
	}
	p, res, err = sim.apply(t, simTunnel())
	if err != nil || !res.Applied || strings.Contains(sim.saved("network"), "wr_abc_peer2") {
		t.Fatalf("the surplus peer of WayHop's own was not taken off: %v", err)
	}
	if w := strings.Join(p.Warnings, "\n"); !strings.Contains(w, "wr_abc_peer2") || !strings.Contains(w, "applying will delete it") {
		t.Errorf("the plan deletes a peer section without saying so: %q", p.Warnings)
	}
}

// Removal deletes the peer sections the router has, by the names it gives them. Derived from a count
// they were <iface>_peerN: with a second peer added in LuCI (an anonymous section) the delete of
// "wr_abc_peer2" failed, the removal was reverted, and so was every later one.
func TestRemoval_DeletesThePeerSectionsTheRouterHas(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	if _, res, err := sim.apply(t, simTunnel()); err != nil || !res.Applied {
		t.Fatal(err)
	}
	for _, ln := range []string{
		"network.@amneziawg_wr_abc[1]=amneziawg_wr_abc",
		"network.@amneziawg_wr_abc[1].public_key='hand-made-peer-added-in-LuCI'",
		"network.@amneziawg_wr_abc[1].allowed_ips='10.77.0.0/24'",
	} {
		sim.committed["network"] = append(sim.committed["network"], ln)
		sim.staged["network"] = append(sim.staged["network"], ln)
	}
	p, err := BuildRemovalPlan("wr_abc", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"uci -q delete network.@amneziawg_wr_abc[1]", "uci -q delete network.wr_abc_peer1", "uci -q delete network.wr_abc"}
	if got := filterPrefix(p.Commands, "uci -q delete network."); !slices.Equal(got, want) {
		t.Fatalf("deletes %q, want %q", got, want)
	}
	res, err := p.Apply(sim)
	if err != nil || !res.Applied {
		t.Fatalf("removal: applied %v, %v", res.Applied, err)
	}
	if strings.Contains(sim.saved("network"), "wr_abc") || strings.Contains(sim.saved("firewall"), "wr_abc") {
		t.Fatalf("something of the tunnel is left:\n%s\n%s", sim.saved("network"), sim.saved("firewall"))
	}
	// A peer section left behind is not a clean removal.
	if d := p.VerifyRemoved("network.wr_abc_peer1=amneziawg_wr_abc\n", ""); len(d) != 1 || d[0].Field != "peer sections" {
		t.Errorf("an orphan peer section: %v", d)
	}
}

// A step of the commit tail fails. What the later steps would have committed stayed staged: the
// next `uci commit` by anybody published it, and until then every Apply here refused over it. The
// removal's first step is the ifdown, before any commit, and its failure was reported as "after the
// change was committed".
//
// Nothing is left staged now. Before the first commit the buffers are discarded; after it the
// remaining steps are run, because half of a verified change is the one state no plan matches: a
// tunnel in no zone, or a zone naming an interface that is gone.
func TestCommitTail_AFailedStepLeavesNothingStaged(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	sim.fail["/etc/init.d/network reload"] = errors.New("exit status 1")
	p, res, err := sim.apply(t, simTunnel())
	if err == nil || !strings.Contains(err.Error(), "/etc/init.d/network reload") {
		t.Fatalf("the failed reload was not reported: %v", err)
	}
	if sim.dirty("network") || sim.dirty("firewall") {
		t.Fatalf("staged changes were left behind (rollback %q %+v)", res.Rollback, res.Reverts)
	}
	if !res.Applied || !strings.Contains(sim.saved("network"), "network.wr_abc=interface") || !strings.Contains(sim.saved("firewall"), "'wr_abc'") {
		t.Fatalf("applied %v; want the whole verified change on disk, the zone attach included:\n%s", res.Applied, sim.saved("firewall"))
	}
	if len(sim.ran("/etc/init.d/firewall reload")) != 1 {
		t.Error("the firewall was committed and not reloaded")
	}
	if !strings.Contains(err.Error(), "the whole verified change is on the router") {
		t.Errorf("the error does not say the change is whole: %v", err)
	}
	// What is on the router is what the plan meant: the next look finds nothing to do.
	if d := p.VerifyAgainst(sim.saved("network")); len(d) != 0 {
		t.Errorf("the committed tunnel differs from the plan: %v", d)
	}

	// The firewall's own commit fails after the network's went through: its half is discarded, its
	// reload is not run, and the change is reported as not whole.
	sim = newUCISim(liveUCIShow, liveFirewallShow)
	sim.fail["uci commit firewall"] = errors.New("exit status 1")
	_, res, err = sim.apply(t, simTunnel())
	if err == nil || res.Applied || sim.dirty("firewall") || sim.dirty("network") || len(sim.ran("/etc/init.d/firewall reload")) != 0 {
		t.Fatalf("applied %v, err %v, firewall staged %v, reloads %v", res.Applied, err, sim.dirty("firewall"), sim.ran("/etc/init.d/firewall reload"))
	}
	// That one failure leaves half on the router, and a replay of the plan is refused by design
	// (pinned in the server's replay tests): the error has to say which half, for the repair by hand.
	if !strings.Contains(err.Error(), "the network configuration was committed and the firewall configuration was NOT") ||
		!strings.Contains(err.Error(), "half of this change") {
		t.Errorf("the error does not say which half is on the router: %v", err)
	}

	// The very first commit fails: nothing is on disk, everything is discarded, the plan can run again.
	sim = newUCISim(liveUCIShow, liveFirewallShow)
	sim.fail["uci commit network"] = errors.New("exit status 1")
	p, res, err = sim.apply(t, simTunnel())
	if err == nil || res.Applied || sim.dirty("network") || sim.dirty("firewall") || strings.Contains(sim.saved("network"), "wr_abc") ||
		!strings.Contains(err.Error(), "before anything was committed") {
		t.Fatalf("applied %v, err %v", res.Applied, err)
	}
	delete(sim.fail, "uci commit network")
	if res, err := p.Apply(sim); err != nil || !res.Applied {
		t.Fatalf("the same plan run again: %v", err)
	}

	sim = newUCISim(liveUCIShow, liveFirewallShow)
	if _, res, err := sim.apply(t, simTunnel()); err != nil || !res.Applied {
		t.Fatal(err)
	}
	rm, err := BuildRemovalPlan("wr_abc", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	sim.fail["ifdown wr_abc"] = errors.New("exit status 1")
	res, err = rm.Apply(sim)
	if err == nil || res.Applied {
		t.Fatal("the failed ifdown was reported as success")
	}
	if sim.dirty("network") || sim.dirty("firewall") || res.Rollback != RollbackDone {
		t.Fatalf("the removal was left staged (rollback %q)", res.Rollback)
	}
	if !strings.Contains(sim.saved("network"), "network.wr_abc=interface") || !strings.Contains(err.Error(), "before anything was committed") {
		t.Errorf("nothing was committed, and the error has to say so: %v", err)
	}
	// A removal whose network half is committed is finished: the zone does not go on naming an
	// interface that is gone.
	delete(sim.fail, "ifdown wr_abc")
	sim.fail["/etc/init.d/network reload"] = errors.New("exit status 1")
	res, err = rm.Apply(sim)
	if err == nil || !res.Applied || strings.Contains(sim.saved("network"), "wr_abc") || strings.Contains(sim.saved("firewall"), "wr_abc") || sim.dirty("firewall") {
		t.Fatalf("applied %v, err %v; want the removal whole, the zone detached:\n%s", res.Applied, err, sim.saved("firewall"))
	}
}

// The AmneziaWG 3 header protection key is a shared secret; a command that set it was quoted whole
// into the error and into the list of commands run.
func TestApply_TheHeaderProtectionKeyIsNotQuoted(t *testing.T) {
	const key = "header-protection-key-value"
	tun := simTunnel()
	tun.Obfuscation["header_protection_key"] = key
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	p, err := BuildPlanFor(tun, testRouterProtos, "vpn", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	var set string
	for _, c := range p.Commands {
		if strings.Contains(c, "header_protection_key=") {
			set = c
		}
	}
	if set == "" {
		t.Fatal("the plan does not write the key: this test covers nothing")
	}
	sim.fail[set] = errors.New("exit status 1")
	res, err := p.Apply(sim)
	if err == nil {
		t.Fatal("the failed command was not reported")
	}
	if strings.Contains(err.Error(), key) || strings.Contains(strings.Join(res.Ran, "\n"), key) {
		t.Fatalf("the key is quoted:\n%v\n%s", err, strings.Join(res.Ran, "\n"))
	}
	if got := scrubUCI("network.wr_abc.awg_header_protection_key='" + key + "'"); strings.Contains(got, key) {
		t.Errorf("scrubUCI left it: %s", got)
	}
}

// `uci set` removes nothing. An option the tunnel no longer has (the MTU back to automatic, the
// preshared key, the keepalive, the description) and a peer it no longer has stayed on the router,
// the read-back found them, and the write was reverted on every Apply.
func TestApply_WhatTheTunnelNoLongerSaysIsTakenOffTheRouter(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	rich := simTunnel()
	rich.Peers = append(rich.Peers, AWGPeer{PublicKey: "second-peer-of-the-tunnel",
		EndpointHost: "198.51.100.7", EndpointPort: 51820, AllowedIPs: []string{"10.50.0.0/24"}})
	if _, res, err := sim.apply(t, rich); err != nil || !res.Applied {
		t.Fatalf("creating the tunnel: %v", err)
	}
	lean := simTunnel()
	lean.MTU = 0
	lean.Peers[0].PresharedKey, lean.Peers[0].PersistentKeepalive, lean.Peers[0].Description = "", 0, ""
	lean.Peers[0].EndpointPort = 0
	_, res, err := sim.apply(t, lean)
	if err != nil || !res.Applied {
		t.Fatalf("the leaner tunnel was not applied (verify %v): %v", res.Verify, err)
	}
	got := ParseUCIShow(sim.saved("network"))["wr_abc"]
	if got.MTU != 0 || len(got.Peers) != 1 {
		t.Fatalf("mtu %d, %d peers; want the MTU gone and one peer", got.MTU, len(got.Peers))
	}
	if p := got.Peers[0]; p.PresharedKey != "" || p.PersistentKeepalive != 0 || p.Description != "" || p.EndpointPort != 0 || p.EndpointHost == "" {
		t.Fatalf("the peer still has: %+v", p)
	}
	if strings.Contains(sim.saved("network"), "wr_abc_peer2") {
		t.Fatal("the second peer's section is still there")
	}
	// Nothing is deleted that is not there: the same tunnel applied again stages no delete but the lists'.
	p, err := BuildPlanFor(lean, testRouterProtos, "vpn", sim.show("network"), sim.show("firewall"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range filterPrefix(p.Commands, "uci -q delete ") {
		if !strings.HasSuffix(c, ".addresses") && !strings.HasSuffix(c, ".allowed_ips") {
			t.Errorf("a delete of something that is not there would fail the batch: %s", c)
		}
	}
}

// A tunnel changes protocol (WireGuard carried as AmneziaWG until the router got its own handler).
// The plan deleted the old peer sections, created them anew, and then cleared the allowed_ips "the
// peer had" on the new section, which has none: the batch failed and was reverted, every time.
func TestApply_AChangeOfProtocolGoesThrough(t *testing.T) {
	sim := newUCISim(liveUCIShow, liveFirewallShow)
	tun := simTunnel()
	tun.Obfuscation = nil
	tun.Proto = ProtoAmneziaWG
	if _, res, err := sim.apply(t, tun); err != nil || !res.Applied {
		t.Fatalf("creating the tunnel: %v", err)
	}
	tun.Proto = ProtoWireGuard
	p, res, err := sim.apply(t, tun)
	if err != nil || !res.Applied {
		t.Fatalf("the change of protocol was not applied (orphans %v): %v", p.Orphans, err)
	}
	got := ParseUCIShow(sim.saved("network"))["wr_abc"]
	if got.Proto.resolve() != ProtoWireGuard || len(got.Peers) != 1 || !slices.Equal(got.Peers[0].AllowedIPs, tun.Peers[0].AllowedIPs) {
		t.Fatalf("the router has proto %q, peers %+v", got.Proto, got.Peers)
	}
	if strings.Contains(sim.saved("network"), "=amneziawg_wr_abc") {
		t.Fatal("a peer section of the old protocol is left")
	}
}
