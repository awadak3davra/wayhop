package nativedns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The main config named the conf-dir with filters that pass over the chain file, so no conf-dir line
// was added for it. The chain was written all the same: the old upstreams and no-resolv left the main
// config, dnsmasq never read their replacement and fell back to resolv.conf, and the page showed the
// tunnel chain as in force.
func TestApply_AConfDirThatPassesOverTheChainFileIsRefused(t *testing.T) {
	f := newFakeHost(t, "", nil)
	main := "no-resolv\nserver=192.0.2.53\nconf-dir=" + f.ConfDir + ",*.cfg\n"
	writeTestFile(t, f.MainConf, main)

	if _, err := f.Plan(tunnelChain); err == nil || !strings.Contains(err.Error(), "passes over") {
		t.Errorf("the review must say the chain would not be read, got %v", err)
	}
	rep := f.Apply(context.Background(), tunnelChain)
	if rep.OK || !strings.Contains(rep.Error, "passes over") {
		t.Fatalf("a chain dnsmasq never reads must be refused: %+v", rep)
	}
	if got := readTestFile(t, f.MainConf); got != main {
		t.Errorf("the main config was changed by a refused write: %q", got)
	}
	if _, err := os.Stat(f.UpstreamConf); !os.IsNotExist(err) {
		t.Error("a refused write left a chain file")
	}
	if f.restarts != 0 || f.Managed() {
		t.Errorf("a refused write restarted dnsmasq (%d) or left something to restore", f.restarts)
	}
}

func TestChainUnread(t *testing.T) {
	const dir, up = "/x/dnsmasq.d", "/x/dnsmasq.d/00-upstream.conf"
	for _, tc := range []struct {
		name, main string
		refused    bool
	}{
		{"only .conf files", "conf-dir=" + dir + ",*.conf\n", false},
		{"no filter", "conf-dir=" + dir + "/\n", false},
		{"another extension skipped", "conf-dir=" + dir + ",.bak,.dpkg-old\n", false},
		{"only another extension", "conf-dir=" + dir + ",*.cfg\n", true},
		{".conf itself skipped", "conf-dir=" + dir + ",.conf\n", true},
		{"read by a second line", "conf-dir=" + dir + ",*.cfg\nconf-dir=" + dir + ",*.conf\n", false},
		{"named as a file", "conf-dir=" + dir + ",*.cfg\nconf-file=" + up + "\n", false},
		{"no conf-dir for it: one is added", "conf-dir=/elsewhere,*.cfg\n", false},
		{"commented out", "#conf-dir=" + dir + ",*.cfg\n", false},
		// dnsmasq drops a comment that follows whitespace before it reads the filters.
		{"only .conf files, with a comment", "conf-dir=" + dir + ",*.conf # entware\n", false},
		{".conf skipped, with a comment", "conf-dir=" + dir + ",.conf # skip\n", true},
		{"no filter, with a comment", "conf-dir=" + dir + " # all of it\n", false},
		{"a hash inside the value is no comment", "conf-dir=" + dir + ",*.conf#x\n", true},
		// An extension is compared only with a longer name, and a bare asterisk is nothing.
		{"the whole name as an extension", "conf-dir=" + dir + ",00-upstream.conf\n", false},
		{"a bare asterisk", "conf-dir=" + dir + ",*\n", false},
		{"a bare asterisk beside another extension", "conf-dir=" + dir + ",*,*.cfg\n", true},
		// dnsmasq drops double quotes and keeps what they hold.
		{"a quoted filter that reads nothing", "conf-dir=" + dir + `,"*.cfg"` + "\n", true},
		{"a quoted extension to skip", "conf-dir=" + dir + `,".conf"` + "\n", true},
		{"a quoted directory", `conf-dir="` + dir + `",*.conf` + "\n", false},
		{"quotes, then a comment", `conf-dir="` + dir + `" ,"*.conf" # x` + "\n", false},
		{"the file named in quotes", "conf-dir=" + dir + ",*.cfg\nconf-file=\"" + up + "\" # the chain\n", false},
	} {
		if got := ChainUnread(tc.main, dir, up); (got != "") != tc.refused {
			t.Errorf("%s: ChainUnread = %q, refused want %v", tc.name, got, tc.refused)
		}
	}
}

// A conf-dir line that ends in a comment, or gives the directory in quotes, still names it: no second
// line for it is added.
func TestRewriteMainConf_AConfDirWithACommentIsStillTheConfDir(t *testing.T) {
	for _, line := range []string{"conf-dir=/x/dnsmasq.d # mine", `conf-dir="/x/dnsmasq.d",*.conf`} {
		out, _, added := RewriteMainConf("server=192.0.2.53\n"+line+"\n", "/x/dnsmasq.d")
		if added || strings.Count(out, "conf-dir=") != 1 {
			t.Errorf("%s: a second conf-dir was added (added=%v): %q", line, added, out)
		}
	}
}

func TestPlan_AFileNamedWithACommentIsNotListedTwice(t *testing.T) {
	f := newFakeHost(t, "", nil)
	writeTestFile(t, f.MainConf, "server=192.0.2.53\nconf-file="+f.UpstreamConf+" # the chain\nconf-file=/opt/etc/extra.conf # more\n")
	plan, err := f.Plan(tunnelChain)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan.Included, " | "); got != "conf-file=/opt/etc/extra.conf # more" {
		t.Errorf("Included = %q, want the other file alone", got)
	}
}

// The files from before the first write are kept in WayHop's data directory, which an uninstall with
// --purge deletes while the chain stays in dnsmasq. The chain was then nobody's: no Restore on the
// page, and the next write kept WayHop's own chain as "the file from before", which a later Restore
// put back and reported as restored.
func TestRestore_AChainWhoseKeptFilesWereLostIsStillPutBack(t *testing.T) {
	f := newFakeHost(t, mainConfFixture, nil)
	if rep := f.Apply(context.Background(), tunnelChain); !rep.OK {
		t.Fatalf("apply: %+v", rep)
	}
	if err := os.RemoveAll(f.StateDir); err != nil {
		t.Fatal(err)
	}
	if !f.Managed() {
		t.Fatal("the files carry WayHop's chain, so there is something to restore")
	}
	if rep := f.Apply(context.Background(), tunnelChain[:1]); !rep.OK {
		t.Fatalf("second apply: %+v", rep)
	}
	if _, err := os.Stat(filepath.Join(f.StateDir, chainOrigUpstream)); !os.IsNotExist(err) {
		t.Error("WayHop's own chain was kept as the file from before WayHop")
	}
	if rep := f.Restore(context.Background()); !rep.OK {
		t.Fatalf("restore: %+v", rep)
	}
	if _, err := os.Stat(f.UpstreamConf); !os.IsNotExist(err) {
		t.Errorf("the chain is still in dnsmasq after a restore that said OK: %q", readTestFile(t, f.UpstreamConf))
	}
	main := readTestFile(t, f.MainConf)
	if strings.Contains(main, "wayhop-") || !strings.Contains(main, "\nserver=8.8.8.8\n") || !strings.HasPrefix(main, "no-resolv\n") {
		t.Errorf("main config after restore: %q", main)
	}
	if f.Managed() {
		t.Error("nothing is left to restore")
	}
}

// A router already in that state: the "file from before" on disk is a chain of WayHop's own.
func TestRestore_AKeptFileThatIsWayHopsOwnChainIsNotPutBack(t *testing.T) {
	f := newFakeHost(t, mainConfFixture, nil)
	if rep := f.Apply(context.Background(), tunnelChain); !rep.OK {
		t.Fatalf("apply: %+v", rep)
	}
	writeTestFile(t, filepath.Join(f.StateDir, chainOrigUpstream), RenderChain(tunnelChain[:1]))
	if rep := f.Restore(context.Background()); !rep.OK {
		t.Fatalf("restore: %+v", rep)
	}
	if _, err := os.Stat(f.UpstreamConf); !os.IsNotExist(err) {
		t.Errorf("WayHop's chain was put back as the original: %q", readTestFile(t, f.UpstreamConf))
	}
}

// With the kept files lost, an upstream file somebody wrote since is theirs: the moved lines go back
// to the main config and that file stays.
func TestRestore_WithoutKeptFilesAnUpstreamFileOfTheOperatorsStays(t *testing.T) {
	f := newFakeHost(t, mainConfFixture, nil)
	if rep := f.Apply(context.Background(), tunnelChain); !rep.OK {
		t.Fatalf("apply: %+v", rep)
	}
	if err := os.RemoveAll(f.StateDir); err != nil {
		t.Fatal(err)
	}
	const own = "# by hand\nserver=192.0.2.53\n"
	writeTestFile(t, f.UpstreamConf, own)
	if rep := f.Restore(context.Background()); !rep.OK {
		t.Fatalf("restore: %+v", rep)
	}
	if got := readTestFile(t, f.UpstreamConf); got != own {
		t.Errorf("the operator's file was replaced or removed: %q", got)
	}
	if main := readTestFile(t, f.MainConf); strings.Contains(main, "wayhop-") {
		t.Errorf("markers left in the main config: %q", main)
	}
}

// The same loss, then a write: the marks in the main config say the chain is WayHop's, and the file
// in its place is one somebody wrote by hand since. The write must keep it, or Restore has nothing
// of theirs to put back.
func TestApply_WithKeptFilesLostAnUpstreamFileOfTheOperatorsIsKept(t *testing.T) {
	f := newFakeHost(t, mainConfFixture, nil)
	if rep := f.Apply(context.Background(), tunnelChain); !rep.OK {
		t.Fatalf("apply: %+v", rep)
	}
	if err := os.RemoveAll(f.StateDir); err != nil {
		t.Fatal(err)
	}
	const own = "# by hand\nserver=192.0.2.53\n"
	writeTestFile(t, f.UpstreamConf, own)
	if rep := f.Apply(context.Background(), tunnelChain[:1]); !rep.OK {
		t.Fatalf("second apply: %+v", rep)
	}
	if rep := f.Restore(context.Background()); !rep.OK {
		t.Fatalf("restore: %+v", rep)
	}
	got, err := os.ReadFile(f.UpstreamConf)
	if err != nil || string(got) != own {
		t.Errorf("the operator's file was not put back: %q, %v", got, err)
	}
	if main := readTestFile(t, f.MainConf); strings.Contains(main, "wayhop-") {
		t.Errorf("markers left in the main config: %q", main)
	}
}

// The review names files the main config reads that this path does not.
func TestPlan_NamesTheOtherFilesTheMainConfigReads(t *testing.T) {
	f := newFakeHost(t, mainConfFixture+"servers-file=/opt/etc/upstreams.list\nconf-file=/opt/etc/extra.conf\n", nil)
	plan, err := f.Plan(tunnelChain)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(plan.Included, " | "); got != "servers-file=/opt/etc/upstreams.list | conf-file=/opt/etc/extra.conf" {
		t.Errorf("Included = %q", got)
	}
}

// A redirect in OUTPUT is the router sending its own lookups somewhere. No LAN client meets it, and
// counted as interception it had the check report the LAN's port 53 as shut.
func TestDetectEffectivePath_ARedirectOfTheRoutersOwnLookupsIsNotInterception(t *testing.T) {
	for _, tc := range []struct {
		name, nat string
		hijack    bool
	}{
		{"in OUTPUT", "-P PREROUTING ACCEPT\n-P OUTPUT ACCEPT\n-A OUTPUT -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n", false},
		{"in a chain only OUTPUT reaches", "-N OWNDNS\n-A OUTPUT -j OWNDNS\n-A OWNDNS -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n", false},
		{"in a chain both reach", "-N DNSR\n-A PREROUTING -i br0 -j DNSR\n-A OUTPUT -j DNSR\n-A DNSR -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n", true},
		{"in a chain the dump shows no way into", "-A DNSR -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n", true},
		{"in PREROUTING, with another in OUTPUT", "-A OUTPUT -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n", true},
	} {
		ep := DetectEffectivePath("", "", tc.nat, tc.nat)
		if ep.Hijack53 != tc.hijack {
			t.Errorf("%s: Hijack53 = %v, want %v", tc.name, ep.Hijack53, tc.hijack)
		}
	}
	// The port the LAN is sent to is read from the LAN's rule, not the router's own.
	ep := DetectEffectivePath("", "", "-A OUTPUT -p udp -m udp --dport 53 -j REDIRECT --to-ports 5353\n-A PREROUTING -i br0 -p udp -m udp --dport 53 -j REDIRECT --to-ports 53\n", "")
	if ep.Hijack53To != "53" {
		t.Errorf("Hijack53To = %q, want the LAN rule's port", ep.Hijack53To)
	}
}

// OpenWrt reads a boolean option as on for 1, on, true, yes and enabled. Read as on for '1' alone,
// a router storing 'true' adopted with both off, and the write-back plan deleted the two options.
func TestReadUCI_ABooleanIsReadAsOpenWrtReadsIt(t *testing.T) {
	for _, v := range []string{"1", "true", "yes", "on", "enabled"} {
		nd := ReadUCI("", stockDnsmasqDHCP+"dhcp.@dnsmasq[0].noresolv='"+v+"'\ndhcp.@dnsmasq[0].strictorder='"+v+"'\n")
		if !nd.NoResolv || !nd.StrictOrder {
			t.Errorf("'%s': noresolv=%v strictorder=%v, want both on", v, nd.NoResolv, nd.StrictOrder)
		}
		plan := strings.Join(RenderUCI(nd), "\n")
		if strings.Contains(plan, "delete dhcp.@dnsmasq[0].noresolv") || strings.Contains(plan, "delete dhcp.@dnsmasq[0].strictorder") {
			t.Errorf("'%s': the plan turns off what the router has on:\n%s", v, plan)
		}
	}
	for _, v := range []string{"0", "false", "no", "off"} {
		nd := ReadUCI("", stockDnsmasqDHCP+"dhcp.@dnsmasq[0].noresolv='"+v+"'\ndhcp.@dnsmasq[0].strictorder='"+v+"'\n")
		if nd.NoResolv || nd.StrictOrder {
			t.Errorf("'%s': noresolv=%v strictorder=%v, want both off", v, nd.NoResolv, nd.StrictOrder)
		}
	}
}

// The WAN's resolvers are shown from dnsmasq's resolv file so a stock router does not read as having
// no upstream. Written back as `server` entries they stopped following the WAN: the provider's
// resolver of that day stayed for good.
func TestRenderUCI_AResolverFromTheResolvFileIsNotWrittenAsASetting(t *testing.T) {
	nd, err := AdoptOpenWrt(stockRun(stockDnsmasqDHCP, "nameserver 192.0.2.53\nnameserver 198.51.100.53\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nd.Resolvers) != 2 {
		t.Fatalf("the page still shows the WAN's resolvers: %+v", nd.Resolvers)
	}
	plan := strings.Join(RenderUCI(nd), "\n")
	for _, addr := range []string{"192.0.2.53", "198.51.100.53"} {
		if strings.Contains(plan, addr) {
			t.Errorf("the plan writes %s, which dnsmasq reads from its resolv file:\n%s", addr, plan)
		}
	}
	// With noresolv on, dnsmasq stops reading that file: a row kept on the page is then written, or
	// the router would be left with no upstream at all.
	nd.NoResolv = true
	plan = strings.Join(RenderUCI(nd), "\n")
	if !strings.Contains(plan, "uci add_list dhcp.@dnsmasq[0].server='192.0.2.53'") {
		t.Errorf("with noresolv on, the kept row must be written:\n%s", plan)
	}
}

const nftV4Redirect = `table inet fw4 {
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "br-lan" jump dstnat_lan
	}
	chain dstnat_lan {
		meta nfproto ipv4 udp dport 53 counter redirect to :53 comment "!fw4: Divert-DNS"
	}
}
`

// fw4 writes its DNS redirect for IPv4 alone unless told otherwise. Guards4 and Guards6 say which
// interfaces a redirect takes plain DNS from, for each family; Hijack53 is the IPv4 answer.
func TestDetectFromNft_SaysWhichFamilyTheRedirectTakes(t *testing.T) {
	both := strings.Replace(nftV4Redirect, "meta nfproto ipv4 udp", "udp", 1)
	for _, tc := range []struct {
		name, ruleset string
		v4, v6        bool
	}{
		{"narrowed to IPv4", nftV4Redirect, true, false},
		{"both families", both, true, true},
		{"narrowed by an IPv4 address match", strings.Replace(both, "udp dport 53", "ip saddr 10.66.0.0/24 udp dport 53", 1), true, false},
		{"reached through a jump narrowed to IPv4", strings.Replace(both, `iifname "br-lan" jump`, `meta nfproto ipv4 iifname "br-lan" jump`, 1), true, false},
		{"in an IPv4 table", strings.Replace(both, "table inet fw4", "table ip nat", 1), true, false},
		{"in an IPv6 table", strings.Replace(both, "table inet fw4", "table ip6 nat", 1), false, true},
		// In an inet table a NAT statement for one family translates that family alone.
		{"an IPv4 dnat in an inet table", strings.Replace(both, "redirect to :53", "dnat ip to 10.66.0.1:53", 1), true, false},
		{"an IPv6 dnat in an inet table", strings.Replace(both, "redirect to :53", "dnat ip6 to [fd00::1]:53", 1), false, true},
		{"narrowed to IPv6", strings.Replace(both, "udp dport 53", "meta nfproto ipv6 udp dport 53", 1), false, true},
	} {
		f := DetectFromNft(tc.ruleset)
		if f.Hijack53 != tc.v4 || f.Guards4.Names("br-lan") != tc.v4 {
			t.Errorf("%s: Hijack53=%v Guards4=%+v, want IPv4 taken from br-lan: %v", tc.name, f.Hijack53, f.Guards4, tc.v4)
		}
		if f.Guards6.Names("br-lan") != tc.v6 {
			t.Errorf("%s: Guards6=%+v, want IPv6 taken from br-lan: %v", tc.name, f.Guards6, tc.v6)
		}
		if f.Guards4.Any || f.Guards6.Any {
			t.Errorf("%s: the redirect is reached from br-lan alone, not from every interface: %+v %+v", tc.name, f.Guards4, f.Guards6)
		}
	}
}

// The interface a redirect guards is read from the rule or from the jump that leads to it.
func TestDetectFromNft_ReadsTheInterfaceARedirectIsBoundTo(t *testing.T) {
	const head = "table inet fw4 {\n\tchain dstnat {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\t"
	for _, tc := range []struct {
		name, rule string
		any        bool
		ifaces     string
	}{
		{"named on the rule", `iifname "br-lan" udp dport 53 redirect to :53`, false, "br-lan"},
		{"a set of names", `iifname { "br-lan", "br-guest" } udp dport 53 redirect to :53`, false, "br-lan br-guest"},
		{"no interface", `udp dport 53 redirect to :53`, true, ""},
		// Bound in a way that names no interface: for IPv4 the redirect is taken for every one.
		{"a pattern", `iifname "br-*" udp dport 53 redirect to :53`, true, ""},
		{"a named set", `iifname @lan_devices udp dport 53 redirect to :53`, true, ""},
	} {
		f := DetectFromNft(head + tc.rule + "\n\t}\n}\n")
		if f.Guards4.Any != tc.any || strings.Join(f.Guards4.Ifaces, " ") != tc.ifaces {
			t.Errorf("%s: Guards4 = %+v, want any=%v ifaces=%q", tc.name, f.Guards4, tc.any, tc.ifaces)
		}
	}

	// All but one: every interface except the one named.
	f := DetectFromNft(head + `iifname != "wan" udp dport 53 redirect to :53` + "\n\t}\n}\n")
	if f.Guards4.Any || !f.Guards4.Covers("br-lan") || f.Guards4.Covers("wan") || !f.Guards6.Covers("br-lan") || f.Guards6.Covers("wan") {
		t.Errorf("all but wan: Guards4 = %+v Guards6 = %+v", f.Guards4, f.Guards6)
	}
	// A rule behind a jump for one interface that names another is never met.
	f = DetectFromNft(head + `iifname "br-lan" jump dstnat_lan` + "\n\t}\n\tchain dstnat_lan {\n\t\t" +
		`iifname "br-guest" udp dport 53 redirect to :53` + "\n\t}\n}\n")
	if f.Hijack53 || f.Guards6.Covers("br-lan") || f.Guards6.Covers("br-guest") {
		t.Errorf("a redirect no packet reaches was counted: %+v", f)
	}
	// A jump that leaves an interface out, then a rule that names it: not met either.
	f = DetectFromNft(head + `iifname != "br-lan" jump dstnat_rest` + "\n\t}\n\tchain dstnat_rest {\n\t\t" +
		`iifname { "br-lan", "br-guest" } udp dport 53 redirect to :53` + "\n\t}\n}\n")
	if f.Guards4.Names("br-lan") || !f.Guards4.Names("br-guest") {
		t.Errorf("an interface the jump left out was counted: %+v", f.Guards4)
	}
}

// For IPv6 a redirect counts for an interface only when it is known to take it. One bound by a
// pattern, a named set, to every interface but the LAN, or to one source prefix says nothing about
// the LAN, and counted as "every interface" it hid the LAN's gap.
func TestRunEffectivePath_AnIPv6RedirectThatIsNotTheLansDoesNotCoverIt(t *testing.T) {
	const addrs = "5: br-lan    inet 10.66.0.1/24 brd 10.66.0.255 scope global br-lan\n" +
		"5: br-lan    inet6 2001:db8:5::1/64 scope global dynamic\n" +
		"3: wan    inet6 2001:db8:ffff::2/64 scope global dynamic\n"
	const viaWan = "default from 2001:db8:5::/56 via fe80::1 dev wan proto static metric 512\n"
	with := func(rule string) string {
		return strings.Replace(nftV4Redirect, "\t\tiifname \"br-lan\" jump dstnat_lan\n", "\t\tiifname \"br-lan\" jump dstnat_lan\n\t\t"+rule+"\n", 1)
	}
	for _, tc := range []struct {
		name, rule string
		gap        bool
	}{
		{"none beside the IPv4-only one", `tcp dport 22 accept`, true},
		{"bound by a pattern", `iifname "wg*" udp dport 53 redirect to :53`, true},
		{"bound to a named set", `iifname @tunnels udp dport 53 redirect to :53`, true},
		{"bound to every interface but the LAN", `iifname != "br-lan" udp dport 53 redirect to :53`, true},
		{"for one source prefix", `ip6 saddr fd00::/8 udp dport 53 redirect to :53`, true},
		{"bound to another LAN", `iifname "br-guest" udp dport 53 redirect to :53`, true},
		// These do take IPv6 from the LAN.
		{"bound to nothing", `udp dport 53 redirect to :53`, false},
		{"bound to every interface but the uplink", `iifname != "wan" udp dport 53 redirect to :53`, false},
		{"bound to a pattern that is not the LAN, and to the LAN", `iifname { "wg*", "br-lan" } meta nfproto ipv6 udp dport 53 redirect to :53`, false},
	} {
		ep := RunEffectivePath(nftRun(with(tc.rule), addrs, viaWan))
		if !ep.Hijack53 {
			t.Fatalf("%s: the IPv4 redirect must be read: %+v", tc.name, ep)
		}
		if got := len(ep.IPv6Gaps) == 1; got != tc.gap {
			t.Errorf("%s: IPv6Gaps = %v, want a gap %v", tc.name, ep.IPv6Gaps, tc.gap)
		}
	}
}

// Chain names repeat across tables. Looked up by name alone, the table listed last replaced the
// others, and a redirect in the first was not seen.
func TestDetectFromNft_AChainIsReadInItsOwnTable(t *testing.T) {
	ruleset := `table ip nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		udp dport 53 counter redirect to :53
	}
}
table ip6 nat {
	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
	}
}
table inet other {
	chain dstnat_lan {
		udp dport 53 counter redirect to :5353
	}
}
`
	f := DetectFromNft(ruleset)
	if !f.Hijack53 || f.Hijack53To != "53" {
		t.Errorf("the IPv4 table's redirect: Hijack53=%v to %q", f.Hijack53, f.Hijack53To)
	}
	if f.Guards6.Any || len(f.Guards6.Ifaces) > 0 || !f.Guards4.Any {
		t.Errorf("the IPv6 table holds no redirect, and the one in the third table is reached from no hook: %+v %+v", f.Guards4, f.Guards6)
	}
}

// nftRun is a router with no iptables binary, read through nftables.
func nftRun(ruleset, addrs, v6Default string) Runner {
	return func(name string, args ...string) (string, error) {
		j := strings.Join(args, " ")
		switch {
		case name == "iptables" || name == "ip6tables":
			return "", os.ErrNotExist
		case name == "nft":
			return ruleset, nil
		case name == "ip" && j == "-o addr":
			return addrs, nil
		case name == "ip" && strings.HasPrefix(j, "-6 route show"):
			return v6Default, nil
		}
		return "", nil
	}
}

// On the nftables path IPv6 was not looked at: one rule in an inet table was taken to cover both
// families. An IPv4-only redirect on a LAN with routable IPv6 leaves port 53 open to a client that
// asks over IPv6.
func TestRunEffectivePath_AnIPv4OnlyNftRedirectOnALanWithIPv6IsAGap(t *testing.T) {
	const lanV4 = "5: br-lan    inet 10.66.0.1/24 brd 10.66.0.255 scope global br-lan\n"
	const lanV6 = "5: br-lan    inet6 2001:db8:5::1/64 scope global dynamic\n"
	const wanV6 = "3: wan    inet6 2001:db8:ffff::2/64 scope global dynamic\n"
	const viaWan = "default from 2001:db8:5::/56 via fe80::1 dev wan proto static metric 512\n"
	both := strings.Replace(nftV4Redirect, "meta nfproto ipv4 udp", "udp", 1)

	// Two LANs: the redirect for br-lan is IPv4 only, the guest one takes both families.
	twoLans := `table inet fw4 {
	chain dstnat {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "br-lan" jump dstnat_lan
		iifname "br-guest" jump dstnat_guest
	}
	chain dstnat_lan {
		meta nfproto ipv4 udp dport 53 counter redirect to :53
	}
	chain dstnat_guest {
		udp dport 53 counter redirect to :53
	}
}
`
	const guestV6 = "7: br-guest    inet6 2001:db8:7::1/64 scope global dynamic\n"
	unbound := strings.Replace(nftV4Redirect, `iifname "br-lan" jump`, "jump", 1)

	for _, tc := range []struct {
		name          string
		ruleset, addr string
		v6Default     string
		gap           bool
	}{
		{"IPv4-only redirect, LAN has IPv6", nftV4Redirect, lanV4 + lanV6 + wanV6, viaWan, true},
		{"IPv4-only redirect, IPv6 on the uplink alone", nftV4Redirect, lanV4 + wanV6, viaWan, false},
		{"IPv4-only redirect, no IPv6 at all", nftV4Redirect, lanV4, viaWan, false},
		{"redirect for both families, LAN has IPv6", both, lanV4 + lanV6 + wanV6, viaWan, false},
		// A redirect that takes IPv6 from another LAN says nothing about this one.
		{"IPv6 taken on the guest LAN only, the LAN has IPv6", twoLans, lanV4 + lanV6 + guestV6 + wanV6, viaWan, true},
		{"IPv6 taken on the guest LAN, which alone has IPv6", twoLans, lanV4 + guestV6 + wanV6, viaWan, false},
		// A redirect bound to br-lan never makes the uplink a LAN, with or without a default route.
		{"bound redirect, no IPv6 default route, IPv6 on the uplink alone", nftV4Redirect, lanV4 + wanV6, "", false},
		// Bound to nothing: the uplink is told by the IPv6 default route, and without one only a bridge is a LAN.
		{"unbound redirect, IPv6 on the uplink alone", unbound, lanV4 + wanV6, viaWan, false},
		{"unbound redirect, no IPv6 default route, IPv6 on the uplink alone", unbound, lanV4 + wanV6, "", false},
		{"unbound redirect, no IPv6 default route, the bridge has IPv6", unbound, lanV4 + lanV6 + wanV6, "", true},
		// A bridge no IPv4 redirect takes either is not a gap of IPv6's: IPv6 lacks nothing IPv4 has there.
		{"bound redirect, another bridge with IPv6 and no redirect at all", nftV4Redirect, lanV4 + guestV6 + wanV6, viaWan, false},
	} {
		ep := RunEffectivePath(nftRun(tc.ruleset, tc.addr, tc.v6Default))
		if !ep.Hijack53 || ep.RulesUnknown {
			t.Fatalf("%s: the redirect must be read: %+v", tc.name, ep)
		}
		got := len(ep.IPv6Gaps) == 1 && ep.IPv6Gaps[0] == GapPlain53
		if got != tc.gap {
			t.Errorf("%s: IPv6Gaps = %v, want a plain-DNS gap %v", tc.name, ep.IPv6Gaps, tc.gap)
		}
		if tc.gap && (!ep.LeakRisk || !strings.Contains(strings.Join(ep.Notes, " "), "br-lan holds a routable address")) {
			t.Errorf("%s: the verdict must say so: leak=%v notes=%q", tc.name, ep.LeakRisk, ep.Notes)
		}
	}
}
