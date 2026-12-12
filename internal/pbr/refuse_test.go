package pbr

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// refuseProfile: a kill-switched list the core guard's form blocked (bank) beside an ordinary tunnel
// list whose names include one under the blocked list's and one of its own.
func refuseProfile() *model.Profile {
	p := keeneticProfile()
	p.RoutingLists = append(p.RoutingLists,
		model.RoutingList{ID: "bank", Enabled: true, Outbound: model.OutboundBlock, Manual: []string{"bank.example", "198.18.50.0/24"}},
		model.RoutingList{ID: "shared", Enabled: true, Outbound: "failover_with_wan", Manual: []string{"bank.example", "other.example"}})
	return p
}

// No refusal asked: the plan renders byte for byte as before (no field, no line).
func TestRefuseNothingByDefault(t *testing.T) {
	plan, _, err := Compile(refuseProfile(), Options{CollectDomainZones: true})
	if err != nil {
		t.Fatal(err)
	}
	if plan.RefusesNames() || plan.RefusedNames != nil {
		t.Fatalf("refusal without asking: %+v", plan.RefusedNames)
	}
	if dq := plan.DnsmasqIpsetConfig(IpsetOptions{}, 1024); strings.Contains(dq, "address=") || strings.Contains(dq, RefuseHeader) {
		t.Fatalf("refusal lines without asking:\n%s", dq)
	}
}

// KeeneticOS policy file: the refused names get `address=/name/` (NXDOMAIN) and no ipset line of any
// zone; the other names keep theirs.
func TestRefuseNamesKeeneticPolicyFile(t *testing.T) {
	plan, _, err := Compile(refuseProfile(), Options{CollectDomainZones: true, RefuseNames: []string{"Bank.example", "*.pay.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"bank.example", "pay.example"}; !reflect.DeepEqual(plan.RefusedNames, want) {
		t.Fatalf("refused = %v, want %v", plan.RefusedNames, want)
	}
	dq := plan.DnsmasqIpsetConfig(IpsetOptions{DynamicDomainSets: true}, 1024)
	mustContain(t, dq, RefuseHeader+"\naddress=/bank.example/pay.example/\n")
	mustContain(t, dq, "ipset=/other.example/")
	mustContain(t, dq, "address=/"+FastCanaryName+"/"+FastCanaryAddr)
	for _, line := range strings.Split(dq, "\n") {
		if strings.Contains(line, "bank.example") && !IsRefusalLine(line) {
			t.Fatalf("a refused name is still resolved by %q:\n%s", line, dq)
		}
	}
	if IsRefusalLine("address=/" + FastCanaryName + "/" + FastCanaryAddr) {
		t.Fatal("the canary is not a refusal")
	}
}

// OpenWrt fast snippet: the same, and `address=/#/` when every name is refused; a plan whose only
// names are refused still renders a snippet (and its canary).
func TestRefuseNamesFastSnippet(t *testing.T) {
	plan, _, err := Compile(refuseProfile(), Options{FastDNS: true, RefuseNames: []string{"bank.example"}, RefuseAllNames: true})
	if err != nil {
		t.Fatal(err)
	}
	snip := plan.RenderFastDnsmasq(nil)
	mustContain(t, snip, "\naddress=/bank.example/\naddress=/#/\n")
	mustContain(t, snip, "nftset=/other.example/")
	if strings.Contains(snip, "nftset=/bank.example") || strings.Contains(snip, "/bank.example/4#") {
		t.Fatalf("a refused name still fills a set:\n%s", snip)
	}
	only, _, err := Compile(&model.Profile{RoutingLists: []model.RoutingList{
		{ID: "ip", Enabled: true, Outbound: model.OutboundBlock, Manual: []string{"198.18.50.0/24"}},
	}}, Options{FastDNS: true, RefuseNames: []string{"bank.example"}})
	if err != nil {
		t.Fatal(err)
	}
	snip = only.RenderFastDnsmasq(nil)
	mustContain(t, snip, FastDnsmasqHeader+"\n")
	mustContain(t, snip, "address=/bank.example/\n")
	mustContain(t, snip, "address=/"+FastCanaryName+"/")
}

// A remote rule-set list the guard's form blocked: only its id goes into the plan, its names come
// from the daemon's RAM copy at render time and are refused (and fill no set), its prefixes still fill
// the zone's rlist sets, and the other remote list's names keep their nftset lines.
func TestRefuseRemoteListNamesFastSnippet(t *testing.T) {
	src := "https://example.com/bank.srs"
	p := &model.Profile{RoutingLists: []model.RoutingList{
		{ID: "bank", Enabled: true, Outbound: model.OutboundBlock, Source: src},
		{ID: "other", Enabled: true, Outbound: model.OutboundBlock, Source: "https://example.com/other.srs"},
	}}
	sets := map[string]RemoteSet{
		"bank":  {Source: src, Domains: []string{"Bank.example", "pay.example"}, CIDRs: []string{"198.18.70.0/24"}},
		"other": {Source: "https://example.com/other.srs", Domains: []string{"ads.example"}},
	}
	plan, _, err := Compile(p, Options{FastDNS: true, RemoteSets: sets, RefuseRemoteLists: []string{"bank", "bank"}})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan.RefusedRemoteLists, []string{"bank"}) || !plan.RefusesNames() || plan.RefusedNames != nil {
		t.Fatalf("refused lists = %v names = %v", plan.RefusedRemoteLists, plan.RefusedNames)
	}
	names := map[string][]string{"bank": sets["bank"].Domains, "other": sets["other"].Domains}
	snip := plan.RenderFastDnsmasq(names)
	mustContain(t, snip, RefuseHeader+"\naddress=/bank.example/pay.example/\n")
	mustContain(t, snip, "nftset=/ads.example/")
	for _, line := range strings.Split(snip, "\n") {
		if strings.Contains(line, "bank.example") && !IsRefusalLine(line) {
			t.Fatalf("a refused remote name is still resolved by %q:\n%s", line, snip)
		}
	}
	if el := plan.RenderRemoteElements(sets); !strings.Contains(el, "198.18.70.0/24") {
		t.Fatalf("the refused list's prefixes left its sets:\n%s", el)
	}
	// Content not loaded: the header and the canary, no name (nothing to resolve either).
	if snip := plan.RenderFastDnsmasq(nil); !strings.Contains(snip, RefuseHeader) || strings.Contains(snip, "bank.example") {
		t.Fatalf("without content:\n%s", snip)
	}
}

// Gap D: refusing every name keeps the router's own recovery names (NTP, package feeds) on dnsmasq's
// ordinary servers, after the catch-all (dnsmasq matches the longest name), except a name a refusal
// covers. Without RefuseAllNames the exceptions are not even kept in the plan.
func TestRefuseAllKeepsRecoveryNames(t *testing.T) {
	plan, _, err := Compile(refuseProfile(), Options{FastDNS: true, RefuseNames: []string{"bank.example"}, RefuseAllNames: true,
		RefuseAllExcept: []string{"0.openwrt.pool.ntp.org", "Downloads.OpenWrt.org", "dl.bank.example", "bank.example", "intranet"}})
	if err != nil {
		t.Fatal(err)
	}
	snip := plan.RenderFastDnsmasq(nil)
	mustContain(t, snip, "\naddress=/#/\n"+RefuseExceptHeader+"\nserver=/0.openwrt.pool.ntp.org/downloads.openwrt.org/#\n")
	if strings.Contains(snip, "server=/bank.example") || strings.Contains(snip, "dl.bank.example/#") || strings.Contains(snip, "intranet") {
		t.Fatalf("an exception overrides a refusal:\n%s", snip)
	}
	// The same for the KeeneticOS policy file.
	dq := plan.DnsmasqIpsetConfig(IpsetOptions{}, 1024)
	mustContain(t, dq, "server=/0.openwrt.pool.ntp.org/downloads.openwrt.org/#\n")
	// A plan that refuses only some names keeps no exception (nothing else is refused).
	some, _, err := Compile(refuseProfile(), Options{FastDNS: true, RefuseNames: []string{"bank.example"}, RefuseAllExcept: []string{"ntp.example"}})
	if err != nil {
		t.Fatal(err)
	}
	if some.RefuseAllExcept != nil || strings.Contains(some.RenderFastDnsmasq(nil), "ntp.example") {
		t.Fatalf("exceptions without refusing every name: %v", some.RefuseAllExcept)
	}
}

// Many names: chunked into lines of at most fastDnsmasqLineNames names and maxLine bytes.
func TestRefuseNamesChunked(t *testing.T) {
	var names []string
	for i := 0; i < 120; i++ {
		names = append(names, strings.Repeat("a", 20)+string(rune('a'+i%26))+".n"+string(rune('a'+i/26))+".example")
	}
	plan, _, err := Compile(&model.Profile{}, Options{RefuseNames: names})
	if err != nil {
		t.Fatal(err)
	}
	lines := plan.refusalLines(300, plan.RefusedNames)
	total := 0
	for _, l := range lines[1:] {
		if len(l) > 300 || !IsRefusalLine(l) {
			t.Fatalf("bad line %q", l)
		}
		total += strings.Count(l, "/") - 1
	}
	if total != len(plan.RefusedNames) || len(plan.RefusedNames) != 120 {
		t.Fatalf("names in lines = %d, refused = %d", total, len(plan.RefusedNames))
	}
}

func TestUnrefusableNames(t *testing.T) {
	got := UnrefusableNames([]string{"bank.example", "*.ok.example", "10.0.0.0/8", "192.0.2.1", "# note", "intranet", "bad name.example", " "})
	if want := []string{"bad name.example", "intranet"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unrefusable = %v, want %v", got, want)
	}
}

// The core guard's form blocks a kill-switched list: its zone is held by the KeeneticOS backstop
// through NDM's netfilter rebuilds, as the kill-switched tunnel zone it stands in for was. An ordinary
// block list is not; a device-scoped one is named for refusal, as a scoped kill-switched zone is.
func TestKillSwitchBlockIsBackstopped(t *testing.T) {
	p := keeneticProfile()
	p.RoutingLists = append(p.RoutingLists,
		model.RoutingList{ID: "bank", Enabled: true, Outbound: model.OutboundBlock, Manual: []string{"198.18.50.0/24"}},
		model.RoutingList{ID: "ads", Enabled: true, Outbound: model.OutboundBlock, Manual: []string{"198.18.60.0/24"}})
	plain, _, err := Compile(p, Options{CollectDomainZones: true})
	if err != nil {
		t.Fatal(err)
	}
	if bs := plain.KillSwitchBackstop(IpsetOptions{}); bs.Active() {
		t.Fatalf("an ordinary block list is backstopped: %+v", bs)
	}
	plan, _, err := Compile(p, Options{CollectDomainZones: true, KillSwitchBlocks: map[string]bool{ZoneFromList + ":bank": true}})
	if err != nil {
		t.Fatal(err)
	}
	bs := plan.KillSwitchBackstop(IpsetOptions{})
	if len(bs.V4) != 1 || bs.V4[0].String() != "198.18.50.0/24" {
		t.Fatalf("backstop = %+v, want the kill-switched block list only", bs)
	}
	io := IpsetOptions{LANIfaces: []string{"br0"}}
	script := plan.RenderKeeneticScript(Options{}, io)
	mustContain(t, script, fmt.Sprintf("table %d", BackstopTable(Options{})))
	if !plan.BackstopNeedsLAN(IpsetOptions{}) {
		t.Fatal("a backstopped block list without a LAN interface must be refused")
	}

	p.DeviceGroups = []model.DeviceGroup{{ID: "kids", Members: []model.DeviceMember{{MAC: "aa:bb:cc:dd:ee:ff"}}}}
	p.RoutingLists[2].ScopeMode, p.RoutingLists[2].ScopeGroups = "only", []string{"kids"}
	scoped, _, err := Compile(p, Options{CollectDomainZones: true, KillSwitchBlocks: map[string]bool{ZoneFromList + ":bank": true}})
	if err != nil {
		t.Fatal(err)
	}
	if zs := scoped.KillSwitchScopedZones(); len(zs) == 0 {
		t.Fatal("a device-scoped kill-switch block is not named for refusal")
	}
}
