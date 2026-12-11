package pbr

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

func fakeIPPlan(t *testing.T, fast bool) *Plan {
	t.Helper()
	p := keeneticProfile()
	p.RoutingLists[0].FakeIP = true
	pl, _, err := Compile(p, Options{CollectDomainZones: true, FastDNS: fast})
	if err != nil {
		t.Fatal(err)
	}
	return pl
}

func fakeIPOptions() IpsetOptions {
	return IpsetOptions{DynamicDomainSets: true, FakeIPDNS: "127.0.0.1#5359", FakeIPState: "/tmp/wayhop/fakeip", LANIfaces: []string{"br0", "br3"}}
}

// A FakeIP list's names go to the FakeIP resolver instead of filling the set from dnsmasq.
func TestDnsmasqFakeIPServerLines(t *testing.T) {
	pl := fakeIPPlan(t, true)
	if !pl.HasFakeIPZone() {
		t.Fatal("the FakeIP list compiled into no FakeIP zone")
	}
	conf := pl.DnsmasqIpsetConfig(fakeIPOptions(), 1024)
	mustContain(t, conf, "server=/youtu.be/youtube.com/127.0.0.1#5359\n")
	if strings.Contains(conf, "ipset=/youtu.be") {
		t.Fatalf("a FakeIP list still fills its set from dnsmasq:\n%s", conf)
	}
	plain := pl.DnsmasqIpsetConfig(IpsetOptions{DynamicDomainSets: true}, 1024)
	if !strings.Contains(plain, "ipset=/youtu.be/youtube.com/") || strings.Contains(plain, "#5359") {
		t.Fatalf("without FakeIPDNS the list must use its set:\n%s", plain)
	}
}

// FakeIP needs the resolver-fed sets (fast mode), an unscoped list and a WayHop-routed exit.
func TestFakeIPZoneConditions(t *testing.T) {
	io := fakeIPOptions()
	io.DynamicDomainSets = false
	pl := fakeIPPlan(t, false)
	if pl.FakeIPOn(io) || strings.Contains(pl.DnsmasqIpsetConfig(io, 1024), "#5359") || strings.Contains(pl.RenderIptablesScript(io), "WH_FAKEIP") {
		t.Fatal("FakeIP rendered without the resolver-fed sets")
	}
	if !pl.FakeIPOn(fakeIPOptions()) {
		t.Fatal("a plane compiled for KeeneticOS (collecting names, no nft fast DNS) must carry FakeIP")
	}
	p := keeneticProfile()
	p.RoutingLists[0].FakeIP = true
	p.RoutingLists[0].ScopeMode, p.RoutingLists[0].ScopeGroups = "only", []string{"kids"}
	p.DeviceGroups = []model.DeviceGroup{{ID: "kids", Members: []model.DeviceMember{{MAC: "aa:bb:cc:dd:ee:01", IP: "192.168.50.20"}}}}
	pl, _, err := Compile(p, Options{CollectDomainZones: true, FastDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if pl.HasFakeIPZone() {
		t.Fatal("a device-scoped list (two zones, two sets) must not use FakeIP")
	}
}

// A kill-switched FakeIP list is pinned to the FakeIP resolver alone, never to both resolvers.
func TestFakeIPKillSwitchPinsOnce(t *testing.T) {
	p := backstopProfile()
	p.RoutingLists[0].FakeIP = true
	pl, _, err := Compile(p, Options{CollectDomainZones: true, FastDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	io := fakeIPOptions()
	io.KillSwitchDNS = "127.0.0.1#5353"
	conf := pl.DnsmasqIpsetConfig(io, 1024)
	if strings.Contains(conf, "youtube.com/127.0.0.1#5353") {
		t.Fatalf("FakeIP names pinned to the kill switch listener too:\n%s", conf)
	}
	mustContain(t, conf, "youtube.com/127.0.0.1#5359\n")
}

// The program carries the static half: the refusal in the filter section, the chain, its jumps and
// the data restores after the mangle chain.
func TestFakeIPProgramParts(t *testing.T) {
	pl := fakeIPPlan(t, true)
	prog := pl.RenderIptablesScript(fakeIPOptions())
	refusal := "iptables -C FORWARD -d 198.18.0.0/15 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null || iptables -I FORWARD -d 198.18.0.0/15 -j REJECT --reject-with icmp-port-unreachable\n"
	mustContain(t, prog, refusal)
	end := strings.Index(prog, FilterSectionEnd)
	if end < 0 || strings.Index(prog, refusal) > end {
		t.Fatalf("the refusal must be in the filter section a filter rebuild re-runs:\n%s", prog)
	}
	mustContain(t, prog, "iptables -t nat -C PREROUTING -i br+ -d 198.18.0.0/15 -j WH_FAKEIP 2>/dev/null || iptables -t nat -I PREROUTING -i br+ -d 198.18.0.0/15 -j WH_FAKEIP\n")
	mustContain(t, prog, "if [ -r /tmp/wayhop/fakeip.nat ]; then iptables_restore --noflush < /tmp/wayhop/fakeip.nat; fi\n")
	mustContain(t, prog, "if [ -r /tmp/wayhop/fakeip.ipset ]; then ipset restore -! < /tmp/wayhop/fakeip.ipset; fi\n")
	// With no mapping yet the program must still succeed: Apply reads its exit status.
	if !strings.HasSuffix(prog, "fi\n") {
		t.Fatal("the program must not end on a test that fails when a data file is missing")
	}
	if strings.Index(prog, "fakeip.nat") < strings.LastIndex(prog, "-j MARK --set-xmark") {
		t.Fatal("the mappings must be restored after the mangle chain that sets the marks they match")
	}
	if strings.Contains(prog, ". /tmp") || strings.Contains(prog, "source ") {
		t.Fatal("the hook must never run a file as shell")
	}
	td := pl.RenderTeardownScript(Options{}, fakeIPOptions())
	for _, want := range []string{"-D PREROUTING -i br+ -d 198.18.0.0/15 -j WH_FAKEIP", "-D PREROUTING -d 198.18.0.0/15 -j WH_FAKEIP", "-D FORWARD -d 198.18.0.0/15 -j REJECT", "-F WH_FAKEIP", "-X WH_FAKEIP"} {
		mustContain(t, td, want)
	}
	// Unsafe paths never reach the program.
	io := fakeIPOptions()
	io.FakeIPState = "/tmp/x;reboot"
	if strings.Contains(pl.RenderIptablesScript(io), "reboot") {
		t.Fatal("an unsafe state path reached the program")
	}
	mark, mask, ok := pl.FakeIPZoneMark(pl.Zones[0].Name)
	if !ok || !strings.HasPrefix(mark, "0x") || mask != hexMark(pl.Mask) {
		t.Fatalf("zone mark %q/%q %v", mark, mask, ok)
	}
}

// The KeeneticOS program (the one the artifact and the hook carry) has the FakeIP parts too.
func TestFakeIPInTheKeeneticProgram(t *testing.T) {
	pl := fakeIPPlan(t, false)
	prog := pl.RenderKeeneticScript(Options{}, fakeIPOptions())
	mustContain(t, prog, "-j WH_FAKEIP\n")
	mustContain(t, prog, "-d 198.18.0.0/15 -j REJECT")
	mustContain(t, prog, "fakeip.nat")
	if strings.Index(prog, "fakeip.nat") < strings.LastIndex(prog, "-j MARK --set-xmark") {
		t.Fatal("the mappings must be restored after the mangle chain")
	}
}
