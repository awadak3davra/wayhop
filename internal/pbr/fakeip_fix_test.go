package pbr

import (
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A plane replaced by one that keeps FakeIP must not flush the DNAT chain the new program just filled.
func TestRetireKeepsFakeIPChain(t *testing.T) {
	pl, io := fakeIPPlan(t, true), fakeIPOptions()
	next := pl.RenderKeeneticScript(Options{}, io)
	retire := RetireProgram(pl.RenderTeardownScript(Options{}, io), next, nil)
	bads := []string{"-t nat -F " + FakeIPChain, "-t nat -X " + FakeIPChain, "-t nat -D " + fakeIPJump(),
		"-D " + fakeIPRefusal(), "-D " + fakeIPGapDrop(pl.Mask)}
	for _, bad := range bads {
		if strings.Contains(retire, bad) {
			t.Fatalf("retire undoes the new plane: %q\n%s", bad, retire)
		}
	}
	// A plane without FakeIP still removes the chain.
	plain := fakeIPPlan(t, true)
	for i := range plain.Zones {
		plain.Zones[i].FakeIP = false
	}
	retire = RetireProgram(pl.RenderTeardownScript(Options{}, io), plain.RenderKeeneticScript(Options{}, io), nil)
	if !strings.Contains(retire, "iptables -t nat -F "+FakeIPChain) {
		t.Fatalf("retire keeps the chain of a plane that dropped FakeIP:\n%s", retire)
	}
}

// An established mapped flow that lost its mark is dropped, in the original direction only, and the
// teardown removes the rule again.
func TestFakeIPGapDrop(t *testing.T) {
	pl, io := fakeIPPlan(t, true), fakeIPOptions()
	script := pl.RenderKeeneticScript(Options{}, io)
	want := "FORWARD -m conntrack --ctstate DNAT --ctorigdst 198.18.0.0/15 --ctdir ORIGINAL -m mark --mark 0x0/0xff0000 -j DROP"
	mustContain(t, script, "iptables -C "+want+" 2>/dev/null || iptables -I "+want+"\n")
	mustContain(t, pl.RenderTeardownScript(Options{}, io), "while iptables -D "+want+" 2>/dev/null; do :; done\n")
}

// Without a state path the plane installs no DNAT, so dnsmasq must not send the names to the
// FakeIP resolver either: the list falls back to its set.
func TestFakeIPNoLANNoServerLines(t *testing.T) {
	pl, io := fakeIPPlan(t, true), fakeIPOptions()
	io.FakeIPState = ""
	conf := pl.DnsmasqIpsetConfig(io, 1024)
	if strings.Contains(conf, "#5359") || !strings.Contains(conf, "ipset=/youtu.be/youtube.com/") {
		t.Fatalf("FakeIP names sent to a resolver with no plane behind it:\n%s", conf)
	}
}

// Names another list shares with a FakeIP list: the same name stays the FakeIP list's alone, a longer
// one is resolved by the usual servers, and Review hears of both (and of a FakeIP name under a shorter
// name of another list).
func TestFakeIPOverlapWithPlainList(t *testing.T) {
	p := keeneticProfile()
	p.RoutingLists[0].FakeIP = true
	p.RoutingLists = append(p.RoutingLists,
		model.RoutingList{ID: "plain", Enabled: true, Outbound: "failover_with_wan", Manual: []string{"youtube.com", "m.youtube.com", "example.org"}})
	p.RoutingLists[0].Manual = append(p.RoutingLists[0].Manual, "www.example.org")
	pl, _, err := Compile(p, Options{CollectDomainZones: true, FastDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	conf := pl.DnsmasqIpsetConfig(fakeIPOptions(), 1024)
	mustContain(t, conf, "server=/m.youtube.com/#\n")
	for _, line := range strings.Split(conf, "\n") {
		if strings.HasPrefix(line, "ipset=") && strings.Contains(line, "plain") && strings.Contains(line, "/youtube.com/") {
			t.Fatalf("the plain list still fills its set for the FakeIP name: %q\n%s", line, conf)
		}
	}
	got := map[string]FakeIPOverlap{}
	for _, o := range pl.FakeIPOverlaps() {
		got[o.Name] = o
	}
	if !got["youtube.com"].Same || got["m.youtube.com"].Same || got["m.youtube.com"].Covered || !got["www.example.org"].Covered {
		t.Fatalf("overlaps: %+v", got)
	}
}
