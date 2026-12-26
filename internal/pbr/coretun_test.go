package pbr

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// coreTunProfile is a KeeneticOS profile: a tunnel, three proxies and groups of them.
func coreTunProfile(lists []model.RoutingList, rules ...model.Rule) *model.Profile {
	proxy := func(id, server string) model.Endpoint {
		return model.Endpoint{ID: id, Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: server, Port: 443}
	}
	return &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "awg", Enabled: true, Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Server: "192.0.2.1", Port: 51820},
			proxy("vless", "192.0.2.10"), proxy("hy2", "192.0.2.11"), proxy("trojan", "192.0.2.12"),
		},
		Groups: []model.Group{
			{ID: "proxies", Type: model.GroupURLTest, Members: []string{"hy2", "trojan"}},
			{ID: "held", Type: model.GroupFallback, Members: []string{"vless"}, KillSwitch: true},
			{ID: "mixed", Type: model.GroupURLTest, Members: []string{"vless", "awg"}},
		},
		DeviceGroups: []model.DeviceGroup{{ID: "kids", Members: []model.DeviceMember{{IP: "192.168.77.20"}}}},
		RoutingLists: lists, Rules: rules,
	}
}

func coreTunCompile(t *testing.T, p *model.Profile) (*Plan, []Warning) {
	t.Helper()
	pl, warns, err := Compile(p, Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true, Devices: map[string]string{"awg": "nwg0"}})
	if err != nil {
		t.Fatal(err)
	}
	return pl, warns
}

func egressOf(t *testing.T, pl *Plan, zone string) Egress {
	t.Helper()
	for _, z := range pl.Zones {
		if z.Name != zone {
			continue
		}
		for _, e := range pl.Egresses {
			if e.Tag == z.EgressTag {
				if e.Mark != z.Mark {
					t.Fatalf("%s: mark %#x, its egress has %#x", zone, z.Mark, e.Mark)
				}
				return e
			}
		}
	}
	t.Fatalf("no zone %s with an egress in %+v", zone, pl.Zones)
	return Egress{}
}

func listOf(id, out string, entries ...string) model.RoutingList {
	return model.RoutingList{ID: id, Enabled: true, Outbound: out, Manual: entries}
}

// Every list whose exit is a proxy, or a group of proxies, is marked into that exit's own TUN of the core's.
func TestCoreTunsCarryProxyLists(t *testing.T) {
	scoped := listOf("kids", "vless", "198.51.100.64/26")
	scoped.ScopeMode, scoped.ScopeGroups = "only", []string{"kids"}
	pl, warns := coreTunCompile(t, coreTunProfile([]model.RoutingList{
		listOf("one", "vless", "198.51.100.0/26"),
		listOf("two", "proxies", "203.0.113.0/25"),
		listOf("names", "proxies", "video.example"),
		listOf("wg", "awg", "203.0.113.128/25"),
		listOf("mix", "mixed", "192.0.2.128/25"),
		scoped,
	}, model.Rule{ID: "r", Outbound: "hy2", IPCIDR: []string{"192.0.2.64/28"}}))
	if len(warns) != 0 {
		t.Errorf("warnings: %+v", warns)
	}
	for zone, out := range map[string]string{"list_one": "vless", "list_two": "proxies", "list_names": "proxies", "list_kids_di": "vless", "rule_r": "hy2"} {
		if e := egressOf(t, pl, zone); e.Kind != EgressInterface || e.Iface != CoreTunIface(out) || !e.Core || e.FailClosed {
			t.Errorf("%s: %+v, want the TUN of %s", zone, e, out)
		}
	}
	for zone := range map[string]bool{"list_wg": true, "list_mix": true} { // a group with a tunnel in it goes by the tunnel
		if e := egressOf(t, pl, zone); e.Iface != "nwg0" || e.Core {
			t.Errorf("%s: %+v", zone, e)
		}
	}
	if len(pl.CoreTuns) != 3 {
		t.Fatalf("TUNs: %+v", pl.CoreTuns)
	}
	seen := map[string]bool{}
	for _, c := range pl.CoreTuns {
		if c.Iface != CoreTunIface(c.Outbound) || !IsCoreTunIface(c.Iface) || len(c.Iface) > 15 || seen[c.Iface] || seen[c.Addr] {
			t.Errorf("TUN %+v", c)
		}
		seen[c.Iface], seen[c.Addr] = true, true
	}
	for _, srv := range []string{"192.0.2.10/32", "192.0.2.11/32", "192.0.2.12/32"} {
		if !slices.Contains(pl.BypassV4, srv) {
			t.Errorf("the server %s of a proxy in use is not in the bypass set %v", srv, pl.BypassV4)
		}
	}
	io := IpsetOptions{WanIface: "eth3", LANIfaces: []string{"br0"}}
	script, down := pl.RenderKeeneticScript(Options{}, io), pl.RenderTeardownScript(Options{}, io)
	for _, c := range pl.CoreTuns {
		e := Egress{}
		for _, x := range pl.Egresses {
			if x.Tag == c.Outbound {
				e = x
			}
		}
		for _, want := range []string{
			fmt.Sprintf("ip route add default dev %s table %d 2>/dev/null || true\n", c.Iface, e.Table),
			fmt.Sprintf("fwmark %s/%s table %d", hexMark(e.Mark), hexMark(pl.Mask), e.Table),
		} {
			if !strings.Contains(script, want) {
				t.Errorf("the program lacks %q", want)
			}
		}
		if want := fmt.Sprintf("ip route flush table %d", e.Table); !strings.Contains(down, want) {
			t.Errorf("the teardown lacks %q", want)
		}
	}
	if strings.Contains(script, "blackhole default") {
		t.Error("nothing here has a kill switch, and a table drops")
	}
}

// A kill switch holds a proxy's list as it holds a tunnel's: by the table's blackhole and the backstop.
func TestCoreTunsKillSwitch(t *testing.T) {
	block := listOf("own", "vless", "203.0.113.0/25")
	block.Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: model.OnAllDownBlock}
	pl, _ := coreTunCompile(t, coreTunProfile([]model.RoutingList{
		listOf("ks", "held", "198.51.100.0/25", "2001:db8:1::/48"), block, listOf("open", "vless", "192.0.2.128/25"),
	}))
	if e := egressOf(t, pl, "list_ks"); !e.FailClosed || !e.Core || e.Iface != CoreTunIface("held") {
		t.Errorf("list_ks: %+v", e)
	}
	// The list's own block needs a table of its own, or the open list's table would let it out.
	own, open := egressOf(t, pl, "list_own"), egressOf(t, pl, "list_open")
	if !own.FailClosed || !own.Core || own.Iface != CoreTunIface("vless") || own.Table == open.Table || open.FailClosed || !open.Core {
		t.Errorf("own %+v, open %+v", own, open)
	}
	if only := pl.KillSwitchCoreOnly(); len(only) != 0 {
		t.Errorf("held by the core alone: %v", only)
	}
	io := IpsetOptions{WanIface: "eth3", LANIfaces: []string{"br0"}}
	script := pl.RenderKeeneticScript(Options{}, io)
	for _, e := range []Egress{egressOf(t, pl, "list_ks"), own} {
		for _, fam := range []string{"ip", "ip -6"} {
			if want := fmt.Sprintf("%s route replace blackhole default metric", fam); !strings.Contains(script, want) || !strings.Contains(script, fmt.Sprintf("table %d", e.Table)) {
				t.Errorf("table %d has no %s blackhole", e.Table, fam)
			}
		}
	}
	if !pl.KillSwitchBackstop(io).Active() {
		t.Error("no backstop over a kill-switched proxy list")
	}
}

// Past the limit a kill-switched list is blocked, never left to the provider; an open one is named in a warning.
func TestCoreTunsPastTheLimit(t *testing.T) {
	p := coreTunProfile(nil)
	for i := 0; i < MaxCoreTuns+2; i++ {
		id := fmt.Sprintf("p%d", i)
		p.Endpoints = append(p.Endpoints, model.Endpoint{ID: id, Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "192.0.2.50", Port: 443})
		p.RoutingLists = append(p.RoutingLists, listOf("l"+id, id, fmt.Sprintf("198.51.100.%d", i)))
	}
	pl, warns := coreTunCompile(t, p)
	if len(pl.CoreTuns) != MaxCoreTuns || len(warns) != 2 || !warns[0].ProxyExit || len(pl.CoreBlocked()) != 0 {
		t.Fatalf("%d TUNs, warnings %+v", len(pl.CoreTuns), warns)
	}
	for i := range p.RoutingLists {
		p.RoutingLists[i].Fastest = &model.FastestPolicy{Enabled: true, OnAllDown: model.OnAllDownBlock}
	}
	pl, _ = coreTunCompile(t, p)
	last := fmt.Sprintf("lp%d", MaxCoreTuns+1)
	if e := egressOf(t, pl, "list_"+last); e.Kind != EgressBlackhole {
		t.Errorf("the last list: %+v, want a block", e)
	}
	if b := pl.CoreBlocked(); len(b) != 2 || b[1].ID != last {
		t.Errorf("blocked: %v", b)
	}
	for _, z := range pl.Zones {
		if z.Name == "list_"+last && !z.KillSwitchBlock {
			t.Error("the blocked list is not held by the backstop")
		}
	}
	// A kill-switched exit takes its TUN before an open one, wherever it stands in the profile.
	for i := range p.RoutingLists[:len(p.RoutingLists)-1] {
		p.RoutingLists[i].Fastest = nil
	}
	pl, _ = coreTunCompile(t, p)
	if e := egressOf(t, pl, "list_"+last); !e.Core || !e.FailClosed {
		t.Errorf("the only kill-switched list: %+v, want a TUN", e)
	}
}

// Nothing changes for a plane that does not ask for the core's TUNs.
func TestCoreTunsOffElsewhere(t *testing.T) {
	p := coreTunProfile([]model.RoutingList{listOf("one", "vless", "198.51.100.0/26"), listOf("ks", "held", "203.0.113.0/25")})
	pl, warns, err := Compile(p, Options{ListEgresses: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.Zones) != 0 || len(pl.CoreTuns) != 0 || len(warns) != 2 || len(pl.GuardCore) != 1 {
		t.Errorf("zones %+v, TUNs %+v, warnings %+v", pl.Zones, pl.CoreTuns, warns)
	}
}
