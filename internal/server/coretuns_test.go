package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// coreTunMaterialize runs an Apply's materialization on a KeeneticOS router with two proxies, a group of
// them and a tunnel NDM runs, with the kernel options pbrCompileOptions gives there.
func coreTunMaterialize(t *testing.T, mode string, change func(*model.Profile)) (executionMaterializationV1, error) {
	t.Helper()
	desired, facts, capture := keeneticKernelListTuple(t)
	desired.Config.RoutingMode = mode
	facts.KernelLANIfaces = []string{"br0"}
	p := desired.Profile
	jp := keeneticVLESS("jp")
	jp.Server = "198.51.100.41"
	p.Endpoints = append(p.Endpoints, keeneticVLESS("nl"), jp)
	p.Groups = []model.Group{
		{ID: "pxs", Name: "pxs", Type: model.GroupFallback, Members: []string{"nl", "jp"}},
		{ID: "held", Name: "held", Type: model.GroupFallback, Members: []string{"jp"}, KillSwitch: true}}
	change(&p)
	desired, err := newDesiredSnapshot(desired.Config, p, 12)
	if err != nil {
		t.Fatal(err)
	}
	m, _, err := materialize(materializeInput{desired: desired, host: facts, native: &capture,
		kernelOptions: &pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true}})
	return m, err
}

type coreTunConfig struct {
	Inbounds []map[string]any `json:"inbounds"`
	Route    struct {
		Rules []map[string]any `json:"rules"`
	} `json:"route"`
}

func readCoreTunConfig(t *testing.T, b []byte) coreTunConfig {
	t.Helper()
	var c coreTunConfig
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// singboxCheck runs the real cores named in WR_SINGBOX (several, separated by ":") over a config.
func singboxCheck(t *testing.T, config []byte) {
	t.Helper()
	for _, bin := range filepath.SplitList(os.Getenv("WR_SINGBOX")) {
		f := filepath.Join(t.TempDir(), "config.json")
		if err := os.WriteFile(f, config, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", f).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", bin, err, out)
		}
	}
}

// Every kind of list sent to a proxy meets a TUN of the core's, and what enters it can leave by its
// exit only: its rule stands ahead of the hijack, the lists and every direct.
func TestKeeneticProxyListsEnterTheCore(t *testing.T) {
	list := func(id, out string, entries ...string) model.RoutingList {
		return model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out, Manual: entries}
	}
	for _, mode := range []string{"hybrid", "fast"} {
		for name, tc := range map[string]struct {
			change func(*model.Profile)
			exits  []string // in any order
		}{
			"one proxy": {func(p *model.Profile) { p.RoutingLists = append(p.RoutingLists, list("a", "nl", "198.18.0.0/24")) }, []string{"nl"}},
			"names":     {func(p *model.Profile) { p.RoutingLists = append(p.RoutingLists, list("a", "nl", "video.example")) }, []string{"nl"}},
			"a group":   {func(p *model.Profile) { p.RoutingLists = append(p.RoutingLists, list("a", "pxs", "198.18.0.0/24")) }, []string{"pxs"}},
			"one device": {func(p *model.Profile) {
				rl := list("a", "nl", "198.18.0.0/24")
				rl.ScopeMode, rl.ScopeGroups = "only", []string{"tv"}
				p.DeviceGroups = []model.DeviceGroup{{ID: "tv", Name: "tv", Members: []model.DeviceMember{{IP: "192.0.2.10"}}}}
				p.RoutingLists = append(p.RoutingLists, rl)
			}, []string{"nl"}},
			"kill switch": {func(p *model.Profile) { p.RoutingLists = append(p.RoutingLists, list("a", "held", "198.18.0.0/24")) }, []string{"held"}},
			"two exits": {func(p *model.Profile) {
				p.RoutingLists = append(p.RoutingLists, list("a", "nl", "198.18.0.0/24"), list("b", "jp", "198.19.0.0/24"))
			}, []string{"nl", "jp"}},
		} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				m, err := coreTunMaterialize(t, mode, tc.change)
				if err != nil {
					t.Fatal(err)
				}
				plan := m.Kernel.Plan
				if m.Core.Action != ExecutionEnsurePresent || plan == nil || len(plan.CoreTuns) != len(tc.exits) {
					t.Fatalf("core %v, plan %+v", m.Core.Action, plan)
				}
				cfg := readCoreTunConfig(t, m.Core.Config)
				for i, tun := range plan.CoreTuns {
					if !slices.Contains(tc.exits, tun.Outbound) {
						t.Errorf("a TUN for %s", tun.Outbound)
					}
					n := slices.IndexFunc(cfg.Inbounds, func(in map[string]any) bool { return in["interface_name"] == tun.Iface })
					if n < 0 {
						t.Fatalf("no inbound opens %s", tun.Iface)
					}
					in := cfg.Inbounds[n]
					if in["auto_route"] != false || in["type"] != "tun" {
						t.Errorf("inbound %v", in)
					}
					r := cfg.Route.Rules[i]
					if tags, _ := r["inbound"].([]any); len(r) != 3 || len(tags) != 1 || tags[0] != in["tag"] || r["outbound"] != tun.Outbound || r["action"] != "route" {
						t.Errorf("rule %d = %v, want all of %v to %s", i, r, in["tag"], tun.Outbound)
					}
					// The table the marked traffic reads, and the zone that marks it.
					e := plan.Egresses[slices.IndexFunc(plan.Egresses, func(e pbr.Egress) bool { return e.Iface == tun.Iface })]
					if !e.Core || e.Table == 0 || !slices.ContainsFunc(plan.Zones, func(z pbr.Zone) bool { return z.Mark == e.Mark }) {
						t.Errorf("egress %+v has no zone", e)
					}
					if want := "ip route add default dev " + tun.Iface; !strings.Contains(string(m.Kernel.Ipset.Script), want) {
						t.Errorf("the program lacks %q", want)
					}
					if e.FailClosed != (tun.Outbound == "held") {
						t.Errorf("fail closed %v for %s", e.FailClosed, tun.Outbound)
					}
				}
				singboxCheck(t, m.Core.Config)
			})
		}
	}
}

// A profile that sends nothing to a proxy has the config and the program it had before, and going there
// from one that does takes the old tables and rules along.
func TestKeeneticProxyListsGoAway(t *testing.T) {
	with, err := coreTunMaterialize(t, "hybrid", func(p *model.Profile) {
		p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "a", Name: "a", Enabled: true, Outbound: "held", Manual: []string{"198.18.0.0/24"}})
	})
	if err != nil {
		t.Fatal(err)
	}
	without, err := coreTunMaterialize(t, "hybrid", func(*model.Profile) {})
	if err != nil {
		t.Fatal(err)
	}
	if len(without.Kernel.Plan.CoreTuns) != 0 || strings.Contains(string(without.Core.Config), "wrpx_") || strings.Contains(string(without.Kernel.Ipset.Script), "wrpx_") {
		t.Fatal("a TUN for an exit no list uses")
	}
	tun := with.Kernel.Plan.CoreTuns[0]
	e := with.Kernel.Plan.Egresses[slices.IndexFunc(with.Kernel.Plan.Egresses, func(e pbr.Egress) bool { return e.Iface == tun.Iface })]
	undo := string(with.Kernel.Ipset.Teardown)
	for _, want := range []string{"table " + itoa(e.Table), "ip rule del"} {
		if !strings.Contains(undo, want) {
			t.Errorf("the teardown lacks %q", want)
		}
	}
}

func TestInjectCoreTuns(t *testing.T) {
	base := []byte(`{"inbounds":[{"type":"tun","tag":"tun-in"}],"outbounds":[{"tag":"direct"},{"tag":"nl"}],"endpoints":[{"tag":"wg"}],` +
		`"route":{"rules":[{"action":"hijack-dns","protocol":"dns"}],"final":"direct"}}`)
	tuns := []pbr.CoreTun{{Outbound: "nl", Iface: pbr.CoreTunIface("nl"), Addr: pbr.CoreTunAddr(0)}, {Outbound: "wg", Iface: pbr.CoreTunIface("wg"), Addr: pbr.CoreTunAddr(1)}}
	if out, err := injectCoreTuns(base, nil, true, "1.13.13"); err != nil || string(out) != string(base) {
		t.Errorf("no TUN, and the config changed: %s %v", out, err)
	}
	out, err := injectCoreTuns(base, tuns, true, "1.13.13")
	if err != nil {
		t.Fatal(err)
	}
	r := readCoreTunConfig(t, out).Route.Rules
	if len(r) != 4 || r[0]["action"] != "reject" || r[0]["inbound"] == nil || r[1]["outbound"] != "nl" || r[2]["outbound"] != "wg" || r[3]["action"] != "hijack-dns" {
		t.Errorf("rules %v", r)
	}
	if _, err := injectCoreTuns(out, tuns, true, "1.13.13"); err == nil {
		t.Error("injected twice")
	}
	if _, err := injectCoreTuns(base, []pbr.CoreTun{{Outbound: "gone", Iface: "wrpx_1"}}, false, "1.13.13"); err == nil {
		t.Error("a TUN into an outbound the core does not have")
	}
}

// The core's restart takes the TUN and its route; the keeper writes both again, once.
func TestCoreTunKeeper(t *testing.T) {
	run, index := keeneticRunPlaneProgram, coreTunIndex
	t.Cleanup(func() { keeneticRunPlaneProgram, coreTunIndex = run, index })
	var ran []string
	var fail error
	keeneticRunPlaneProgram = func(_ context.Context, _ executionKernelIpsetArtifactV1, body string) error {
		ran = append(ran, body)
		return fail
	}
	ifindex := ""
	coreTunIndex = func(string) string { return ifindex }
	plan := &pbr.Plan{Egresses: []pbr.Egress{
		{Tag: "nl", Kind: pbr.EgressInterface, Iface: "wrpx_1", Table: 1001, Core: true},
		{Tag: "wg", Kind: pbr.EgressInterface, Iface: "nwg0", Table: 1002}}}
	var k coreTunKeeper
	step := func(what string, p *pbr.Plan, want int) {
		t.Helper()
		ran = nil
		k.tick(context.Background(), p, executionKernelIpsetArtifactV1{})
		if len(ran) != want {
			t.Errorf("%s: %d programs, want %d: %q", what, len(ran), want, ran)
		}
	}
	step("no plan", nil, 0)
	step("the core is down", plan, 0)
	ifindex = "7"
	step("the TUN appeared", plan, 1)
	if len(ran) == 1 && (strings.Contains(ran[0], "nwg0") || !strings.Contains(ran[0], "ip route replace default dev wrpx_1 table 1001") ||
		!strings.Contains(ran[0], "/proc/sys/net/ipv4/conf/wrpx_1/src_valid_mark") ||
		!strings.Contains(ran[0], "ip -6 route replace unreachable default table 1001")) {
		t.Errorf("program %q", ran[0])
	}
	step("nothing changed", plan, 0)
	ifindex = "9"
	fail = errors.New("busy")
	step("the core restarted", plan, 1)
	fail = nil
	step("again after a failure", plan, 1)
	again := *plan
	step("another Apply", &again, 1)
}
