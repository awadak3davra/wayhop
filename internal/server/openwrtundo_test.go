package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// uciSim is an OpenWrt router's network and firewall configuration with uci's staging, behind the exact
// command envelope: a command the router's own runner refuses is refused here too. exactOpenWrtRunner
// answered every one, and so the removal of a tunnel passed its tests while no router ever got past
// "uci changes network".
type uciSim struct {
	saved, staged map[string][]string // config -> "key=value" lines in uci show's words
	refuse        string              // a command that fails
	down          []string            // interfaces taken down
}

func newUCISim(network, firewall string) *uciSim {
	lines := func(s string) []string { return strings.Split(strings.TrimSpace(s), "\n") }
	u := &uciSim{saved: map[string][]string{"network": lines(network), "firewall": lines(firewall)}, staged: map[string][]string{}}
	for k, v := range u.saved {
		u.staged[k] = slices.Clone(v)
	}
	return u
}

func (u *uciSim) show(cfg string) string { return strings.Join(u.staged[cfg], "\n") + "\n" }

func (u *uciSim) Run(_ context.Context, _, _ string, args ...string) (string, error) {
	cmd := args[len(args)-1]
	if !validExactOpenWrtCommand(cmd) {
		return "", errExactOpenWrtPlan
	}
	if u.refuse != "" && strings.HasPrefix(cmd, u.refuse) {
		return "", errExactOpenWrtOperation
	}
	verb, rest, _ := strings.Cut(strings.Replace(strings.TrimPrefix(cmd, "uci "), "-q ", "", 1), " ")
	key, value, _ := strings.Cut(rest, "=")
	cfg, _, _ := strings.Cut(rest, ".")
	lines := u.staged[cfg]
	at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, key+"=") })
	if name, ok := strings.CutPrefix(cmd, "ifdown "); ok {
		u.down = append(u.down, name)
	}
	switch {
	case !strings.HasPrefix(cmd, "uci "):
	case verb == "changes":
		var out string
		for _, c := range []string{"network", "firewall"} {
			if (rest == "" || rest == c) && !slices.Equal(u.saved[c], u.staged[c]) {
				out += c + " changed\n"
			}
		}
		return out, nil
	case verb == "show":
		return u.show(rest), nil
	case verb == "commit":
		u.saved[rest] = slices.Clone(u.staged[rest])
	case verb == "revert":
		u.staged[rest] = slices.Clone(u.saved[rest])
	case verb == "set" && at >= 0:
		lines[at] = rest
	case verb == "add_list" && at >= 0:
		lines[at] += " " + value
	case verb == "set", verb == "add_list":
		u.staged[cfg] = append(lines, rest)
	case verb == "del_list" && at >= 0:
		kept := slices.DeleteFunc(strings.Fields(strings.TrimPrefix(lines[at], key+"=")), func(v string) bool { return v == value })
		lines[at] = key + "=" + strings.Join(kept, " ")
		if len(kept) == 0 {
			u.staged[cfg] = slices.Delete(lines, at, at+1)
		}
	case verb == "delete":
		kept := slices.DeleteFunc(slices.Clone(lines), func(l string) bool {
			return strings.HasPrefix(l, rest+"=") || strings.HasPrefix(l, rest+".")
		})
		if len(kept) == len(lines) {
			return "", errExactOpenWrtOperation // uci -q delete of what is not there exits 1
		}
		u.staged[cfg] = kept
	}
	return "", nil
}

// openwrtUndoServer is a server over a simulated router, and a native plan applied to it: two tunnels of the
// router's own, by name, and the device of one WayHop's engine runs.
func openwrtUndoServer(t *testing.T) (*Server, *uciSim, nativeplan.Plan, [2]string) {
	t.Helper()
	desired, _, capture := executionNativeTestTuple(t)
	prof := desired.Profile
	second := prof.Endpoints[0]
	second.ID, second.Name, second.Server = "ep-second", "second", "198.51.100.10"
	prof.Endpoints = append(prof.Endpoints[:1:1], second)
	desired, err := newDesiredSnapshot(desired.Config, prof, desired.ProfileGen+1)
	if err != nil {
		t.Fatal(err)
	}
	probe := hostTestProbe(desired)
	probe.RawCapabilities.Native["amneziawg"], probe.RawCapabilities.NetifdProtos["amneziawg"] = true, true
	delete(probe.RawCapabilities.Installable, "amneziawg")
	host, err := newHostSnapshot(desired, probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	art, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := netvpn.BuildDeviceBinding("wr_engine", "vpn", capture.FirewallUCI)
	if err != nil {
		t.Fatal(err)
	}
	art.Plan.OpenWrtBindings = append(art.Plan.OpenWrtBindings, engine)
	art.Plan.Decisions = append(art.Plan.Decisions, nativeplan.EndpointDecision{EndpointID: "engine",
		Protocol: model.ProtoAmneziaWG, Path: nativeplan.PathEnginePlugin, Interface: "wr_engine"})
	router := newUCISim(capture.NetworkUCI, capture.FirewallUCI)
	adapter, err := newExactOpenWrtNativeAdapter(router)
	if err != nil {
		t.Fatal(err)
	}
	native, err := newExactNativePlatformAdapter(adapter, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, fake := applytest_server(t)
	ops := fake.ops()
	ops.prepareNative, ops.commitNative, ops.abortNative = native.prepare, native.commit, native.abort
	ops.persistNative, ops.postcheckNative = native.persist, native.postcheck
	s.execOps = &ops
	s.uciReader = func() (string, string, error) { return router.show("network"), router.show("firewall"), nil }
	if err := adapter.prepare(context.Background(), art.Plan); err != nil {
		t.Fatal(err)
	}
	name := func(id string) string {
		for _, d := range art.Plan.Decisions {
			if d.EndpointID == id {
				return d.Interface
			}
		}
		t.Fatalf("no decision for %s", id)
		return ""
	}
	names := [2]string{name("ep-native"), name("ep-second")}
	slices.Sort(names[:])
	return s, router, art.Plan, names
}

// A removal the network service did not finish in time (a busy router, 28.12) left the tunnel in the
// configuration and stopped. The next Apply found nothing to write and said that all works. The removal
// leaves word that a start is owed, for the watch over the tunnels (tunnelraise.go).
func TestAStoppedTunnelWhoseRemovalFailedIsOwedAStart(t *testing.T) {
	dir := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	t.Cleanup(func() { fastDNSRunDir = dir })
	_, router, plan, names := openwrtUndoServer(t)
	adapter, err := newExactOpenWrtNativeAdapter(router)
	if err != nil {
		t.Fatal(err)
	}
	router.refuse = "ifdown " + names[0]
	if err := adapter.abort(context.Background(), plan); err == nil {
		t.Fatal("a removal that failed was reported as done")
	}
	if !isOwed(names[0]) || !strings.Contains(router.show("network"), names[0]) {
		t.Errorf("%s: owed = %v, want it in the configuration and owed a start", names[0], isOwed(names[0]))
	}
	if isOwed(names[1]) || strings.Contains(router.show("network"), names[1]) {
		t.Errorf("%s was removed, nothing is owed to it", names[1])
	}
	router.refuse = ""
	if err := adapter.abort(context.Background(), plan); err != nil || strings.Contains(router.show("network"), names[0]) {
		t.Errorf("the second try: %v", err)
	}
}

func openwrtUndoRevision(plan nativeplan.Plan) *executionMaterializationV1 {
	m := applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, true)
	m.Native.Delta.Reconcile = nativeplan.Reconciliation{Platform: platform.OpenWrt, Target: &plan}
	return m
}

// A first Apply on OpenWrt that failed after its tunnels were made said "the previous configuration was
// restored" and left them running, keys and firewall zone entry included. No record owned them, so every
// Apply after it refused to touch them.
func TestRollbackTo_TakesAwayTheTunnelsOfAFirstOpenWrtApply(t *testing.T) {
	s, router, plan, names := openwrtUndoServer(t)
	for _, name := range names {
		if !strings.Contains(router.show("network"), name) || !strings.Contains(router.show("firewall"), name) {
			t.Fatalf("setup: %s is not on the router", name)
		}
	}
	if !strings.Contains(router.show("firewall"), "wr_engine") {
		t.Fatal("setup: the engine's device is in no zone")
	}
	router.staged["network"] = append(router.staged["network"], "network.wr_theirs=interface")
	router.saved["network"] = slices.Clone(router.staged["network"])
	failed := openwrtUndoRevision(plan)
	for _, round := range []string{"first", "again, with nothing left"} {
		if _, err := s.rollbackTo(context.Background(), s.productionExecOps(), nil, failed); err != nil {
			t.Fatalf("%s: %v", round, err)
		}
		if got := router.saved["network"]; !slices.Equal(got, []string{"network.lan=interface", "network.wr_theirs=interface"}) {
			t.Errorf("%s: network is %v", round, got)
		}
		if got := router.show("firewall"); strings.Contains(got, "wr_") {
			t.Errorf("%s: firewall still has\n%s", round, got)
		}
	}
}

// One tunnel that cannot be removed is said, and does not keep the other.
func TestRollbackTo_AnOpenWrtTunnelThatStaysIsReportedAndTheOtherGoes(t *testing.T) {
	s, router, plan, names := openwrtUndoServer(t)
	router.refuse = "uci -q delete network." + names[0]
	_, err := s.rollbackTo(context.Background(), s.productionExecOps(), nil, openwrtUndoRevision(plan))
	if err == nil || !onlyNativeLeftover(err) {
		t.Fatalf("err = %v, want a native leftover", err)
	}
	if got := router.show("network"); !strings.Contains(got, names[0]) || strings.Contains(got, names[1]) {
		t.Errorf("network is\n%s", got)
	}
}

// Where the rollback cannot be reconciled, only what the failed configuration added goes: the tunnel the
// saved one has too keeps running.
func TestRollbackTo_KeepsTheTunnelBothOpenWrtConfigurationsHave(t *testing.T) {
	s, router, plan, names := openwrtUndoServer(t)
	base := plan
	base.OpenWrtBindings = nil
	base.Decisions = slices.DeleteFunc(slices.Clone(plan.Decisions), func(d nativeplan.EndpointDecision) bool { return d.Interface != names[0] })
	base.OpenWrt = slices.DeleteFunc(slices.Clone(plan.OpenWrt), func(p netvpn.Plan) bool { return p.Iface != names[0] })
	s.caps.set, s.caps.set.ProbedAt = platform.CapabilitySet{}, time.Now() // no authority to reconcile with
	if _, err := s.rollbackTo(context.Background(), s.productionExecOps(),
		&appliedRevision{Rev: "saved", At: 1, Materialization: *openwrtUndoRevision(base)}, openwrtUndoRevision(plan)); err != nil {
		t.Fatal(err)
	}
	if got := router.show("network"); !strings.Contains(got, names[0]) || strings.Contains(got, names[1]) {
		t.Errorf("network is\n%s", got)
	}
	if !slices.Equal(router.down, names[1:]) {
		t.Errorf("taken down: %v, want only %s", router.down, names[1])
	}
}

// openwrtUninstallServer is openwrtUndoServer with what it applied saved, in the form a second Apply leaves
// it: plans that change tunnels already there and already in their zone.
func openwrtUninstallServer(t *testing.T) (*Server, *uciSim, [2]string) {
	t.Helper()
	s, router, plan, names := openwrtUndoServer(t)
	router.staged["network"] = append(router.staged["network"], "network.wr_theirs=interface")
	router.saved["network"] = slices.Clone(router.staged["network"])
	second := plan
	second.OpenWrt, second.OpenWrtBindings = nil, nil
	for _, p := range plan.OpenWrt {
		again, err := netvpn.BuildPlanFor(p.Intended, netvpn.RouterProtos{string(p.Proto): true}, p.Zone, router.show("network"), router.show("firewall"))
		if err != nil {
			t.Fatal(err)
		}
		if again.Expected.Name == "" || again.StagesFirewall() {
			t.Fatalf("setup: %s is not a change of a tunnel in its zone", again.Iface)
		}
		second.OpenWrt = append(second.OpenWrt, again)
	}
	for _, b := range plan.OpenWrtBindings {
		again, err := netvpn.BuildDeviceBinding(b.Device, b.Zone, router.show("firewall"))
		if err != nil || len(again.Commands) != 0 {
			t.Fatalf("setup: binding of %s: %v %v", b.Device, again.Commands, err)
		}
		second.OpenWrtBindings = append(second.OpenWrtBindings, again)
	}
	s.execOps.nativeRoutingOff = (&exactNativePlatformAdapter{}).routingOff // on OpenWrt the switch leaves the tunnels
	s.execOps.nativeRoutingSave = func(context.Context, nativeplan.Plan) error { return nil }
	s.execOps.resolverReload = func(context.Context, executionKernelArtifactV1) error { return nil }
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	was := sweepRouter
	t.Cleanup(func() { sweepRouter = was })
	sweepRouter = func(context.Context, ...string) error { return nil }
	s.recordApplied(true, &appliedRevision{Rev: "saved", At: 1, Materialization: *openwrtUndoRevision(second)})
	return s, router, names
}

// The uninstallers left WayHop's tunnels in /etc/config/network, up, with their keys, --purge or not; a
// WayHop installed again then refused to touch them. Over kept settings it puts them back by itself.
func TestUninstallRouting_TakesTheOpenWrtTunnelsAndAReinstallBringsThemBack(t *testing.T) {
	s, router, names := openwrtUninstallServer(t)
	network, firewall := router.show("network"), router.show("firewall")
	for _, round := range []string{"first", "again, with nothing left"} {
		if err := s.UninstallRouting(context.Background(), s.applyStateDir+"/config.json"); err != nil {
			t.Fatalf("%s: %v", round, err)
		}
		if got := router.saved["network"]; !slices.Equal(got, []string{"network.lan=interface", "network.wr_theirs=interface"}) {
			t.Errorf("%s: network is %v", round, got)
		}
		if got := strings.Join(router.saved["firewall"], "\n"); strings.Contains(got, "wr_") {
			t.Errorf("%s: firewall still has\n%s", round, got)
		}
	}
	s.convergeOnBoot(context.Background())
	if off := s.routingOffRecord(); off != nil {
		t.Fatalf("routing stayed off after the install: %+v", off)
	}
	sorted := func(s string) []string { l := strings.Split(strings.TrimSpace(s), "\n"); slices.Sort(l); return l }
	if got := router.show("network"); !slices.Equal(sorted(got), sorted(network)) {
		t.Errorf("network is\n%s\nwant\n%s", got, network)
	}
	for _, name := range append(names[:], "wr_engine") {
		if strings.Contains(firewall, name) && !strings.Contains(router.show("firewall"), name) {
			t.Errorf("%s is in no zone after the install:\n%s", name, router.show("firewall"))
		}
	}
}

// A tunnel that cannot be removed is said, whatever else the uninstall could do.
func TestUninstallRouting_SaysAnOpenWrtTunnelThatStays(t *testing.T) {
	s, router, names := openwrtUninstallServer(t)
	router.refuse = "uci -q delete network." + names[0]
	if err := s.UninstallRouting(context.Background(), s.applyStateDir+"/config.json"); err == nil || !strings.Contains(err.Error(), "remove the tunnels WayHop created") {
		t.Fatalf("err = %v", err)
	}
	if got := router.show("network"); !strings.Contains(got, names[0]) || strings.Contains(got, names[1]) {
		t.Errorf("network is\n%s", got)
	}
}

// Routing the operator had switched off before the uninstall is still off after the next install, and a
// boot over routing switched off in the panel changes nothing.
func TestResumeAfterUninstall_OnlyWhatTheUninstallerSwitchedOff(t *testing.T) {
	s, router, _ := openwrtUninstallServer(t)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if err := s.UninstallRouting(context.Background(), s.applyStateDir+"/config.json"); err != nil {
		t.Fatal(err)
	}
	s.convergeOnBoot(context.Background())
	if off := s.routingOffRecord(); off == nil || off.By != routingByPanel || strings.Contains(router.show("network"), "=wireguard") {
		t.Fatalf("record = %+v, network\n%s", off, router.show("network"))
	}
}

// Nothing was checked when the binary is missing: "fix the connection or rule named in the output" sent
// the reader after a rule that was right.
func TestCoreCheckRefusalNamesAMissingSingBox(t *testing.T) {
	s := &Server{cfg: config.Default()}
	if err := s.checkCoreConfig(context.Background(), executionCoreArtifactV1{}); err == nil || errors.Is(err, errCoreNotFound) {
		t.Fatalf("without a core manager: %v", err)
	}
	got := coreCheckRefusal(errors.Join(errCoreNotFound))
	if got.Message != "sing-box is not installed" || got.Remedy != "Install sing-box on the Components page." || got.Code != applyCodeInvalidConfig {
		t.Fatalf("refusal = %+v", got)
	}
}

// openwrtWireGuardMaterialize compiles a profile whose one connection is an imported WireGuard .conf, as
// engine sing-box, with a list sent to it, on an OpenWrt router that has the wireguard handler.
func openwrtWireGuardMaterialize(t *testing.T, mode, zone string) (executionMaterializationV1, []string, string, error) {
	t.Helper()
	f := openwrtCoreFreeTestFixture(t, func(c *config.Config, p *model.Profile) {
		c.RoutingMode, c.NativeFirewallZone, c.Offload = mode, zone, "auto" // the fake probe answers for "auto"
		p.Endpoints = []model.Endpoint{{ID: "wg-conf", Name: "Office", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "198.51.100.40", Port: 443, Enabled: true, Params: executionAWGEndpoint("k").Params}}
		p.RoutingLists = []model.RoutingList{{ID: "work", Name: "Work", Enabled: true, Outbound: "wg-conf", Manual: []string{"203.0.113.0/24"}}}
	})
	probe := hostTestProbe(f.desired)
	probe.RawCapabilities.Native["wireguard"], probe.RawCapabilities.NetifdProtos["wireguard"] = true, true
	delete(probe.RawCapabilities.Installable, "wireguard")
	host, err := newHostSnapshot(f.desired, probe, nil)
	if err != nil {
		t.Fatal(err)
	}
	f.facts.Host, f.facts.ExternalBindings = host, nil
	options := f.server.pbrCompileOptions(f.desired.Config)
	m, warnings, err := materialize(materializeInput{desired: f.desired, host: f.facts, kernelOptions: &options,
		native: &executionNativeCaptureV1{NetworkUCI: "network.lan=interface\n",
			FirewallUCI:  "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n",
			RouterProtos: netvpn.RouterProtos{"wireguard": true}, FirewallZone: zone}})
	return m, warnings, netvpn.InterfaceName(f.desired.Profile.Endpoints[0]), err
}

// The router's own WireGuard carries the lists sent to it. In the hybrid mode neither plane had them: the
// core left them to the kernel, and the kernel plan knew no device for the connection, so what the list
// names went out by the provider. In the fast mode Apply asked for a sing-box nothing needed.
func TestMaterializeOpenWrtRoutesAListIntoTheRoutersOwnWireGuard(t *testing.T) {
	for _, mode := range []string{"fast", "hybrid"} {
		m, _, iface, err := openwrtWireGuardMaterialize(t, mode, "vpn")
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		var devices []string
		for _, z := range m.Kernel.Plan.Zones {
			for _, e := range m.Kernel.Plan.Egresses {
				if e.Tag == z.EgressTag {
					devices = append(devices, e.Iface)
				}
			}
		}
		if !slices.Contains(devices, iface) {
			t.Errorf("%s: the kernel plan routes into %v, want %s", mode, devices, iface)
		}
		if needed := m.Core.Action != ExecutionEnsureAbsent; needed != (mode == "hybrid") {
			t.Errorf("%s: core %v", mode, m.Core.Action)
		}
	}
}

// With no firewall zone named the router cannot make the tunnel, so sing-box runs it: the review says so
// before Apply does, and names the way round. It said nothing, and Apply failed on a missing binary.
func TestReviewSaysWhenOpenWrtsWireGuardNeedsSingBox(t *testing.T) {
	for _, c := range []struct {
		zone string
		core bool
	}{{"", true}, {"vpn", false}} {
		f := openwrtCoreFreeTestFixture(t, func(cfg *config.Config, p *model.Profile) {
			cfg.NativeFirewallZone = c.zone
			p.Endpoints = []model.Endpoint{{ID: "wg-conf", Name: "Office", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
				Server: "198.51.100.40", Port: 443, Enabled: true, Params: executionAWGEndpoint("k").Params}}
			p.RoutingLists = nil
		})
		f.server.caps.set = openWrtWireGuardCapabilities()
		if got := f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile); got != c.core {
			t.Errorf("zone %q: needs the core %v, want %v", c.zone, got, c.core)
		}
		why := strings.Join(f.server.datapathCoreReasons(f.desired.Config, f.desired.Profile), "; ")
		if c.core && (!strings.Contains(why, "Office") || !strings.Contains(why, tunnelSetting)) {
			t.Errorf("reasons = %q", why)
		}
	}
}

// The last connection is removed on a router without sing-box: nothing is left that would need it. Apply
// asked for it all the same, so the removed tunnel went on running.
func TestAnEmptyOpenWrtFastProfileNeedsNoSingBox(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, p *model.Profile) { p.Endpoints, p.RoutingLists = nil, nil })
	if f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Errorf("needs the core for %v", f.server.datapathCoreReasons(f.desired.Config, f.desired.Profile))
	}
	f.facts.ExternalBindings = nil
	if m := f.materialize(t); m.Core.Action != ExecutionEnsureAbsent {
		t.Errorf("core %v", m.Core.Action)
	}
}
