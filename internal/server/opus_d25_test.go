package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/ctflush"
	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

var errTestD25 = errors.New("abort of the tested NDM tunnel failed")

// opusD25NativeRevision is a revision whose only native decision runs endpoint "ndm" on NDM interface
// iface (kernel device nwgN), with profile as what was asked for.
func opusD25NativeRevision(rev string, at int64, iface string, profile model.Profile) *appliedRevision {
	target := &nativeplan.Plan{Platform: platform.Keenetic}
	if iface != "" {
		target.Decisions = []nativeplan.EndpointDecision{
			{EndpointID: "ndm", Protocol: model.ProtoAmneziaWG, Path: nativeplan.PathNativeCreate, Interface: iface},
		}
	}
	return &appliedRevision{Rev: rev, At: at, Desired: &appliedDesired{Profile: profile},
		Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1,
			Core:   executionCoreArtifactV1{Action: ExecutionEnsureAbsent},
			Kernel: executionKernelArtifactV1{Action: ExecutionEnsurePresent},
			Native: &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{
				SchemaVersion: executionNativeDeltaSchemaV1,
				Reconcile:     nativeplan.Reconciliation{Target: target},
			}},
		}}
}

// opusD25RolledBackPastKernel records committed (ndm on Wireguard10 -> nwg10) under a Test whose
// native plan put ndm on testIface, then a rollback that restored the committed native interfaces,
// core and kernel plane and failed afterwards (abort of the Test's tunnel / postcheck): the mark says
// KernelPlane=committed, so the router runs nwg10 again while Live still names the Test.
func opusD25RolledBackPastKernel(t *testing.T, s *Server, profile model.Profile, testIface string) {
	t.Helper()
	s.applyStateDir = t.TempDir()
	s.applyState.path = filepath.Join(s.applyStateDir, "apply-state.json")
	s.applyState.mu.Lock()
	s.applyState.rec = applyStateRecord{
		Committed: opusD25NativeRevision("committed", 1, "Wireguard10", profile),
		Live:      opusD25NativeRevision("tested", 2, testIface, profile),
	}
	s.applyState.loaded = true
	s.applyState.mu.Unlock()
	s.noteRollbackFailed(s.liveRevision(), rollbackPlaneCommitted, errTestD25)
	if got := s.supervisedBaseline(); got == nil || got.Rev != "committed" {
		t.Fatalf("setup: the router runs the committed plane, supervised = %+v", got)
	}
}

// listfailover.go:169 / kernelelect.go:175 / listfailover.go:606: the elector takes the plan and
// profile from supervisedBaseline (committed) but the member devices from appliedKernelDevices
// (appliedBaseline = Live). After a rollback past the kernel step the committed tunnel is back on
// nwg10, yet the elector writes `ip route replace default dev nwg12 table N`, a device the rollback
// is removing (or has removed): the group's lists fall to main (the WAN) or the kill-switch blackhole.
func TestOpusD25ElectorUsesTheTestedDevicesAfterRollback(t *testing.T) {
	profile := model.Profile{
		Endpoints: []model.Endpoint{executionAWGEndpoint("ndm"), adopted("adopted", "nwg3", true)},
		Groups: []model.Group{{ID: "grp", Name: "Main", Type: model.GroupFallback,
			Members: []string{"ndm", "adopted"}}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "L", Outbound: "grp", Enabled: true,
			Manual: []string{"203.0.113.0/24"}}},
	}
	s := bindTestServer(t, profile, "")
	monitor := health.NewMonitor(fakeClash(t), s.store, nil, false)
	monitor.SetNativeInterfaceResolver(func() (map[string]string, bool) { return map[string]string{}, true })
	monitor.ProbeOne(context.Background(), "ndm")
	s.monitor = monitor
	plan, _, err := pbr.Compile(&profile, s.pbrCompileOptions(s.config()))
	if err != nil || plan == nil {
		t.Fatalf("kernel plan: %v", err)
	}
	// The Test had re-created the tunnel as Wireguard12 (nwg12).
	opusD25RolledBackPastKernel(t, s, profile, "Wireguard12")
	targets := s.listFailoverTargetsFrom(plan, &profile, map[int]string{})
	if len(targets) != 1 {
		t.Fatalf("targets = %+v", targets)
	}
	if targets[0].Elected != "nwg10" {
		t.Fatalf("elected %q; the router runs the committed tunnel on nwg10 after the rollback", targets[0].Elected)
	}
}

// nativeresolver.go:173 (and the health monitor, applyboot.go:85; exit IPs, speedtest, throughput):
// currentNativeInterfaceBindings reads appliedBaseline. nativeResolverWantedFor takes the committed
// profile (supervisedBaseline, since 0b21c1e8) but binds its upstream by the Test's native plan. A
// Test that dropped the committed DNS detour's NDM tunnel (or re-created it) leaves the committed
// detour with no device: no upstream, the forwarder is not started, household DNS has no listener
// (the D24 effect, one reader further).
func TestOpusD25NativeResolverBindsByTheTestedPlan(t *testing.T) {
	profile := model.Profile{
		Endpoints: []model.Endpoint{executionAWGEndpoint("ndm")},
		DNS: &model.DNSSettings{Enabled: true, Servers: []model.DNSServer{
			{Tag: "main", Type: "https", Server: "1.1.1.1", Detour: "ndm", Enabled: true}}},
	}
	s := bindTestServer(t, profile, "")
	// The Test had no NDM tunnel for ndm at all (it routed elsewhere).
	opusD25RolledBackPastKernel(t, s, profile, "")
	bindings, _ := s.currentNativeInterfaceBindings()
	if bindings["ndm"] != "nwg10" {
		t.Errorf("bindings = %v; the committed tunnel runs on nwg10", bindings)
	}
	committed := s.supervisedBaseline().Desired.Profile
	if ups, skipped := nativeResolverUpstreams(&committed, bindings); len(ups) == 0 {
		t.Fatalf("no upstream for the committed DNS server (%v): the forwarder is not started and clients' DNS has no listener", skipped)
	}
}

// apply.go:463: a successful Apply flushes the flows the plane change left on the wrong exit, judging
// each saved mark by the PREVIOUS plan, read from appliedBaseline (Live). After a rollback past the
// kernel step the router runs the committed plane, so every live flow carries a committed mark. An
// Apply of the configuration that was under Test (the obvious retry) compiles the same plan as Live:
// ctflush.Changed(tested, tested) is false and nothing is flushed, although the plane just moved from
// the committed one to the tested one. Flows keep their committed marks (restored from conntrack on
// every packet), so they stay on the committed exit, or on none, until they end (competitor gap 5).
func TestOpusD25ApplyAfterRollbackFlushesAgainstTheTestedPlan(t *testing.T) {
	// runApply's kernel path cannot run on a test host (the capture reads nft/ipset identities), so
	// the record is built by hand and the previous plan is taken the way apply.go takes it.
	src, err := os.ReadFile("apply.go")
	if err != nil {
		t.Fatal(err)
	}
	call := strings.Index(string(src), "s.flushStaleFlows(prev, m.kernelPlan())")
	if call < 0 {
		t.Fatal("apply.go no longer flushes with prev: re-check this finding")
	}
	before := string(src[:call])
	readsApplied := strings.LastIndex(before, "s.appliedBaseline()") > strings.LastIndex(before, "s.runningBaseline()")

	mask := uint32(0x00ff0000)
	egresses := []pbr.Egress{{Tag: "direct"}, {Tag: "a", Mark: 0x10000}, {Tag: "b", Mark: 0x20000}}
	committedPlan := &pbr.Plan{Mask: mask, Egresses: egresses,
		Zones: []pbr.Zone{{Name: "l1", Mark: 0x10000, V4: []string{"203.0.113.0/24"}}}}
	// The Test moved list l1 to exit b.
	testedPlan := &pbr.Plan{Mask: mask, Egresses: egresses,
		Zones: []pbr.Zone{{Name: "l1", Mark: 0x20000, V4: []string{"203.0.113.0/24"}}}}
	rev := func(name string, at int64, p *pbr.Plan) *appliedRevision {
		return &appliedRevision{Rev: name, At: at, Materialization: executionMaterializationV1{
			SchemaVersion: ExecutionSnapshotSchemaV1,
			Kernel:        executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: p}}}
	}
	s := &Server{cfg: &config.Config{}, applyStateDir: t.TempDir()}
	s.applyState.path = filepath.Join(s.applyStateDir, "apply-state.json")
	s.applyState.loaded = true
	s.applyState.rec = applyStateRecord{Committed: rev("committed", 1, committedPlan), Live: rev("tested", 2, testedPlan)}
	s.noteRollbackFailed(s.liveRevision(), rollbackPlaneCommitted, errTestD25)

	prev := s.supervisedBaseline().Materialization.kernelPlan()
	if readsApplied {
		prev = s.appliedBaseline().Materialization.kernelPlan()
	}
	orig := ctflushOpen
	t.Cleanup(func() { ctflushOpen = orig })
	opens := 0
	ctflushOpen = func() (ctflush.Table, error) { opens++; return &countingTable{}, nil }
	// The retry Apply of the tested configuration compiles the tested plan again.
	s.flushStaleFlows(prev, testedPlan)
	if opens == 0 {
		t.Fatal("the router ran the committed plane (l1 on exit a) and the Apply installed the tested one (l1 on exit b), " +
			"yet no connection was examined: l1's flows keep mark a until they end")
	}
}
