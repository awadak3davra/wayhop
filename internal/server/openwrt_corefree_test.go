package server

import (
	"path/filepath"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

const openwrtCoreFreeRemoteSource = "https://example.test/kernel.srs"

type openwrtCoreFreeFixture struct {
	desired DesiredSnapshot
	facts   ExecutionHostFactsV1
	server  *Server
}

// openwrtCoreFreeTestFixture builds the generic OpenWrt Apply materialization input with two kernel
// endpoints, one manual domain list and one loaded remote list. All host state and files are fakes or
// live below t.TempDir; compiling the plan never probes dnsmasq or the developer host.
func openwrtCoreFreeTestFixture(t *testing.T, mutate func(*config.Config, *model.Profile)) openwrtCoreFreeFixture {
	t.Helper()
	dir := t.TempDir()
	cfg := *config.Default()
	cfg.Demo = false
	cfg.RoutingMode = "fast"
	cfg.DataDir = dir
	cfg.Offload = ""
	cfg.SingBox.Bin = filepath.Join(dir, "sing-box")
	cfg.SingBox.Config = filepath.Join(dir, "singbox.json")
	profile := model.Profile{
		Endpoints: []model.Endpoint{
			executionAWGEndpoint("awg"),
			{
				ID: "external", Name: "external", Enabled: true,
				Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
				Server: "198.51.100.21", Port: 51820,
				Params: map[string]any{"interface": "awg-existing"},
			},
		},
		RoutingLists: []model.RoutingList{
			{ID: "domains", Name: "Domains", Enabled: true, Outbound: "awg", Manual: []string{"openai.com", "example.org"}},
			{ID: "remote", Name: "Remote", Enabled: true, Outbound: "external", Source: openwrtCoreFreeRemoteSource},
		},
	}
	if mutate != nil {
		mutate(&cfg, &profile)
	}
	desired, err := newDesiredSnapshot(cfg, profile, 1)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Replace(profile); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &desired.Config, store: st, platformOf: func() platform.Platform { return platform.OpenWrt }}
	// pbrCompileOptions reads the LAN devices from the guard's last capture. Mark it captured so the
	// test cannot fall through to route/UCI probes; the remote content is already loaded as well.
	s.ksLocal.read = true
	s.ksLocal.told = []pbr.GuardLocal{{Dev: "br-lan", House: true}}
	s.fastDNS.remote = map[string]fastRemoteEntry{
		"remote": {
			fetched: time.Now(),
			set: pbr.RemoteSet{
				Source:  openwrtCoreFreeRemoteSource,
				Domains: []string{"remote.example"},
				CIDRs:   []string{"203.0.113.0/24"},
			},
		},
	}
	host, err := newHostSnapshot(desired, hostTestProbe(desired), nil)
	if err != nil {
		t.Fatal(err)
	}
	nft, ip := executionTestKernelTools()
	return openwrtCoreFreeFixture{
		desired: desired,
		server:  s,
		facts: ExecutionHostFactsV1{
			Host: host, KernelNFT: nft, KernelIP: ip,
			ExternalBindings: []ExecutionExternalBindingV1{{
				EndpointID: "external", Interface: "awg-existing", IfIndex: 17, AdminUp: true, Ready: true,
			}},
		},
	}
}

func (f openwrtCoreFreeFixture) materialize(t *testing.T) executionMaterializationV1 {
	t.Helper()
	options := f.server.pbrCompileOptions(f.desired.Config)
	m, _, err := materialize(materializeInput{
		desired: f.desired, host: f.facts, kernelOptions: &options,
	})
	if err != nil {
		t.Fatalf("materialize: %v", err)
	}
	if m.Kernel.Action != ExecutionEnsurePresent || m.Kernel.Plan == nil {
		t.Fatalf("kernel action = %v, plan present = %v; want ensure_present with a plan",
			m.Kernel.Action, m.Kernel.Plan != nil)
	}
	return m
}

// A remote list with no copy on flash keeps the core: its content lives in RAM, and after a reboot the
// core carries the list by name until the daemon has fetched it again (pbr CorePin,
// TestCorePinHeldForRemoteLists). With the copy it does not (TestOpenWrtCoreFreeFastDurableRemoteList).
func TestOpenWrtCoreFreeFastRemoteListKeepsCore(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, nil)
	m := f.materialize(t)
	if !m.Kernel.Plan.CorePin || m.Core.Action != ExecutionEnsurePresent || !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatalf("a remote list must keep the core: CorePin=%v core=%v", m.Kernel.Plan.CorePin, m.Core.Action)
	}
}

func TestOpenWrtCoreFreeFastKernelLists(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, p *model.Profile) {
		var keep []model.RoutingList
		for _, rl := range p.RoutingLists {
			if rl.Source == "" {
				keep = append(keep, rl)
			}
		}
		p.RoutingLists = keep
	})
	m := f.materialize(t)
	if !m.Kernel.Plan.FastDNS {
		t.Fatal("test setup: the OpenWrt fast plan has no fast DNS plane")
	}
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Errorf("core action = %v, want %v", m.Core.Action, ExecutionEnsureAbsent)
	}
	if f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Error("datapathRequiresCore = true for a kernel-only fast plane")
	}
	if m.Kernel.Plan.CorePin {
		t.Error("test plan CorePin = true, want false for kernel-only manual lists")
	}
}

func TestOpenWrtCoreFreeFastVLESS(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, profile *model.Profile) {
		profile.Endpoints = append(profile.Endpoints, profilehandlers_endpoint("vless", "VLESS"))
	})
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsurePresent {
		t.Errorf("core action = %v, want %v", m.Core.Action, ExecutionEnsurePresent)
	}
	if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Error("datapathRequiresCore = false with an enabled VLESS endpoint")
	}
}

func TestOpenWrtCoreFreeFastServeClients(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, profile *model.Profile) {
		profile.DNS = &model.DNSSettings{
			Enabled: true, ServeClients: true, Final: "secure",
			Servers: []model.DNSServer{
				{Tag: "secure", Type: "https", Server: "1.1.1.1", Detour: "awg", Enabled: true},
				{Tag: "local", Type: "local", Enabled: true},
			},
		}
	})
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsurePresent {
		t.Errorf("core action = %v, want %v", m.Core.Action, ExecutionEnsurePresent)
	}
	if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Error("datapathRequiresCore = false with dns.enabled and serve_clients")
	}
}

func TestOpenWrtCoreFreeFastCorePin(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(_ *config.Config, profile *model.Profile) {
		profile.Endpoints = append(profile.Endpoints, profilehandlers_endpoint("vless", "VLESS"))
		profile.RoutingLists = append(profile.RoutingLists, model.RoutingList{
			ID: "core", Name: "Core", Enabled: true, Outbound: "vless", Manual: []string{"core.example"},
		})
	})
	m := f.materialize(t)
	if !m.Kernel.Plan.CorePin || len(m.Kernel.Plan.CoreZones) == 0 {
		t.Fatalf("CorePin = %v, CoreZones = %+v; want a pinned core-only list",
			m.Kernel.Plan.CorePin, m.Kernel.Plan.CoreZones)
	}
	if m.Core.Action != ExecutionEnsurePresent {
		t.Errorf("core action = %v, want %v", m.Core.Action, ExecutionEnsurePresent)
	}
}

func TestOpenWrtCoreFreeHybrid(t *testing.T) {
	f := openwrtCoreFreeTestFixture(t, func(cfg *config.Config, _ *model.Profile) {
		cfg.RoutingMode = "hybrid"
	})
	m := f.materialize(t)
	if m.Kernel.Plan.FastDNS {
		t.Fatal("hybrid unexpectedly compiled the fast DNS plane")
	}
	if m.Core.Action != ExecutionEnsurePresent {
		t.Errorf("core action = %v, want %v", m.Core.Action, ExecutionEnsurePresent)
	}
	if !f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Error("datapathRequiresCore = false in hybrid mode")
	}
}
