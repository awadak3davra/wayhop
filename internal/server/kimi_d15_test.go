package server

import (
	"context"
	"path/filepath"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

func kimiD15CoreFreeWithStagedEndpoint(t *testing.T) (*Server, model.Profile) {
	t.Helper()
	cfg := config.Default()
	cfg.RoutingMode = "fast"
	cfg.Clash.Controller = ""
	st, err := store.Open(filepath.Join(t.TempDir(), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	applied := model.Profile{Endpoints: []model.Endpoint{{
		ID: "native", Name: "Native", Enabled: true, Engine: model.EngineExternal, Protocol: model.ProtoWireGuard,
		Server: "198.51.100.21", Params: map[string]any{"interface": "wg-native"},
	}}}
	if err := st.Replace(applied); err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg, store: st, platformOf: func() platform.Platform { return platform.OpenWrt }}
	s.applyState.loaded = true
	s.applyState.rec.Committed = &appliedRevision{Materialization: executionMaterializationV1{
		SchemaVersion: ExecutionSnapshotSchemaV1,
		Core:          executionCoreArtifactV1{Action: ExecutionEnsureAbsent},
	}}
	if !s.coreFreeDatapath() {
		t.Fatal("test setup: the applied plane must be core-free")
	}
	if err := st.UpsertEndpoint(profilehandlers_endpoint("staged-vless", "Staged VLESS")); err != nil {
		t.Fatal(err)
	}
	return s, applied
}

func TestKIMID15HealthUsesAppliedCoreFreePlane(t *testing.T) {
	s, _ := kimiD15CoreFreeWithStagedEndpoint(t)
	if got := s.nativeOnlyCached(); !got {
		t.Fatal("nativeOnlyCached = false with an applied core-free plane; dashboard and Telegram will report core-down")
	}
}

func TestKIMID15ExitProbeUsesAppliedCoreFreePlane(t *testing.T) {
	s, applied := kimiD15CoreFreeWithStagedEndpoint(t)
	calls := fakeProbe(t, func(iface string, _ int) string {
		if iface == "wg-native" {
			return "198.51.100.250"
		}
		return ""
	})
	ip, probed := s.resolveExitIP(context.Background(), applied.EndpointByID("native"), exitips_facts(s))
	if ip != "198.51.100.250" || !probed || len(*calls) == 0 {
		t.Fatalf("resolveExitIP = (%q, %v), probes %v; want the applied tunnel's measured exit", ip, probed, *calls)
	}
}

func TestKIMID15TelegramUsesKernelElection(t *testing.T) {
	profile := awg31Profile()
	tables := &fakeTables{}
	s, plan := appliedFailoverServer(t, profile, profile, tables)
	keeneticPlane(s)
	table := egressTable(t, plan, "grp-awg31")
	tables.show = map[bool]string{false: keeneticTableDump(itoa(table))}
	tables.probes = handshakes("cp.cloudflare.com:80", map[string]int{"awg1": -1, "nwg1": 95, "nwg4": 38, "nwg5": 61})
	s.monitor = healthWith(t, []string{"ca", "nl1", "nl4", "nl5"}, "spare")
	s.listFailoverTick(context.Background())
	groups := (tgBackend{s: s}).groups(context.Background())
	if len(groups) != 1 || groups[0].Elected != "nl4" {
		t.Fatalf("Telegram groups = %+v; want grp-awg31 elected to nl4, as the kernel table is", groups)
	}
}
