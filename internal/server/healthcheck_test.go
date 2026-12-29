package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

func TestPBRKernelCheckReportsAppliedPlaneOnKeenetic(t *testing.T) {
	cfg := config.Default()
	cfg.RoutingMode = "fast"
	dir := t.TempDir()
	cfg.SingBox.Config = dir + "/singbox.json"
	s := &Server{cfg: cfg, applyStateDir: dir, platformOf: func() platform.Platform { return platform.Keenetic }}
	// Nothing applied: warn, click Apply.
	if row := s.pbrKernelCheck(context.Background()); row.Status != "warn" || row.Label != "Routing datapath" {
		t.Fatalf("no plane applied produced %+v, want warn", row)
	}
	// A plane recorded as applied and last observed present: pass.
	s.recordApplied(true, &appliedRevision{Rev: "r", Materialization: executionMaterializationV1{
		SchemaVersion: ExecutionSnapshotSchemaV1,
		Core:          executionCoreArtifactV1{Action: ExecutionEnsureAbsent},
		Kernel:        executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: &pbr.Plan{Table: "wayhop_pbr"}},
		PluginAction:  ExecutionEnsureAbsent,
	}})
	s.markKernelPlane(kernelPlanePresent)
	if row := s.pbrKernelCheck(context.Background()); row.Status != "pass" {
		t.Fatalf("applied plane produced %+v, want pass", row)
	}
	// Observed missing by the reconcile loop: warn.
	s.markKernelPlane(kernelPlaneMissing)
	if row := s.pbrKernelCheck(context.Background()); row.Status != "warn" {
		t.Fatalf("missing plane produced %+v, want warn", row)
	}
}

// Mixed mode has no TUN, so the row must not call it one; TUN mode still passes as before.
func TestPBRKernelCheckDoesNotCallMixedTUN(t *testing.T) {
	for _, tc := range []struct{ mode, status, summary string }{
		{"mixed", "na", "Local proxy only, no gateway (mixed)"},
		{"tun", "pass", "TUN mode — no kernel PBR needed"},
	} {
		cfg := config.Default()
		cfg.RoutingMode = tc.mode
		dir := t.TempDir()
		cfg.SingBox.Config = dir + "/singbox.json"
		s := &Server{cfg: cfg, applyStateDir: dir, platformOf: func() platform.Platform { return platform.OpenWrt }}
		if row := s.pbrKernelCheck(context.Background()); row.Status != tc.status || row.Summary != tc.summary {
			t.Errorf("%s mode produced %+v, want %s %q", tc.mode, row, tc.status, tc.summary)
		}
	}
}

// Off KeeneticOS mixed is a proxy port and routes nobody: it is no way out of a missing nftables, and a
// list there is not helped by being rewritten as addresses.
func TestHealthDoesNotSendAnOpenWrtRouterToMixed(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no nft
	server := func(mode string) *Server {
		s, _ := backup_newServer(t)
		s.cfgMu.Lock()
		s.cfg.Demo, s.cfg.RoutingMode = false, mode
		s.cfgMu.Unlock()
		s.platformOf = func() platform.Platform { return platform.OpenWrt }
		return s
	}
	if row := server("fast").pbrKernelCheck(context.Background()); row.Status != "warn" ||
		strings.Contains(row.Fix, "mixed") || !strings.Contains(row.Fix, "nftables") {
		t.Errorf("without nft: %+v", row)
	}
	s := server("mixed")
	if err := s.store.Replace(model.Profile{
		Endpoints:    []model.Endpoint{{ID: "nl", Name: "nl", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true, Server: "192.0.2.1", Port: 443, Params: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"}}},
		RoutingLists: []model.RoutingList{{ID: "tg", Name: "Telegram", Enabled: true, Outbound: "nl", Manual: []string{"198.51.100.0/24"}}},
	}); err != nil {
		t.Fatal(err)
	}
	row := s.listsInForceCheck(context.Background())
	if row.Status != "warn" || row.Summary != "1 of 1 configured lists match nothing on this router" ||
		!strings.Contains(row.Detail, "devices at home") || !strings.Contains(row.Fix, "choose another routing mode") {
		t.Errorf("lists in mixed: %+v", row)
	}
	// Mixed saved and not applied yet: the kernel still holds the list.
	s.recordApplied(true, &appliedRevision{Rev: "r", Materialization: executionMaterializationV1{Kernel: executionKernelArtifactV1{
		Action: ExecutionEnsurePresent, Plan: &pbr.Plan{Table: "wayhop_pbr", Zones: []pbr.Zone{{Name: pbr.ListZoneName("tg")}}}}}})
	if row := s.listsInForceCheck(context.Background()); row.Status != "pass" {
		t.Errorf("the applied plane still carries the list: %+v", row)
	}
}

func TestSkewVerdict(t *testing.T) {
	cases := []struct {
		skew time.Duration
		want string
	}{
		{5 * time.Second, "pass"},
		{-10 * time.Second, "pass"}, // absolute value
		{45 * time.Second, "warn"},
		{4 * time.Minute, "warn"},
		{10 * time.Minute, "fail"},
		{-30 * time.Minute, "fail"},
	}
	for _, c := range cases {
		got, summary, fix := skewVerdict(c.skew)
		if got != c.want {
			t.Errorf("skewVerdict(%v) = %q, want %q", c.skew, got, c.want)
		}
		if summary == "" {
			t.Errorf("skewVerdict(%v) empty summary", c.skew)
		}
		if (got == "pass") != (fix == "") {
			t.Errorf("skewVerdict(%v): pass<->no-fix invariant broken (status=%q fix=%q)", c.skew, got, fix)
		}
	}
}

func TestIPv6HasGlobal(t *testing.T) {
	// scope "00" = global; field order: addr ifindex prefixlen scope flags devname
	global := "2a0212340000000000000000dead0001 03 40 00 00 eth0\n" +
		"fe80000000000000abcdabcdabcdabcd 02 40 20 80 eth0\n"
	if !ipv6HasGlobal(global) {
		t.Error("expected a global IPv6 to be detected")
	}
	noGlobal := "00000000000000000000000000000001 01 80 10 80 lo\n" + // ::1 loopback
		"fe80000000000000020000fffe000001 02 40 20 80 eth0\n" + // link-local
		"fd001234000000000000000000000001 03 40 00 00 br-lan\n" // ULA (fd, skipped)
	if ipv6HasGlobal(noGlobal) {
		t.Error("loopback + link-local + ULA must NOT count as a global IPv6 leak")
	}
	if ipv6HasGlobal("") {
		t.Error("empty if_inet6 must be no-leak")
	}
}

func TestDNSJSONOK(t *testing.T) {
	if !dnsJSONOK([]byte(`{"Status":0,"Answer":[{"name":"cloudflare.com","type":1,"data":"104.16.132.229"}]}`)) {
		t.Error("NOERROR with an answer must be ok")
	}
	if dnsJSONOK([]byte(`{"Status":2,"Answer":[{"data":"x"}]}`)) {
		t.Error("SERVFAIL must not be ok")
	}
	if dnsJSONOK([]byte(`{"Status":0,"Answer":[]}`)) {
		t.Error("NOERROR with no answer must not be ok")
	}
	if dnsJSONOK([]byte(`{"Status":0}`)) {
		t.Error("missing Answer must not be ok")
	}
	if dnsJSONOK([]byte(`<html>blocked</html>`)) {
		t.Error("non-JSON (e.g. a captive/blocking page) must not be ok")
	}
	// AdGuard's /resolve omits the top-level Status field on success; an absent Status
	// is the Go zero value (0 = NOERROR), so a body with answers must still count as ok.
	if !dnsJSONOK([]byte(`{"Question":[{"name":"adguard.com."}],"Answer":[{"name":"adguard.com.","data":"104.18.188.9","type":1}],"Extra":null}`)) {
		t.Error("AdGuard-shape response (no Status, has Answer) must be ok")
	}
}
