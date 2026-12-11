package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// OPUS-D21 variant hunt: code outside Apply that compiles the routing plan with other options than
// Apply's (applymaterialize.go: pbrCompileOptions + NDMPolicies + Devices + host offload).

// opusD21KeeneticApplyOptions are the options Apply compiles the KeeneticOS kernel plan with
// (apply.go: pbrCompileOptions on a Keenetic host, the capture's access-policy marks, the native
// plan's devices). Written out because pbrCompileOptions reads platform.Detect() of the test host.
func opusD21KeeneticApplyOptions(policies map[string]uint32, devices map[string]string) pbr.Options {
	return pbr.Options{CollectDomainZones: true, ListEgresses: true, NDMPolicies: policies, Devices: devices}
}

func opusD21InstallPlan(s *Server, plan *pbr.Plan) {
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	rec.Live = &appliedRevision{Rev: "rev-1", Materialization: executionMaterializationV1{
		Kernel: executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: plan}}}
	s.applyState.mu.Unlock()
}

// OPUS-D21 #1. /api/pbr/status recompiles the saved profile with bare pbr.Options (only the installed
// policy marks), but on KeeneticOS Apply compiles with CollectDomainZones (and on OpenWrt fast with
// FastDNS): a list of names is a zone there and no zone here. Right after an Apply of exactly the
// saved profile the Routing page reads "stale - Apply to activate", and no Apply clears it.
func TestOpusD21_PBRStatusStaleForeverWithANameList(t *testing.T) {
	s, _ := applytest_server(t)
	s.cfg.RoutingMode = "fast"
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "nl", Name: "nl", Engine: model.EngineExternal, Enabled: true,
		Server: "203.0.113.1", Params: map[string]any{"interface": "nwg1"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "yt", Name: "YouTube", Enabled: true,
		Outbound: "nl", Manual: []string{"youtube.com", "googlevideo.com"}}); err != nil {
		t.Fatal(err)
	}
	p := s.store.Profile()
	plan, _, err := pbr.Compile(&p, opusD21KeeneticApplyOptions(nil, nil))
	if err != nil || len(plan.Zones) != 1 {
		t.Fatalf("precondition: Apply's plan has the list's zone: %+v err %v", plan, err)
	}
	opusD21InstallPlan(s, plan)
	w := httptest.NewRecorder()
	s.handlePBRStatus(w, httptest.NewRequest(http.MethodGet, "/api/pbr/status", nil))
	var st map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	if st["stale"] == true {
		t.Errorf("an Apply of exactly the saved profile reads stale: zones=%v compiled_zones=%v", st["zones"], st["compiled_zones"])
	}
}

// OPUS-D21 #2. Review's "Intercept clients' DNS" check (dnsPlaneFindings -> keeneticPlaneHasZones)
// compiles without the router's access policies. A KeeneticOS profile whose lists all go to an access
// policy compiles to zero zones there, so Review reports interception "not installed", while Apply
// (with the captured policy marks) builds a plane with zones and renders the redirect into it.
func TestOpusD21_InterceptCalledNotInstalledWithPolicyLists(t *testing.T) {
	s := opshandlers_server(t)
	s.cfg.Demo = false
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	s.dnsRunnerOf = func(string, ...string) (string, error) { return "", nil }
	c := *config.Default()
	c.RoutingMode = "fast"
	prof := model.Profile{
		RoutingLists: []model.RoutingList{{ID: "tg", Name: "Telegram", Enabled: true, Outbound: "ndm-policy:Policy1",
			Manual: []string{"149.154.160.0/20"}}},
		DNS: &model.DNSSettings{Enabled: true, Intercept: true},
	}
	plan, _, err := pbr.Compile(&prof, opusD21KeeneticApplyOptions(map[string]uint32{"Policy1": 0x0ffffaab}, nil))
	if err != nil || len(plan.Zones) == 0 {
		t.Fatalf("precondition: Apply's plan has zones (so it carries the DNS redirect): %+v err %v", plan, err)
	}
	for _, f := range s.dnsPlaneFindings(c, prof) {
		if f.ID == "dns.intercept.not_installed" {
			t.Errorf("Review says interception is not installed; Apply installs it in the policy list's plane")
		}
	}
}

// OPUS-D21 #3. The seed's premise does not hold: Options.Devices only RENAMES a device
// (pbr.KernelDevice is "" whenever KernelIface is ""). A WireGuard connection with the sing-box engine
// (what importer/conf.go gives every plain WireGuard .conf) is created by NDM as WireguardN/nwgN on
// KeeneticOS (nativeplan PathNativeCreate), yet Apply's own kernel plan, Devices included, takes it for a
// proxy: no zone. With the kernel plane present NDM gets no static routes for the list either
// (keenetic backend: ListsViaIpset -> continue) and CoreReasons runs no core. Review's
// kernelPlaneFindings then tells the operator in hybrid that "sing-box still carries this traffic".
