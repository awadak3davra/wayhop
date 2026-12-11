package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

func TestKimiD11PBRStatusUsesRemoteContentInAppliedCompile(t *testing.T) {
	s, _ := applytest_server(t)
	s.cfg.RoutingMode = "fast"
	s.cfg.Offload = ""
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.ksLocal.read = true
	const source = "https://example.test/status.srs"
	if err := s.store.UpsertRoutingList(model.RoutingList{
		ID: "remote", Source: source, Outbound: model.OutboundDirect, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	remote := pbr.RemoteSet{Source: source, CIDRs: []string{"203.0.113.0/24"}}
	s.fastDNS.remote = map[string]fastRemoteEntry{
		"remote": {fetched: time.Now(), set: remote},
	}
	profile := s.store.Profile()
	plan, warnings, err := pbr.Compile(&profile, s.pbrCompileOptions(*s.cfg))
	if err != nil || len(warnings) != 0 || len(plan.Zones) != 1 || plan.Zones[0].RemoteList != "remote" {
		t.Fatalf("applied compile: plan %+v warnings %+v err %v", plan, warnings, err)
	}
	s.applyState.mu.Lock()
	rec := s.stateLocked()
	rec.Live = &appliedRevision{Rev: "rev-1", Materialization: executionMaterializationV1{
		Kernel: executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: plan}}}
	s.applyState.mu.Unlock()

	w := httptest.NewRecorder()
	s.handlePBRStatus(w, httptest.NewRequest(http.MethodGet, "/api/pbr/status", nil))
	var status map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status["stale"] == true {
		t.Fatalf("the installed plan is the current remote-aware compile: %+v", status)
	}
}
