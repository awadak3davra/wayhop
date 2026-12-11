package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/model"
)

// The header button shows the pending count, and it must be the dialog's count (review cycle 2,
// B-A1/H-02): /api/state carries pending_count from the same change set /api/apply/plan lists.
func TestState_PendingCountMatchesThePlan(t *testing.T) {
	s := applyhealth_server(t)
	base := model.Profile{Endpoints: []model.Endpoint{{
		ID: "a", Name: "Alpha", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "203.0.113.9", Port: 443, Enabled: true, Params: map[string]any{"password": "p"},
	}}}
	changesetapi_recordBaseline(t, s, base)

	edited := base
	edited.Endpoints = []model.Endpoint{base.Endpoints[0]}
	edited.Endpoints[0].Port = 8443
	edited.Endpoints[0].Name = "Alpha 2"
	// A first-time DNS plane with FakeIP: each setting is its own row (B-D1).
	edited.DNS = &model.DNSSettings{Enabled: true, FakeIP: true, IndependentCache: true,
		Servers: []model.DNSServer{{Tag: "loc", Type: "local", Enabled: true}}, Final: "loc"}
	if err := s.store.Replace(edited); err != nil {
		t.Fatalf("Replace: %v", err)
	}

	st := safetest_get(t, s.handleState, "/api/state")
	plan, err := s.buildPlan(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Changes.Count < 4 {
		t.Fatalf("setup: plan lists %d rows, want the two endpoint fields and the DNS settings", plan.Changes.Count)
	}
	if got, _ := st["pending_count"].(float64); int(got) != plan.Changes.Count {
		t.Fatalf("/api/state pending_count = %v, plan lists %d rows", st["pending_count"], plan.Changes.Count)
	}
	fake := false
	for _, c := range plan.Changes.Changes {
		if c.Subsystem == "dns" && c.Field == "FakeIP" {
			fake = true
		}
	}
	if !fake {
		t.Errorf("the FakeIP switch of a first-time DNS plane must be its own row: %+v", plan.Changes.Changes)
	}
}

// A finding whose prose names a value carries the sentence as a template and the value apart, so the
// panel can translate both (H-01); the filled sentence stays for every other reader.
func TestFoldFindings_TemplateArgs(t *testing.T) {
	out := foldFindings([]PlanFinding{{
		ID: "endpoint.credential", Item: "Reality DE", Severity: "degraded", Blocks: "feature",
		Detail: "This connection has no {0}, so the server will refuse it.",
		Remedy: "Open the connection and fill in the {0}.",
		Args:   []string{"uuid"},
	}}, nil)
	if len(out) != 1 {
		t.Fatalf("got %d findings", len(out))
	}
	f := out[0]
	if f.Detail != "This connection has no uuid, so the server will refuse it." || f.Remedy != "Open the connection and fill in the uuid." {
		t.Errorf("filled text = %q / %q", f.Detail, f.Remedy)
	}
	if f.DetailTpl == "" || f.RemedyTpl == "" || len(f.Args) != 1 || f.Args[0] != "uuid" {
		t.Errorf("template parts = %q / %q / %v", f.DetailTpl, f.RemedyTpl, f.Args)
	}
}

// Extend is a protected route like Keep and Roll back.
func TestApplyExtend_RouteIsProtected(t *testing.T) {
	s := applyhealth_server(t)
	h := s.Handler()
	req := httptest.NewRequest(http.MethodPost, "/api/apply/extend", nil)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/apply/extend = %d, want the route registered", rec.Code)
	}
}
