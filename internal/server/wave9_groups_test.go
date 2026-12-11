package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/failover"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// Automation item b: an "in order" group returns to its first member after the group's failback time
// (default 5 min); a manual group stays and lets the panel ask.
func TestKernelUnitsFailbackAndManualKeep(t *testing.T) {
	ifaceOf := map[string]string{"a": "nwg1", "b": "nwg2"}
	profile := &model.Profile{Groups: []model.Group{
		{ID: "ord", Name: "Ordered", Type: model.GroupFallback, Members: []string{"a", "b"}},
		{ID: "ord10", Name: "Ordered 10", Type: model.GroupFallback, Members: []string{"a", "b"}, Test: &model.Health{FailbackMin: 10}},
		{ID: "man", Name: "Manual", Type: model.GroupSelector, Members: []string{"a", "b"}},
	}}
	plan := &pbr.Plan{Egresses: []pbr.Egress{
		{Tag: "ord", Kind: pbr.EgressInterface, Iface: "nwg1", Table: 101},
		{Tag: "ord10", Kind: pbr.EgressInterface, Iface: "nwg1", Table: 102},
		{Tag: "man", Kind: pbr.EgressInterface, Iface: "nwg1", Table: 103},
	}}
	got := map[string]failover.TableUnit{}
	for _, u := range kernelUnitsFrom(plan, profile, ifaceOf) {
		got[u.Group] = u
	}
	if h := got["ord"].Cfg.FailbackHoldMS; h != 5*60_000 {
		t.Errorf("ordered default failback = %d ms, want 5 min", h)
	}
	if h := got["ord10"].Cfg.FailbackHoldMS; h != 10*60_000 {
		t.Errorf("ordered failback_min 10 = %d ms", h)
	}
	if m := got["man"]; !m.Cfg.KeepAfterRecovery || m.Cfg.FailbackHoldMS != 0 {
		t.Errorf("manual group: want keep-after-recovery and the default hold, got %+v", m.Cfg)
	}
}

func TestGroupReturnHandler(t *testing.T) {
	s, _ := sharehandlers_server(t)
	for _, g := range []model.Group{
		{ID: "man", Name: "Manual", Type: model.GroupSelector, Members: []string{"v1"}},
		{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{"v1"}},
	} {
		if err := s.store.UpsertGroup(g); err != nil {
			t.Fatalf("upsert %s: %v", g.ID, err)
		}
	}
	call := func(id string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/groups/"+id+"/return", nil)
		req.SetPathValue("id", id)
		w := httptest.NewRecorder()
		s.handleGroupReturn(w, req)
		return w
	}
	if w := call("nope"); w.Code != http.StatusNotFound {
		t.Errorf("unknown group: %d", w.Code)
	}
	if w := call("auto"); w.Code != http.StatusBadRequest {
		t.Errorf("a fastest group is not switched back by hand: %d", w.Code)
	}
	if w := call("man"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no core and no elector: want 503, got %d %s", w.Code, w.Body.String())
	}
	s.cfg.Demo = true
	if w := call("man"); w.Code != http.StatusOK {
		t.Errorf("demo: %d %s", w.Code, w.Body.String())
	}
}

func TestValidateFailbackMinRange(t *testing.T) {
	for n, ok := range map[int]bool{0: true, 1: true, model.MaxFailbackMin: true, -1: false, model.MaxFailbackMin + 1: false} {
		p := model.Profile{Endpoints: []model.Endpoint{profilehandlers_endpoint("v1", "V1")},
			Groups: []model.Group{{ID: "g", Name: "G", Type: model.GroupFallback, Members: []string{"v1"}, Test: &model.Health{FailbackMin: n}}}}
		if err := p.Validate(); (err == nil) != ok {
			t.Errorf("failback_min %d: err=%v, want ok=%v", n, err, ok)
		}
	}
}
