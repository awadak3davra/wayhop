package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// Automation item c: a refresh puts new runnable servers into the remembered group, never into a
// manual one, and never twice.
func TestAddToTargetGroup(t *testing.T) {
	p := &model.Profile{Groups: []model.Group{
		{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{"old"}},
		{ID: "man", Name: "Manual", Type: model.GroupSelector, Members: []string{"old"}},
	}}
	add := []model.Endpoint{{ID: "n1", Enabled: true}, {ID: "n2", Enabled: false}, {ID: "old", Enabled: true}}

	var res subRefreshResult
	addToTargetGroup(p, "auto", add, &res)
	if got := strings.Join(p.Groups[0].Members, ","); got != "old,n1" {
		t.Fatalf("members = %s, want old,n1 (disabled and present ones left out)", got)
	}
	if res.AddedToGroup != 1 || res.Group != "Auto" {
		t.Fatalf("result %+v", res)
	}

	res = subRefreshResult{}
	addToTargetGroup(p, "man", add, &res)
	if len(p.Groups[1].Members) != 1 || res.AddedToGroup != 0 || res.GroupSkipped == "" {
		t.Fatalf("a manual group takes nothing: %v %+v", p.Groups[1].Members, res)
	}

	res = subRefreshResult{}
	addToTargetGroup(p, "gone", add, &res)
	if res.GroupSkipped == "" {
		t.Fatalf("a missing group is said: %+v", res)
	}
}

func TestSubTargetHandler(t *testing.T) {
	s, _ := sharehandlers_server(t)
	for _, g := range []model.Group{
		{ID: "man", Name: "Manual", Type: model.GroupSelector, Members: []string{"v1"}},
		{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{"v1"}},
	} {
		if err := s.store.UpsertGroup(g); err != nil {
			t.Fatalf("upsert %s: %v", g.ID, err)
		}
	}
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/subscription/target", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.handleSubTarget(w, req)
		return w.Code
	}
	if c := post(`{"group":"man"}`); c != http.StatusBadRequest {
		t.Errorf("manual group: %d", c)
	}
	if c := post(`{"group":"nope"}`); c != http.StatusNotFound {
		t.Errorf("unknown group: %d", c)
	}
	if c := post(`{"group":"auto"}`); c != http.StatusOK || s.config().Subscription.TargetGroup != "auto" {
		t.Errorf("auto: %d %q", c, s.config().Subscription.TargetGroup)
	}
	if c := post(`{"group":""}`); c != http.StatusOK || s.config().Subscription.TargetGroup != "" {
		t.Errorf("clear: %d %q", c, s.config().Subscription.TargetGroup)
	}
}

// Choosing a subscription's group also puts the servers it has now into it, enabled ones only;
// servers of another subscription or the operator's own stay out.
func TestSubTargetAddsTheCurrentServers(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	a.set(multisub_a1, multisub_a2)
	b.set(multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	ids := map[string]string{}
	for _, e := range s.store.Profile().Endpoints {
		ids[e.Name] = e.ID
	}
	prof := s.store.Profile()
	off := prof.EndpointByID(ids["A two"])
	if off == nil {
		t.Fatal("no A two")
	}
	o := *off
	o.Enabled = false
	if err := s.store.UpsertEndpoint(o); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{ids["B one"]}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleSubTarget(w, httptest.NewRequest(http.MethodPost, "/api/subscription/target", strings.NewReader(`{"group":"auto"}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"added":1`) {
		t.Fatalf("target = %d %s", w.Code, w.Body.String())
	}
	after := s.store.Profile()
	g := after.GroupByID("auto")
	if got := strings.Join(g.Members, ","); got != ids["B one"]+","+ids["A one"] {
		t.Fatalf("members = %s; want B one then A one (A two is off)", got)
	}
	// Again: nothing more to add, nothing written twice.
	w = httptest.NewRecorder()
	s.handleSubTarget(w, httptest.NewRequest(http.MethodPost, "/api/subscription/target", strings.NewReader(`{"group":"auto"}`)))
	if !strings.Contains(w.Body.String(), `"added":0`) {
		t.Fatalf("second time: %s", w.Body.String())
	}
}
