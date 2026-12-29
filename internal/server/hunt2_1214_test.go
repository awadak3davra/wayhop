package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// H1: choosing a subscription's group puts servers its own filter excludes into an automatic group.
// With auto-refresh off they stay there for good; with it on, the next refresh takes them out again.
func TestSubsReview_TargetGroupTakesFilteredOutServers(t *testing.T) {
	s, a, _, _ := multisub_setup(t)
	a.set(multisub_a1, multisub_a2)
	multisub_refresh(t, s, "")
	ids := map[string]string{}
	for _, e := range s.store.Profile().Endpoints {
		ids[e.Name] = e.ID
	}
	// The operator now excludes "A two" (prune off: it stays stored, as the filter card allows).
	off := false
	if err := s.editSub("", func(sub *config.Subscription) { sub.Exclude = "A two"; sub.Prune = &off }); err != nil {
		t.Fatal(err)
	}
	multisub_refresh(t, s, "") // the filter is in force; A two stays stored (removal off)
	if err := s.store.UpsertGroup(model.Group{ID: "auto", Name: "Auto", Type: model.GroupURLTest, Members: []string{ids["A one"]}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	s.handleSubTarget(w, httptest.NewRequest(http.MethodPost, "/api/subscription/target", strings.NewReader(`{"group":"auto"}`)))
	prof := s.store.Profile()
	g := prof.GroupByID("auto")
	t.Logf("target answer %d %s; members after choosing the group: %v", w.Code, strings.TrimSpace(w.Body.String()), g.Members)
	if memberOf(g.Members, ids["A two"]) {
		res := multisub_refresh(t, s, "")
		prof2 := s.store.Profile()
		g2 := prof2.GroupByID("auto")
		t.Errorf("the excluded server joined the automatic group; the next refresh ungrouped %d (members %v)", res.Ungrouped, g2.Members)
	}
}

// H2: the bot's refresh of all: one failing subscription hides what the others added.
func TestSubsReview_BotRefreshAllPartialFailure(t *testing.T) {
	s, a, b, _ := multisub_setup(t)
	a.raw("") // A answers nothing usable
	b.set(multisub_b1)
	// The backend reports both what was added and the failure; tgbot/maint.go shows both and keeps
	// the Apply button for what was staged.
	n, err := (tgBackend{s}).RefreshSubscription(context.Background(), asOwner(s))
	if n == 0 || err == nil {
		t.Errorf("a partial refresh must report both: added %d, err %v", n, err)
	}
}

// H3: the bot's 70 s budget runs out on a slow provider; every later subscription records
// "context deadline exceeded" as its own last error though its provider is fine.
func TestSubsReview_BotDeadlinePoisonsOtherStatus(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
		_, _ = w.Write([]byte(subrefresh_sub(multisub_a1)))
	}))
	t.Cleanup(slow.Close)
	fine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(subrefresh_sub(multisub_b1)))
	}))
	t.Cleanup(fine.Close)
	s := subrefresh_server(t, slow.URL)
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "sub-bbbbbb", Name: "B", URL: fine.URL, RefreshHours: 24}}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := (tgBackend{s}).RefreshSubscription(ctx, asOwner(s))
	c := s.config()
	_, _, bErr := s.subStatusFor(c, "sub-bbbbbb").snapshot()
	t.Logf("bot err %v; B's recorded last error %q", err, bErr)
	if strings.Contains(bErr, "deadline") || strings.Contains(bErr, "canceled") {
		t.Errorf("B was never really tried but now reads as failing: %q", bErr)
	}
}

// H4: a link imported into a subscription the restore brought back (waiting) leaves the first one
// without a link: /api/subscription/info for "" says configured=false while another is configured.
func TestSubsReview_WaitingTargetLeavesPrimaryEmpty(t *testing.T) {
	p := &subprune_provider{}
	p.set(multisub_b1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(p.body))
	}))
	t.Cleanup(ts.Close)
	s := subrefresh_server(t, "")
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "sub-abcdef", Name: "B", HWID: "abcdef0123456789"}}
	w := httptest.NewRecorder()
	s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription",
		strings.NewReader(`{"url":"`+ts.URL+`/t","sub":"sub-abcdef","hwid_mode":"custom","hwid":"abcdef0123456789"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("import = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.handleSubInfo(w, httptest.NewRequest(http.MethodGet, "/api/subscription/info", nil))
	var info struct {
		Configured bool         `json:"configured"`
		Subs       []subSummary `json:"subscriptions"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &info)
	conf := 0
	for _, x := range info.Subs {
		if x.Configured {
			conf++
		}
	}
	t.Logf("first configured=%v, configured in list=%d, subs=%+v", info.Configured, conf, info.Subs)
	if !info.Configured && conf == 1 {
		t.Errorf("the only configured subscription is not the first: Settings (subs.length>1 picker, info.configured) shows 'No imported subscription'")
	}
}

// A refresh in flight while its subscription gets a new link: the import waits for it, so the old
// link's outcome never lands over the status the import cleared.
func TestSubsReview_RelinkWaitsForTheRefresh(t *testing.T) {
	gate := make(chan struct{})
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-gate
		_, _ = w.Write([]byte(subrefresh_sub(multisub_a1)))
	}))
	t.Cleanup(old.Close)
	nu := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(subrefresh_sub(multisub_a2)))
	}))
	t.Cleanup(nu.Close)
	s := subrefresh_server(t, old.URL)
	refreshed := make(chan struct{})
	go func() { _, _ = s.refreshSub(context.Background(), ""); close(refreshed) }()
	time.Sleep(200 * time.Millisecond)
	relinked := make(chan int)
	go func() {
		w := httptest.NewRecorder()
		s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription",
			strings.NewReader(`{"url":"`+nu.URL+`/x","sub":"main","hwid_mode":"off"}`)))
		relinked <- w.Code
	}()
	select {
	case <-relinked:
		t.Fatal("the new link was stored while the old link's refresh was still running")
	case <-time.After(300 * time.Millisecond):
	}
	close(gate)
	<-refreshed
	if code := <-relinked; code != http.StatusOK {
		t.Fatalf("relink = %d", code)
	}
	st := &s.subStatus
	last, _, _ := st.snapshot()
	st.mu.Lock()
	org := st.origin
	st.mu.Unlock()
	if !last.IsZero() && org != subscriptionOrigin(nu.URL+"/x") {
		t.Fatalf("the status shows the old link's refresh as the new link's (origin %q)", org)
	}
}
