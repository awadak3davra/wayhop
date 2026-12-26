package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/importer"
)

// Two providers on one router. Documentation addresses and fake names only.
const (
	multisub_shared = "trojan://pw-s@203.0.113.20:443?security=tls&sni=s.example.com#Shared"
	multisub_a1     = "trojan://pw-a1@203.0.113.21:443?security=tls&sni=a1.example.com#A one"
	multisub_a2     = "trojan://pw-a2@203.0.113.22:443?security=tls&sni=a2.example.com#A two"
	multisub_b1     = "trojan://pw-b1@198.51.100.31:443?security=tls&sni=b1.example.com#B one"
)

// multisub_setup is a server with two subscriptions, both removing what their provider drops.
func multisub_setup(t *testing.T) (*Server, *subprune_provider, *subprune_provider, string) {
	t.Helper()
	a, b := &subprune_provider{}, &subprune_provider{}
	serve := func(p *subprune_provider) *httptest.Server {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			p.mu.Lock()
			defer p.mu.Unlock()
			_, _ = w.Write([]byte(p.body))
		}))
		t.Cleanup(ts.Close)
		return ts
	}
	tsA, tsB := serve(a), serve(b)
	s := subrefresh_server(t, tsA.URL)
	on := true
	s.cfg.Subscription.Prune = &on
	on2 := true
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "sub-b", Name: "B", URL: tsB.URL, Prune: &on2}}
	return s, a, b, "sub-b"
}

func multisub_refresh(t *testing.T, s *Server, id string) subRefreshResult {
	t.Helper()
	if _, err := s.refreshSub(context.Background(), id); err != nil {
		t.Fatalf("refresh %q: %v", id, err)
	}
	c := s.config()
	return s.subStatusFor(c, config.SubIDOf(*c.SubByID(id))).resultSnapshot()
}

func multisub_origins(s *Server) map[string]string {
	out := map[string]string{}
	for _, e := range s.store.Profile().Endpoints {
		out[e.Name] = e.Origin
	}
	return out
}

// A server both providers list is stored once and stays with the subscription that brought it;
// refreshing either one does not move it, and neither touches the other's own servers.
func TestMultiSub_SharedServerIsNotTakenOver(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	c := s.config()
	originA, originB := subscriptionOrigin(c.Subscription.URL), subscriptionOrigin(c.MoreSubscriptions[0].URL)
	a.set(multisub_shared, multisub_a1)
	b.set(multisub_shared, multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	got := multisub_origins(s)
	if len(s.store.Profile().Endpoints) != 3 {
		t.Fatalf("endpoints = %v, want Shared, A one and B one once each", got)
	}
	if got["Shared"] != originA || got["A one"] != originA || got["B one"] != originB {
		t.Fatalf("origins = %v", got)
	}
	// Refresh both again, in the other order: nothing moves.
	multisub_refresh(t, s, bID)
	multisub_refresh(t, s, "")
	if again := multisub_origins(s); again["Shared"] != originA || len(again) != 3 {
		t.Fatalf("after more refreshes: %v", again)
	}
}

// A refresh of one subscription removes only what that one dropped.
func TestMultiSub_RefreshTouchesOnlyItsOwn(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	a.set(multisub_a1, multisub_a2)
	b.set(multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	a.set(multisub_a1) // A drops "A two"
	res := multisub_refresh(t, s, "")
	got := multisub_origins(s)
	if _, ok := got["A two"]; ok || res.Removed != 1 {
		t.Fatalf("A's dropped server: %v (removed %d)", got, res.Removed)
	}
	if _, ok := got["B one"]; !ok {
		t.Fatalf("A's refresh removed B's server: %v", got)
	}
}

// A server one subscription drops while the other still lists it goes to the other one, kept with
// its id, instead of being removed and added back.
func TestMultiSub_DroppedSharedServerIsHandedOver(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	a.set(multisub_shared, multisub_a1)
	b.set(multisub_shared, multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	var sharedID string
	for _, e := range s.store.Profile().Endpoints {
		if e.Name == "Shared" {
			sharedID = e.ID
		}
	}
	a.set(multisub_a1) // A drops the shared server; B still lists it
	res := multisub_refresh(t, s, "")
	if res.Removed != 0 || res.HandedOver != 1 {
		t.Fatalf("removed %d, handed over %d; want 0 and 1", res.Removed, res.HandedOver)
	}
	c := s.config()
	for _, e := range s.store.Profile().Endpoints {
		if e.Name == "Shared" {
			if e.ID != sharedID || e.Origin != subscriptionOrigin(c.MoreSubscriptions[0].URL) {
				t.Fatalf("shared server after hand-over: id %q origin %q", e.ID, e.Origin)
			}
			return
		}
	}
	t.Fatal("the shared server was removed")
}

// Importing with sub "new" adds a subscription (the same URL twice is one), and the info lists both.
func TestMultiSub_ImportAddsASubscription(t *testing.T) {
	p := &subprune_provider{}
	p.set(multisub_b1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		w.Header().Set("Profile-Title", "Provider B")
		_, _ = w.Write([]byte(p.body))
	}))
	t.Cleanup(ts.Close)
	s := subrefresh_server(t, "https://first.example/sub")
	url := ts.URL + "/t0ken"
	post := func(body string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("import %s = %d %s", body, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := post(`{"url":"` + url + `","sub":"new","hwid_mode":"off"}`)
	id, _ := out["sub"].(string)
	if !strings.HasPrefix(id, "sub-") {
		t.Fatalf("new subscription id = %q", id)
	}
	if again := post(`{"url":"` + url + `","sub":"new","hwid_mode":"off"}`); again["sub"] != id {
		t.Fatalf("the same URL again made another subscription: %v", again["sub"])
	}
	c := s.config()
	if c.Subscription.URL != "https://first.example/sub" || len(c.MoreSubscriptions) != 1 {
		t.Fatalf("subscriptions = %+v / %+v", c.Subscription, c.MoreSubscriptions)
	}
	if sub := c.SubByID(id); sub == nil || sub.URL != url || sub.Name != "Provider B" || !sub.PruneOn() {
		t.Fatalf("new subscription = %+v", sub)
	}
	for _, e := range out["endpoints"].([]any) {
		if e.(map[string]any)["origin"] != subscriptionOrigin(url) {
			t.Fatalf("preview endpoint origin = %v", e)
		}
	}
	// An import with no "sub" still replaces the first one, as before.
	post(`{"url":"` + ts.URL + `/v2","hwid_mode":"off"}`)
	if c := s.config(); c.Subscription.URL != ts.URL+"/v2" || len(c.MoreSubscriptions) != 1 {
		t.Fatalf("an import without sub: %+v / %d more", c.Subscription, len(c.MoreSubscriptions))
	}
	w := httptest.NewRecorder()
	s.handleSubInfo(w, httptest.NewRequest(http.MethodGet, "/api/subscription/info?sub="+id, nil))
	var info struct {
		ID   string       `json:"id"`
		Subs []subSummary `json:"subscriptions"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &info); err != nil || info.ID != id || len(info.Subs) != 2 {
		t.Fatalf("info = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "t0ken") {
		t.Fatal("the info shows a subscription URL")
	}
	w = httptest.NewRecorder()
	s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription", strings.NewReader(`{"url":"`+url+`","sub":"sub-nope"}`)))
	if w.Code != http.StatusNotFound {
		t.Fatalf("import into an unknown subscription = %d", w.Code)
	}
}

// A link one subscription already has is not stored as another one too (they would share an origin
// and prune each other's servers), and "new" with that link fetches it again the way it is stored.
func TestMultiSub_OneLinkOneSubscription(t *testing.T) {
	var gotUA []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = append(gotUA, r.Header.Get("User-Agent"))
		_, _ = w.Write([]byte(multisub_b1))
	}))
	t.Cleanup(ts.Close)
	s := subrefresh_server(t, "https://first.example/sub")
	url := ts.URL + "/t0ken"
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "sub-b", Name: "B", URL: url, UserAgent: "clash.meta"}}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription", strings.NewReader(body)))
		return w
	}
	for _, body := range []string{
		`{"url":"` + url + `","sub":"main","hwid_mode":"off"}`, // B's link as the first one's new link
		`{"url":"` + url + `","hwid_mode":"off"}`,              // the same with no sub, as an older panel sends
	} {
		if w := post(body); w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "t0ken") {
			t.Fatalf("%s = %d %s; want 409 naming B, not its link", body, w.Code, w.Body.String())
		}
	}
	if c := s.config(); c.Subscription.URL != "https://first.example/sub" {
		t.Fatalf("the first subscription's link became %q", c.Subscription.URL)
	}
	if w := post(`{"url":"` + url + `","sub":"new"}`); w.Code != http.StatusOK {
		t.Fatalf("fetching B's link again = %d %s", w.Code, w.Body.String())
	}
	if c := s.config(); len(c.MoreSubscriptions) != 1 || c.MoreSubscriptions[0].UserAgent != "clash.meta" || gotUA[len(gotUA)-1] != "clash.meta" {
		t.Fatalf("after fetching B again: %+v, sent User-Agent %v", c.MoreSubscriptions, gotUA)
	}
}

// A subscription given another link forgets what its last refresh under the old one reported: the
// panel stopped showing the old link's error, and the old link's list stopped handing servers to it.
// Another subscription's status stays.
func TestMultiSub_NewLinkForgetsTheOldStatus(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	a.set(multisub_a1)
	b.set(multisub_shared, multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	c := s.config()
	stB := s.subStatusFor(c, bID)
	if _, ok := stB.listedBy(importerKey(t, s, "Shared")); !ok {
		t.Fatal("B's refresh did not record what it listed")
	}
	stB.mu.Lock()
	stB.err = "old link failed"
	stB.mu.Unlock()
	stA := s.subStatusFor(c, "")
	lastA, _, _ := stA.snapshot()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(multisub_b1))
	}))
	t.Cleanup(ts.Close)
	w := httptest.NewRecorder()
	s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription",
		strings.NewReader(`{"url":"`+ts.URL+`/new","sub":"`+bID+`","hwid_mode":"off"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("new link for B = %d %s", w.Code, w.Body.String())
	}
	if last, _, errStr := stB.snapshot(); !last.IsZero() || errStr != "" {
		t.Fatalf("B's status after a new link: last %v, err %q", last, errStr)
	}
	if origin, ok := stB.listedBy(importerKey(t, s, "Shared")); ok || origin != "" {
		t.Fatalf("B still lists the old link's servers (origin %q)", origin)
	}
	if last, _, _ := stA.snapshot(); !last.Equal(lastA) || last.IsZero() {
		t.Fatalf("the first subscription's status changed: %v, was %v", last, lastA)
	}
	// The same link again is not a new one: what its refresh reported stays.
	multisub_refresh(t, s, bID)
	before, _, _ := stB.snapshot()
	w = httptest.NewRecorder()
	s.handleSubscription(w, httptest.NewRequest(http.MethodPost, "/api/subscription",
		strings.NewReader(`{"url":"`+ts.URL+`/new","sub":"`+bID+`","hwid_mode":"off"}`)))
	if after, _, _ := stB.snapshot(); w.Code != http.StatusOK || !after.Equal(before) {
		t.Fatalf("re-import of the same link = %d, status %v, was %v", w.Code, after, before)
	}
}

func importerKey(t *testing.T, s *Server, name string) string {
	t.Helper()
	for _, e := range s.store.Profile().Endpoints {
		if e.Name == name {
			return importer.ContentKey(e)
		}
	}
	t.Fatalf("no endpoint %q", name)
	return ""
}

// Deleting the first subscription moves the next one into its place; the router's generated HWID
// stays. Its connections stay too.
func TestMultiSub_DeleteFirstPromotesTheNext(t *testing.T) {
	s, a, b, bID := multisub_setup(t)
	s.cfg.Subscription.GeneratedHWID = "abcdef0123456789"
	a.set(multisub_a1)
	b.set(multisub_b1)
	multisub_refresh(t, s, "")
	multisub_refresh(t, s, bID)
	req := httptest.NewRequest(http.MethodDelete, "/api/subscription/main", nil)
	req.SetPathValue("id", "main")
	w := httptest.NewRecorder()
	s.handleSubDelete(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("delete = %d %s", w.Code, w.Body.String())
	}
	c := s.config()
	if c.Subscription.ID != bID || len(c.MoreSubscriptions) != 0 || c.Subscription.GeneratedHWID != "abcdef0123456789" {
		t.Fatalf("after delete: %+v / %+v", c.Subscription, c.MoreSubscriptions)
	}
	if last, _, _ := s.subStatus.snapshot(); last.IsZero() {
		t.Fatal("the promoted subscription lost its refresh status")
	}
	if len(s.store.Profile().Endpoints) != 2 {
		t.Fatalf("deleting a subscription removed connections: %v", multisub_origins(s))
	}
	// A stale page that still names "main" does not reach the one moved into its place.
	if cfg := s.config(); cfg.SubByID(config.PrimarySubID) != nil {
		t.Fatal(`"main" still names the promoted subscription`)
	}
	req = httptest.NewRequest(http.MethodDelete, "/api/subscription/main", nil)
	req.SetPathValue("id", "main")
	w = httptest.NewRecorder()
	s.handleSubDelete(w, req)
	if w.Code == http.StatusOK || s.config().Subscription.ID != bID {
		t.Fatalf("a second delete of \"main\" = %d, first is now %q", w.Code, s.config().Subscription.ID)
	}
	// Its refresh now runs as the first.
	b.set(multisub_b1, multisub_a2)
	if n, err := s.refreshSubscriptionOnce(context.Background()); err != nil || n != 1 {
		t.Fatalf("refresh of the promoted one = %d, %v", n, err)
	}
}

// The other subscriptions' URLs and HWIDs are masked in a backup without secrets, and a config
// snapshot does not share them with the live config.
func TestMultiSub_RedactedAndCloned(t *testing.T) {
	on := true
	c := config.Config{MoreSubscriptions: []config.Subscription{{ID: "sub-x", URL: "https://p.example/t0ken", HWID: "abcdefghij12", Prune: &on}}}
	r := c.Redacted()
	if r.MoreSubscriptions[0].URL != config.RedactedMark || r.MoreSubscriptions[0].HWID != config.RedactedMark {
		t.Fatalf("redacted = %+v", r.MoreSubscriptions[0])
	}
	if c.MoreSubscriptions[0].URL != "https://p.example/t0ken" {
		t.Fatal("Redacted changed the original")
	}
	d := c
	d.CloneSubs()
	d.MoreSubscriptions[0].Name = "changed"
	*d.MoreSubscriptions[0].Prune = false
	if c.MoreSubscriptions[0].Name != "" || !c.MoreSubscriptions[0].PruneOn() {
		t.Fatal("a cloned snapshot shares its subscriptions with the original")
	}
}

// The settings endpoints change the subscription they name, and only it; an unknown one is a 404.
func TestMultiSub_SettingsNameTheirSubscription(t *testing.T) {
	s, _, _, bID := multisub_setup(t)
	call := func(h http.HandlerFunc, body string) int {
		t.Helper()
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		return w.Code
	}
	if code := call(s.handleSubAutoRefresh, `{"sub":"`+bID+`","hours":12}`); code != http.StatusOK {
		t.Fatalf("autorefresh = %d", code)
	}
	if code := call(s.handleSubOptions, `{"sub":"`+bID+`","include":"B"}`); code != http.StatusOK {
		t.Fatalf("options = %d", code)
	}
	if code := call(s.handleSubRename, `{"sub":"`+bID+`","name":"  Provider\u0007 B  "}`); code != http.StatusOK {
		t.Fatalf("rename = %d", code)
	}
	c := s.config()
	b := c.SubByID(bID)
	if b.RefreshHours != 12 || b.Include != "B" || b.Name != "Provider B" {
		t.Fatalf("B = %+v", b)
	}
	if c.Subscription.RefreshHours != 0 || c.Subscription.Include != "" {
		t.Fatalf("the first one changed too: %+v", c.Subscription)
	}
	for _, h := range []http.HandlerFunc{s.handleSubAutoRefresh, s.handleSubOptions, s.handleSubTarget, s.handleSubRename, s.handleSubRefreshNow} {
		if code := call(h, `{"sub":"sub-nope","hours":12,"group":"","name":"x"}`); code != http.StatusNotFound {
			t.Fatalf("unknown subscription = %d, want 404", code)
		}
	}
}
