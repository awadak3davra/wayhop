package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

// Documentation addresses and fake names only (RFC 5737, example.com).
const (
	subprune_a    = "trojan://pw-a@203.0.113.10:443?security=tls&sni=a.example.com#DE Frankfurt"
	subprune_b    = "trojan://pw-b@203.0.113.11:443?security=tls&sni=b.example.com#NL Amsterdam"
	subprune_c    = "trojan://pw-c@198.51.100.12:443?security=tls&sni=c.example.com#RU Moscow"
	subprune_info = "trojan://pw-i@0.0.0.0:1?security=tls&sni=i.example.com#Осталось: 120 ГБ"
	subprune_exp  = "trojan://pw-e@120:443?security=tls&sni=e.example.com#Expire: 2026-12-31"
)

// subprune_provider serves whatever body holds at the moment of the request.
type subprune_provider struct {
	mu   sync.Mutex
	body string
}

func (p *subprune_provider) set(links ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.body = subrefresh_sub(links...)
}

func (p *subprune_provider) raw(body string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.body = body
}

func subprune_setup(t *testing.T, prune bool) (*Server, *subprune_provider) {
	t.Helper()
	p := &subprune_provider{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		_, _ = w.Write([]byte(p.body))
	}))
	t.Cleanup(ts.Close)
	s := subrefresh_server(t, ts.URL)
	if prune {
		on := true
		s.cfg.Subscription.Prune = &on
	}
	return s, p
}

func subprune_byName(s *Server) map[string]model.Endpoint {
	out := map[string]model.Endpoint{}
	for _, e := range s.store.Profile().Endpoints {
		out[e.Name] = e
	}
	return out
}

func subprune_refresh(t *testing.T, s *Server) (int, subRefreshResult) {
	t.Helper()
	n, err := s.refreshSubscriptionOnce(context.Background())
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	return n, s.subStatus.resultSnapshot()
}

func TestSubPrune_UnreferencedRemovedReferencedKept(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b, subprune_c)
	if n, _ := subprune_refresh(t, s); n != 3 {
		t.Fatalf("first refresh added %d, want 3", n)
	}
	eps := subprune_byName(s)
	origin := subscriptionOrigin(s.cfg.Subscription.URL)
	for name, e := range eps {
		if e.Origin != origin {
			t.Fatalf("%s: origin %q, want %q", name, e.Origin, origin)
		}
	}
	// B is used by a group (with another member, which a delete would merely prune).
	g := model.Group{ID: "g1", Name: "Main", Type: model.GroupURLTest, Members: []string{eps["NL Amsterdam"].ID, eps["DE Frankfurt"].ID}}
	if err := s.store.UpsertGroup(g); err != nil {
		t.Fatal(err)
	}

	p.set(subprune_a) // the provider dropped B and C
	_, res := subprune_refresh(t, s)
	after := subprune_byName(s)
	if _, ok := after["RU Moscow"]; ok {
		t.Fatal("unreferenced dropped endpoint was kept")
	}
	b, ok := after["NL Amsterdam"]
	if !ok {
		t.Fatal("dropped endpoint used by a group was removed")
	}
	if !b.Enabled {
		t.Fatal("kept endpoint was switched off; a disabled group member fails Validate")
	}
	if res.Removed != 1 || res.KeptInUse != 1 || !res.Pruned || res.Unchanged != 1 {
		t.Fatalf("result = %+v, want removed 1, kept 1, unchanged 1, pruned", res)
	}
	if len(res.KeptNames) != 1 || !strings.Contains(res.KeptNames[0], "Main") {
		t.Fatalf("kept names = %v, want the group named", res.KeptNames)
	}
	if prof := s.store.Profile(); prof.Validate() != nil {
		err := prof.Validate()
		t.Fatalf("profile after prune does not validate: %v", err)
	}
}

func TestSubPrune_EveryReferenceKindKeeps(t *testing.T) {
	p := &model.Profile{
		Endpoints: []model.Endpoint{{ID: "x", Name: "X"}, {ID: "carried", Name: "C", Carrier: &model.Carrier{Paths: []string{"cp"}}}},
		Groups:    []model.Group{{ID: "g", Name: "G", Members: []string{"gm", "other"}}},
		Rules:     []model.Rule{{ID: "r", Outbound: "ro"}},
		RoutingLists: []model.RoutingList{
			{ID: "l1", Name: "L1", Outbound: "lo"},
			{ID: "l2", Name: "L2", Outbound: "direct", DownloadVia: "ld"},
			{ID: "l3", Name: "L3", Outbound: "first", Candidates: []string{"first", "lc"}},
		},
		DNS: &model.DNSSettings{Servers: []model.DNSServer{{Tag: "d1", Detour: "dd"}, {Tag: "d2", Endpoint: "de"}}},
	}
	c := config.Config{RuleSetDetour: "rs"}
	c.Updater.DownloadVia = "up"
	c.Telegram.Via = "tg"
	for _, id := range []string{"gm", "ro", "lo", "ld", "lc", "dd", "de", "cp", "rs", "up", "tg"} {
		if endpointInUse(p, c, id) == "" {
			t.Errorf("%s: reference not seen", id)
		}
	}
	if why := endpointInUse(p, c, "x"); why != "" {
		t.Errorf("unreferenced endpoint reported in use: %s", why)
	}
	if endpointInUse(p, config.Config{}, "") != "" {
		t.Error("empty id matched an empty config field")
	}
}

func TestSubPrune_EmptyRefreshNeverPrunes(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)

	for _, body := range []string{"", "<html>blocked</html>"} {
		p.raw(body)
		if _, err := s.refreshSubscriptionOnce(context.Background()); err == nil {
			t.Fatalf("body %q: refresh succeeded, want an error", body)
		}
		if got := len(s.store.Profile().Endpoints); got != 2 {
			t.Fatalf("body %q: %d endpoints left, want 2", body, got)
		}
	}
	// Only the provider's info lines (an expired account) parse: nothing is a server, nothing goes.
	p.set(subprune_info, subprune_exp)
	_, res := subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 2 || res.Removed != 0 || res.Pruned {
		t.Fatalf("info-only answer: %d endpoints, result %+v; want 2 and no prune", got, res)
	}
	// A filter that matches nothing any more is not "the provider dropped everything" either.
	s.cfg.Subscription.Include = "nothing-matches-this"
	p.set(subprune_a, subprune_b)
	_, res = subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 2 || res.Pruned || res.Filtered != 2 {
		t.Fatalf("filtered-empty answer: %d endpoints, result %+v; want 2, filtered 2, no prune", got, res)
	}
}

func TestSubPrune_NoOriginNeverPruned(t *testing.T) {
	s, p := subprune_setup(t, true)
	// The operator's own endpoint and one stored before origins existed look the same: no origin.
	own := model.Endpoint{ID: "own", Name: "Mine", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "198.51.100.50", Port: 443, Params: map[string]any{"password": "x"}, Enabled: true}
	if err := s.store.UpsertEndpoint(own); err != nil {
		t.Fatal(err)
	}
	// Another subscription's endpoint is not this one's to remove either.
	other := own
	other.ID, other.Name, other.Server, other.Origin = "other", "Other sub", "198.51.100.51", "sub:0123456789ab"
	if err := s.store.UpsertEndpoint(other); err != nil {
		t.Fatal(err)
	}
	p.set(subprune_a)
	_, res := subprune_refresh(t, s)
	got := subprune_byName(s)
	if _, ok := got["Mine"]; !ok {
		t.Fatal("endpoint without origin was pruned")
	}
	if _, ok := got["Other sub"]; !ok {
		t.Fatal("another subscription's endpoint was pruned")
	}
	if res.Removed != 0 {
		t.Fatalf("removed %d, want 0", res.Removed)
	}
}

func TestSubPrune_OffByDefaultForExisting(t *testing.T) {
	s, p := subprune_setup(t, false) // Prune nil: a subscription imported before the setting existed
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)
	p.set(subprune_a)
	_, res := subprune_refresh(t, s)
	if got := len(s.store.Profile().Endpoints); got != 2 || res.Pruned {
		t.Fatalf("prune unset: %d endpoints, pruned=%v; want 2, additive", got, res.Pruned)
	}
}

func TestSubPrune_FiltersOnRefresh(t *testing.T) {
	s, p := subprune_setup(t, true)
	s.cfg.Subscription.Include = "de, NL"
	s.cfg.Subscription.Exclude = "/amster/"
	p.set(subprune_a, subprune_b, subprune_c)
	n, res := subprune_refresh(t, s)
	if n != 1 || res.Filtered != 2 {
		t.Fatalf("added %d filtered %d, want 1 and 2", n, res.Filtered)
	}
	if _, ok := subprune_byName(s)["DE Frankfurt"]; !ok {
		t.Fatal("included entry missing")
	}
	// A filter widened later imports the rest; one narrowed removes what it now leaves out.
	s.cfg.Subscription.Include, s.cfg.Subscription.Exclude = "", "frankfurt"
	_, res = subprune_refresh(t, s)
	names := subprune_byName(s)
	if _, ok := names["DE Frankfurt"]; ok || res.Removed != 1 || len(names) != 2 {
		t.Fatalf("after narrowing: %v, result %+v", names, res)
	}
	// A filter that no longer compiles fails the refresh before anything is fetched or removed.
	s.cfg.Subscription.Include = "/(/"
	if _, err := s.refreshSubscriptionOnce(context.Background()); err == nil {
		t.Fatal("bad regular expression accepted")
	}
}

func TestSubFilter_Matching(t *testing.T) {
	e := model.Endpoint{Name: "🇩🇪 Germany 01", Server: "de1.example.com"}
	cases := []struct {
		sub  config.Subscription
		keep bool
	}{
		{config.Subscription{}, true},
		{config.Subscription{Include: "germany"}, true},
		{config.Subscription{Include: "france, GERM"}, true},
		{config.Subscription{Include: "france"}, false},
		{config.Subscription{Exclude: "01"}, false},
		{config.Subscription{Include: "/^🇩🇪/"}, true},
		{config.Subscription{Include: "/^germany/"}, false},
		{config.Subscription{Include: "de1."}, false},
		{config.Subscription{Include: "de1.", MatchServer: true}, true},
		{config.Subscription{Exclude: "/example\\.com$/", MatchServer: true}, false},
		{config.Subscription{Include: "germany", Exclude: "germany"}, false},
	}
	for _, c := range cases {
		f, err := compileSubFilter(c.sub)
		if err != nil {
			t.Fatalf("%+v: %v", c.sub, err)
		}
		if got := f.keep(e); got != c.keep {
			t.Errorf("%+v: keep=%v, want %v", c.sub, got, c.keep)
		}
	}
	if _, err := compileSubFilter(config.Subscription{Exclude: "/[/"}); err == nil {
		t.Error("bad regexp compiled")
	}
	if _, err := compileSubFilter(config.Subscription{Include: strings.Repeat("a", maxSubFilterLen+1)}); err == nil {
		t.Error("over-long filter accepted")
	}
}

func TestSubInfoNode_Detection(t *testing.T) {
	info := []model.Endpoint{
		{Server: "0.0.0.0", Port: 443}, {Server: "203.0.113.1", Port: 1}, {Server: "203.0.113.1", Port: 0},
		{Server: "120", Port: 443}, {Server: "", Port: 443}, {Server: "127.0.0.1", Port: 443},
		{Server: "127.8.9.10", Port: 443}, {Server: "::", Port: 443}, {Server: "[::1]", Port: 443},
		{Server: "localhost", Port: 443},
	}
	for _, e := range info {
		if !subInfoNode(e) {
			t.Errorf("%s:%d not detected as an info entry", e.Server, e.Port)
		}
	}
	real := []model.Endpoint{
		{Server: "203.0.113.1", Port: 443}, {Server: "a.example.com", Port: 8443}, {Server: "2001:db8::1", Port: 443},
		{Server: "120.example.com", Port: 443},
		{Engine: model.EngineExternal},
		{Protocol: model.ProtoHysteria2, Params: map[string]any{"realm": "r1"}},
	}
	for _, e := range real {
		if subInfoNode(e) {
			t.Errorf("%+v detected as an info entry", e)
		}
	}
	if got := subInfoText("  Expire:\t2026-12-31\x00 "); got != "Expire: 2026-12-31" {
		t.Errorf("info text = %q", got)
	}
}

func TestSubPrune_InfoLinesReportedNotImported(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_info, subprune_a, subprune_exp)
	n, res := subprune_refresh(t, s)
	if n != 1 || len(s.store.Profile().Endpoints) != 1 {
		t.Fatalf("added %d (%d stored), want only the real server", n, len(s.store.Profile().Endpoints))
	}
	if res.InfoN != 2 || len(res.Info) != 2 || res.Info[0] != "Осталось: 120 ГБ" || res.Info[1] != "Expire: 2026-12-31" {
		t.Fatalf("info = %d %q", res.InfoN, res.Info)
	}
	// The panel reads the same through /api/subscription/info.
	rec := httptest.NewRecorder()
	s.handleSubInfo(rec, httptest.NewRequest(http.MethodGet, "/api/subscription/info", nil))
	var out struct {
		LastResult subRefreshResult `json:"last_result"`
		Prune      bool             `json:"prune"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.LastResult.InfoN != 2 || !out.Prune {
		t.Fatalf("info endpoint = %+v", out)
	}
}

func TestSubPreview_OriginInfoAndPruneDefault(t *testing.T) {
	s, p := subprune_setup(t, false)
	url := s.cfg.Subscription.URL
	s.cfg.Subscription.URL = "" // a first import
	p.set(subprune_a, subprune_info)
	rec := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]string{"url": url})
	s.handleSubscription(rec, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Endpoints []model.Endpoint `json:"endpoints"`
		Info      []string         `json:"info"`
		InfoN     int              `json:"info_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Endpoints) != 1 || out.Endpoints[0].Origin != subscriptionOrigin(url) || out.InfoN != 1 {
		t.Fatalf("preview = %+v", out)
	}
	if !s.cfg.Subscription.PruneOn() {
		t.Fatal("a new subscription did not get removal on")
	}
	// The same URL again with removal switched off keeps the operator's choice.
	off := false
	s.cfg.Subscription.Prune = &off
	rec = httptest.NewRecorder()
	s.handleSubscription(rec, httptest.NewRequest(http.MethodPost, "/api/subscription", bytes.NewReader(body)))
	if s.cfg.Subscription.PruneOn() {
		t.Fatal("re-import overrode an explicit off")
	}
	// The origin never names the URL itself (it carries the account token).
	if strings.Contains(subscriptionOrigin(url), "127.0.0.1") || !strings.HasPrefix(subscriptionOrigin(url), "sub:") {
		t.Fatalf("origin %q", subscriptionOrigin(url))
	}
}

func TestSubOrigin_SaveKeepsOnlyForSameContent(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a)
	subprune_refresh(t, s)
	e := s.store.Profile().Endpoints[0]
	origin := e.Origin

	// A rename (and a form that does not send the field) keeps it.
	e.Name, e.Origin = "Renamed", ""
	if code, out := s.saveEndpoint(context.Background(), e, nil, store.AnyRev); code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	if got := s.store.Profile().Endpoints[0].Origin; got != origin {
		t.Fatalf("rename: origin %q, want %q", got, origin)
	}
	// An edit of what it dials makes it the operator's.
	e.Server = "203.0.113.99"
	e.Origin = origin
	if code, out := s.saveEndpoint(context.Background(), e, nil, store.AnyRev); code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	if got := s.store.Profile().Endpoints[0].Origin; got != "" {
		t.Fatalf("edited endpoint kept origin %q", got)
	}
	// A new endpoint from the form cannot claim one.
	n := e
	n.ID, n.Server, n.Origin = "new-one", "203.0.113.98", origin
	if code, out := s.saveEndpoint(context.Background(), n, nil, store.AnyRev); code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	prof := s.store.Profile()
	if got := prof.EndpointByID("new-one"); got == nil || got.Origin != "" {
		t.Fatalf("new endpoint origin = %+v", got)
	}
}

func TestSubOptions_Handler(t *testing.T) {
	s, _ := subprune_setup(t, false)
	post := func(v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		rec := httptest.NewRecorder()
		s.handleSubOptions(rec, httptest.NewRequest(http.MethodPost, "/api/subscription/options", bytes.NewReader(b)))
		return rec
	}
	if rec := post(map[string]any{"include": "/(/"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("bad regexp: %d", rec.Code)
	}
	if s.cfg.Subscription.Include != "" {
		t.Fatal("refused filter was stored")
	}
	if rec := post(map[string]any{"include": " de ", "exclude": "ru", "match_server": true, "prune": false}); rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	sub := s.config().Subscription
	if sub.Include != "de" || sub.Exclude != "ru" || !sub.MatchServer || sub.Prune == nil || *sub.Prune {
		t.Fatalf("stored = %+v", sub)
	}
	// The panel saves a filter before any subscription without "prune": removal stays as it was, so
	// the first import of a URL still turns it on (handleSubscription: Prune nil).
	s.cfg.Subscription.Prune = nil
	if rec := post(map[string]any{"include": "nl"}); rec.Code != http.StatusOK {
		t.Fatalf("save without prune: %d %s", rec.Code, rec.Body)
	}
	if sub := s.config().Subscription; sub.Include != "nl" || sub.Prune != nil {
		t.Fatalf("filter without prune stored = %+v", sub)
	}
}

// Old files are read and written back unchanged: the new fields are all omitempty and nil/"" when
// absent.
func TestSubPrune_OldProfileAndConfigByteIdentical(t *testing.T) {
	e := model.Endpoint{ID: "a", Name: "A", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "203.0.113.1", Port: 443, Params: map[string]any{"password": "x"}, Enabled: true}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("origin")) {
		t.Fatalf("endpoint without origin marshals it: %s", b)
	}
	var sub config.Subscription
	sb, _ := json.Marshal(sub)
	if string(sb) != "{}" {
		t.Fatalf("empty subscription marshals as %s", sb)
	}

	// A profile file written before origins existed survives open + an unrelated write byte for byte.
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.json")
	old := model.Profile{Endpoints: []model.Endpoint{e}, Groups: []model.Group{}, Rules: []model.Rule{}}
	data, _ := json.MarshalIndent(old, "", "  ")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertEndpoint(st.Profile().Endpoints[0]); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, data) {
		t.Fatalf("old profile changed on write:\n%s\nwant\n%s", got, data)
	}
}
