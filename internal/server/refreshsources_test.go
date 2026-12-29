package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// "Refresh sources" asks every list that is on and has a source WayHop downloads: a name feed counts as
// an address feed does, and a rule-set the daemon holds is downloaded again though it is not due. The
// panel counted address feeds only and said that no list had a source.
func TestRefreshSourcesAsksEveryListThatHasOne(t *testing.T) {
	name, down := "a.example", false
	var mu sync.Mutex // the page asks the sources side by side
	var asked []string
	since := func() []string { // what was asked for since the last call
		mu.Lock()
		defer mu.Unlock()
		was := asked
		asked = nil
		slices.Sort(was)
		return was
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Path)
		mu.Unlock()
		switch {
		case down:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case strings.HasSuffix(r.URL.Path, ".json"):
			_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain_suffix":["` + name + `"]}]}`))
		default:
			_, _ = w.Write([]byte("names.example\n"))
		}
	}))
	defer ts.Close()
	oldRun := fastDNSRunDir
	fastDNSRunDir = t.TempDir()
	defer func() { fastDNSRunDir = oldRun }()

	s, _ := sharehandlers_server(t)
	s.allowInternalFetch = true
	s.cfg.Demo = false
	s.cfg.RoutingMode = "fast"
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	for _, rl := range []model.RoutingList{
		{ID: "geo", Name: "Geo", Enabled: true, Outbound: "direct", Source: ts.URL + "/geo.json?token=s3cret"},
		{ID: "names", Name: "Names", Enabled: true, Outbound: "direct", DomainSource: ts.URL + "/names.txt"},
		{ID: "off", Name: "Off", Outbound: "direct", Source: ts.URL + "/off.json"},
		{ID: "hand", Name: "Hand", Enabled: true, Outbound: "direct", Manual: []string{"b.example"}},
	} {
		if err := s.store.UpsertRoutingList(rl); err != nil {
			t.Fatal(err)
		}
	}
	type answer struct {
		Changed bool              `json:"changed"`
		Asked   int               `json:"asked"`
		Errors  []string          `json:"errors"`
		Failed  map[string]string `json:"failed"`
	}
	// The page's word on the rule-set, and whether its source was asked for it.
	status := func() (row string, probed bool) {
		t.Helper()
		since()
		s.forgetRoutingProbes()
		rec := httptest.NewRecorder()
		s.handleRoutingStatus(rec, httptest.NewRequest("GET", "/api/routing/status", nil))
		var rows []json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		return string(rows[0]), slices.Contains(since(), "/geo.json")
	}
	post := func(body string) (answer, []string) {
		t.Helper()
		since()
		rec := httptest.NewRecorder()
		s.handleRoutingRefresh(rec, httptest.NewRequest("POST", "/api/routing/refresh", strings.NewReader(body)))
		var a answer
		if err := json.Unmarshal(rec.Body.Bytes(), &a); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("status %d: %v: %s", rec.Code, err, rec.Body.String())
		}
		return a, since()
	}
	held := func() []string {
		s.fastDNS.mu.Lock()
		defer s.fastDNS.mu.Unlock()
		return s.fastDNS.remote["geo"].set.Domains
	}

	if row, probed := status(); !probed || !strings.Contains(row, `"ok":true`) {
		t.Fatalf("before anything was loaded: %s asked %v", row, probed)
	}
	if a, paths := post(""); a.Asked != 2 || !a.Changed || len(a.Errors) != 0 || len(a.Failed) != 0 || !slices.Equal(paths, []string{"/geo.json", "/names.txt"}) {
		t.Fatalf("first refresh: %+v asked %v", a, paths)
	}
	if row, probed := status(); probed || !strings.Contains(row, `"ok":true`) {
		t.Fatalf("a rule-set that came: %s asked %v", row, probed)
	}
	before := held()
	name = "c.example"
	if a, _ := post(""); a.Asked != 2 || !a.Changed || len(held()) == 0 || slices.Equal(held(), before) {
		t.Fatalf("a rule-set that is not due was not downloaded again: %+v held %v", a, held())
	}
	if a, _ := post(""); a.Asked != 2 || a.Changed {
		t.Fatalf("nothing changed: %+v", a)
	}
	if a, paths := post(`{"id":"geo"}`); a.Asked != 1 || !slices.Equal(paths, []string{"/geo.json"}) {
		t.Fatalf("one list: %+v asked %v", a, paths)
	}

	down = true
	a, _ := post("")
	if a.Asked != 2 || a.Changed || len(a.Errors) != 2 || strings.Contains(strings.Join(a.Errors, " "), "s3cret") || len(held()) == 0 {
		t.Fatalf("a source that is down: %+v held %v", a, held())
	}
	if len(a.Failed) != 2 || !strings.Contains(a.Failed["geo"], "503") || !strings.Contains(a.Failed["names"], "503") || strings.Contains(a.Failed["geo"]+a.Failed["names"], "refresh ") ||
		strings.Contains(a.Failed["geo"], "s3cret") {
		t.Fatalf("which lists failed: %v", a.Failed)
	}
	// Its source answers again, the download did fail: the page says so until the next one comes.
	down = false
	if row, probed := status(); probed || !strings.Contains(row, "503") || !strings.Contains(row, `"kept":true`) || strings.Contains(row, "s3cret") {
		t.Fatalf("a download that failed: %s asked %v", row, probed)
	}
	down = true
	if err := s.UpdateTelegram(func(tg *config.Telegram) error {
		tg.Token, tg.Chats = tgTestToken, []config.TelegramChat{{ID: chatOwner, Role: config.TelegramOwner}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	bot, err := tgBackend{s: s}.RefreshLists(context.Background(), ownerActor)
	if err != nil || bot.Lists != 2 || bot.Changed != 0 || bot.Unreached != 0 || len(bot.Failed) != 2 {
		t.Fatalf("the bot: %+v %v", bot, err)
	}
	for _, f := range bot.Failed {
		if f.List == "Geo" && f.Empty || strings.Contains(f.Err, "s3cret") || strings.Contains(f.Err, "refresh ") {
			t.Fatalf("the bot on a rule-set that is held: %+v", f)
		}
	}

	// Cut short, the refresh has learnt nothing about the source.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, r := range s.refreshRemoteLists(ctx, "") {
		if !errors.Is(r.err, errFeedNotTried) {
			t.Fatalf("cut short: %v", r.err)
		}
	}
	p := s.store.Profile()
	rl := *p.RoutingListByID("geo")
	if _, err := s.fetchClaimedRemote(ctx, rl, s.fastDNS.remote["geo"].tried); !errors.Is(err, errFeedNotTried) {
		t.Fatalf("cut short while downloading: %v", err)
	}

	// Where the proxy core downloads the rule-sets, WayHop has none to ask for.
	down, s.cfg.RoutingMode = false, "tun"
	if a, paths := post(""); a.Asked != 1 || !slices.Equal(paths, []string{"/names.txt"}) || s.fetchesRemote(rl) {
		t.Fatalf("with a core: %+v asked %v", a, paths)
	}
}

// A rule-set whose source fails: with no copy held it is asked for every minute, with one further and
// further apart, an hour at most, and the log says each reason once. It was every minute for ever.
func TestAFailedRuleSetIsAskedForLessOften(t *testing.T) {
	asked, back := 0, false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		if !back {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"version":3,"rules":[{"domain_suffix":["a.example"]}]}`))
	}))
	defer ts.Close()
	s, _ := sharehandlers_server(t)
	s.allowInternalFetch = true
	s.cfg.Demo = false
	s.cfg.RoutingMode = "fast"
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	rl := model.RoutingList{ID: "geo", Name: "Geo", Enabled: true, Outbound: "direct", Source: ts.URL + "/geo.json"}
	if err := s.store.UpsertRoutingList(rl); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	start := time.Now()
	minutes := func(from, to int) (at []int) {
		for m := from; m < to; m++ {
			n := asked
			s.fastRemoteRefresh(context.Background(), start.Add(time.Duration(m)*time.Minute))
			if asked > n {
				at = append(at, m)
			}
		}
		return at
	}
	if at := minutes(0, 5); !slices.Equal(at, []int{0, 1, 2, 3, 4}) {
		t.Fatalf("with nothing held it was asked for at %v", at)
	}
	if n := strings.Count(said.String(), "status 404"); n != 1 {
		t.Fatalf("the log said it %d times:\n%s", n, said.String())
	}
	// Loaded a day and five minutes ago, and due.
	s.fastDNS.remote["geo"] = fastRemoteEntry{set: pbr.RemoteSet{Source: rl.Source}, fetched: start.Add(-24 * time.Hour)}
	if at := minutes(5, 300); !slices.Equal(at, []int{5, 6, 8, 12, 20, 36, 68, 128, 188, 248}) {
		t.Fatalf("with a copy held it was asked for at %v", at)
	}
	// A copy dated years ahead (the clock was wrong when it was kept) is not new until then, one a few
	// hours ahead is: a router without a clock chip starts a little behind. Before the time is known
	// neither is asked for.
	unset := time.Date(1970, 1, 1, 0, 5, 0, 0, time.UTC)
	for _, tc := range []struct {
		now   time.Time
		ahead time.Duration
		want  bool
	}{{start, 5 * 365 * 24 * time.Hour, true}, {start, 6 * time.Hour, false}, {unset, 57 * 365 * 24 * time.Hour, false}} {
		kept := s.fastDNS.remote["geo"]
		s.fastDNS.remote["geo"] = fastRemoteEntry{set: pbr.RemoteSet{Source: rl.Source}, fetched: tc.now.Add(tc.ahead).Round(0)}
		n := asked
		s.fastRemoteRefresh(context.Background(), tc.now)
		if got := asked > n; got != tc.want {
			t.Errorf("at %v a copy %v ahead: asked for %v, want %v", tc.now, tc.ahead, got, tc.want)
		}
		s.fastDNS.remote["geo"] = kept
	}
	// It came: nothing is asked for until it is due again, and the failures are forgotten.
	back = true
	if at := minutes(300, 600); !slices.Equal(at, []int{308}) || s.fastDNS.remote["geo"].err != "" || s.fastDNS.remote["geo"].fails != 0 {
		t.Fatalf("back again: asked for at %v, %+v", at, s.fastDNS.remote["geo"])
	}
	// "Refresh sources" failed long before the list was due: the page says it is asked for again by itself.
	back = false
	now := start.Add(600 * time.Minute)
	if !s.claimRemote(rl, now, true) {
		t.Fatal("not asked for by hand")
	}
	if _, err := s.fetchClaimedRemote(context.Background(), rl, now); err == nil {
		t.Fatal("a source that is gone came")
	}
	back = true
	if at := minutes(600, 700); !slices.Equal(at, []int{601}) {
		t.Fatalf("after a refresh by hand that failed: asked for at %v", at)
	}
}

// Nobody chose how this rule-set is downloaded and its source does not open directly: it comes through
// the list's own exit, as a list with a feed does.
func TestARuleSetComesThroughItsOwnExit(t *testing.T) {
	list := model.RoutingList{ID: "rs", Name: "rs", Enabled: true, Outbound: "nl", Source: "http://feed.example/set.json", Format: "source"}
	l := newFeedCoreLab(t, proxyProfile(list), map[string]http.HandlerFunc{
		"nl": feedText(`{"version":1,"rules":[{"domain_suffix":["yt.example"]}]}`)})
	set, err := l.fetchRemoteSet(context.Background(), list)
	if err != nil || !slices.Contains(set.Domains, "yt.example") || len(l.started) != 1 || l.started[0].tag() != "nl" {
		t.Fatalf("names %v, %v, %d helpers", set.Domains, err, len(l.started))
	}
	list.DownloadVia = model.OutboundDirect
	if _, err := l.fetchRemoteSet(context.Background(), list); err == nil {
		t.Fatal("a list told to download directly went through its exit")
	}
}
