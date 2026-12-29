package server

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/core"
	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// fakeFeedCore stands in for the helper sing-box: a real HTTP proxy on the port, user and password of
// the config it was given, whose far end is a table.
type fakeFeedCore struct {
	conf   map[string]any
	far    http.HandlerFunc // nil: the connection does not open
	srv    *http.Server
	asked  []string // hosts
	mu     sync.Mutex
	log    []string
	closed atomic.Bool
}

func (f *fakeFeedCore) Alive() bool { return !f.closed.Load() }
func (f *fakeFeedCore) Stop() {
	if !f.closed.Swap(true) {
		f.srv.Close()
	}
}
func (f *fakeFeedCore) TakeLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	l := f.log
	f.log = nil
	return l
}

func (f *fakeFeedCore) hosts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.asked)
}

func (f *fakeFeedCore) tag() string {
	return f.conf["route"].(map[string]any)["final"].(string)
}

// feedCoreLab is a server whose list "yt" goes through a VLESS connection, with every started fake.
type feedCoreLab struct {
	*Server
	mu      sync.Mutex
	started []*fakeFeedCore
}

// newFeedCoreLab: far[tag] is what the far end of a connection answers. A tag without an entry is a
// connection that does not open.
func newFeedCoreLab(t *testing.T, p model.Profile, far map[string]http.HandlerFunc) *feedCoreLab {
	t.Helper()
	lookup := tunnelLookup
	tunnelLookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("198.51.100.7")}, nil
	}
	t.Cleanup(func() { tunnelLookup = lookup })
	l := &feedCoreLab{Server: bindTestServer(t, p, "")}
	l.feedCore.mem = func() (int64, bool) { return 512 << 20, true }
	l.feedCore.start = func(_ string, conf []byte) (feedCoreProc, error) {
		f := &fakeFeedCore{}
		if err := json.Unmarshal(conf, &f.conf); err != nil {
			return nil, err
		}
		f.far = far[f.tag()]
		in := f.conf["inbounds"].([]any)[0].(map[string]any)
		user := in["users"].([]any)[0].(map[string]any)
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user["username"].(string)+":"+user["password"].(string)))
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%.0f", in["listen_port"]))
		if err != nil { // the core starts, says so and ends
			f.log = []string{fmt.Sprintf("FATAL[0000] start service: start inbound/http[in]: listen tcp4 127.0.0.1:%.0f: bind: address already in use", in["listen_port"])}
			f.closed.Store(true)
			return f, nil
		}
		f.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") != auth {
				w.WriteHeader(http.StatusProxyAuthRequired)
				return
			}
			f.mu.Lock()
			f.asked = append(f.asked, r.URL.Host)
			if f.far == nil {
				f.log = append(f.log, "ERROR[0003] [244512240 5.0s] connection: open connection to "+r.URL.Host+
					":80 using outbound/vless["+f.tag()+"]: dial tcp 198.51.100.7:443: i/o timeout")
			}
			f.mu.Unlock()
			if f.far == nil {
				panic(http.ErrAbortHandler)
			}
			f.far(w, r)
		})}
		go func() { _ = f.srv.Serve(ln) }()
		l.mu.Lock()
		l.started = append(l.started, f)
		l.mu.Unlock()
		return f, nil
	}
	t.Cleanup(func() {
		_ = l.feedCore.take(context.Background())
		l.feedCore.close()
		<-l.feedCore.turn
	})
	return l
}

func feedText(text string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(text)) }
}

// Names under .example have no address anywhere, which is what a source blocked by the provider's DNS
// looks like.
func youTubeList(outbound string) model.RoutingList {
	return model.RoutingList{ID: "yt", Name: "YouTube", Enabled: true, Outbound: outbound, DomainSource: "http://feed.example/youtube.lst"}
}

func proxyProfile(lists ...model.RoutingList) model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{proxied("nl"), proxied("de"), adopted("wg", "nwg7", true)},
		Groups: []model.Group{
			{ID: "main", Name: "Main", Type: model.GroupFallback, Members: []string{"nl", "direct", "de"}},
			{ID: "wan", Name: "WAN", Type: model.GroupFallback, Members: []string{"direct"}},
		},
		RoutingLists: lists,
	}
}

// The defect: the first Apply waits for a feed the provider blocks, and the connection that could
// fetch it waits for that Apply.
func TestABlockedFeedComesThroughTheListsOwnConnection(t *testing.T) {
	second := model.RoutingList{ID: "ips", Enabled: true, Outbound: "nl", CIDRSource: "http://feed.example/ips.txt"}
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl"), second), map[string]http.HandlerFunc{
		"nl": func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "ips.txt") {
				feedText("203.0.113.0/24\n")(w, r)
				return
			}
			feedText("youtube.com\nyt.example\n")(w, r)
		}})
	changed, errs := l.refreshAll(context.Background())
	if !changed || len(errs) != 0 {
		t.Fatalf("changed %v errors %v", changed, errs)
	}
	p := l.store.Profile()
	if got := p.RoutingListByID("yt").DomainCache; !slices.Equal(got, []string{"youtube.com", "yt.example"}) {
		t.Errorf("domains %v", got)
	}
	if got := p.RoutingListByID("ips").CIDRCache; !slices.Equal(got, []string{"203.0.113.0/24"}) {
		t.Errorf("networks %v", got)
	}
	if len(l.started) != 1 {
		t.Fatalf("%d helpers for one pass, want one shared", len(l.started))
	}
	if st := l.feedState("yt"); st.Through != "nl" || st.ViaWAN {
		t.Errorf("recorded through %q, over the provider %v", st.Through, st.ViaWAN)
	}
	rec := httptest.NewRecorder()
	l.handleRoutingFeeds(rec, httptest.NewRequest(http.MethodGet, "/api/routing/feeds", nil))
	if !strings.Contains(rec.Body.String(), `"through":"nl"`) {
		t.Errorf("the page is not told: %s", rec.Body)
	}
	if got := l.started[0].hosts(); !slices.Equal(got, []string{"feed.example", "feed.example"}) {
		t.Errorf("asked %v: the far end has to get the name", got)
	}
}

func TestTheHourlyRefreshHasTheSecondWayToo(t *testing.T) {
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{"nl": feedText("youtube.com\n")})
	l.cidrRefreshTick(context.Background(), map[string]time.Time{}, time.Now())
	p := l.store.Profile()
	if got := p.RoutingListByID("yt").DomainCache; len(got) != 1 {
		t.Fatalf("domains %v, failures %v", got, l.feedFailuresNow())
	}
	if st := l.feedState("yt"); st.Through != "nl" {
		t.Errorf("recorded through %q", st.Through)
	}
}

// Whoever chose a way keeps it, and a list with no connection has no second one.
func TestNoSecondWayWhereNoneWasLeftToWayHop(t *testing.T) {
	far := map[string]http.HandlerFunc{"nl": feedText("youtube.com\n"), "de": feedText("youtube.com\n")}
	for name, tc := range map[string]struct {
		list    model.RoutingList
		profile string // RuleSetDetour
		demo    bool
	}{
		"direct chosen":           {list: func() model.RoutingList { r := youTubeList("nl"); r.DownloadVia = "direct"; return r }()},
		"chosen for every list":   {list: youTubeList("nl"), profile: "direct"},
		"the list goes direct":    {list: youTubeList("direct")},
		"the list is blocked":     {list: youTubeList("block")},
		"a group of the provider": {list: youTubeList("wan")},
		"the demo":                {list: youTubeList("nl"), demo: true},
		"a name of the home":      {list: func() model.RoutingList { r := youTubeList("nl"); r.DomainSource = "http://nas.lan/l"; return r }()},
		"an address of the home":  {list: func() model.RoutingList { r := youTubeList("nl"); r.DomainSource = "http://127.0.0.1:1/l"; return r }()},
	} {
		t.Run(name, func(t *testing.T) {
			l := newFeedCoreLab(t, proxyProfile(tc.list), far)
			l.cfg.RuleSetDetour, l.cfg.Demo = tc.profile, tc.demo
			_, _, err := l.fetchDomainsOne(context.Background(), tc.list)
			if err == nil || len(failedBothWays(err)) != 0 || len(l.started) != 0 {
				t.Fatalf("err %v, %d helpers started", err, len(l.started))
			}
		})
	}
}

// A proxy chosen for the download carries it: before, the feed left over the provider, who read the source's
// name, although the list was set to go through a connection.
func TestTheChosenProxyCarriesTheDownload(t *testing.T) {
	group := func(id string, members ...string) model.Group {
		return model.Group{ID: id, Name: id, Type: model.GroupFallback, Members: members}
	}
	works := map[string]http.HandlerFunc{"de": feedText("youtube.com\n")}
	for name, tc := range map[string]struct {
		via     string
		profile bool // chosen for every list
		far     map[string]http.HandlerFunc
		asked   []string
		down    bool // the list waits for its path
		wan     bool // the provider was asked
	}{
		"a proxy":                         {via: "de", far: works, asked: []string{"de"}},
		"a proxy for every list":          {via: "de", profile: true, far: works, asked: []string{"de"}},
		"a proxy that is down":            {via: "nl", far: works, asked: []string{"nl"}, down: true},
		"a group, its first one down":     {via: "both", far: works, asked: []string{"nl", "de"}},
		"a group that is down":            {via: "both", asked: []string{"nl", "de"}, down: true},
		"a group ending in the provider":  {via: "then-wan", asked: []string{"nl"}, wan: true},
		"a group that starts with direct": {via: "wan-first", far: works, wan: true},
		"a group whose tunnel is down":    {via: "mixed", far: works, asked: []string{"de"}},
		"a mixed group that is down":      {via: "mixed", asked: []string{"de"}, down: true},
	} {
		t.Run(name, func(t *testing.T) {
			list := youTubeList("direct")
			p := proxyProfile(list)
			p.Groups = append(p.Groups, group("both", "nl", "de"), group("then-wan", "nl", "direct"), group("wan-first", "direct", "de"), group("mixed", "wg", "de"))
			l := newFeedCoreLab(t, p, tc.far)
			if tc.profile {
				l.cfg.RuleSetDetour = tc.via
			} else {
				list.DownloadVia = tc.via
			}
			var path feedDialNote
			_, _, err := l.fetchDomainsOne(withFeedDialNote(context.Background(), &path), list)
			if errors.Is(err, errFeedPathDown) != tc.down || (err == nil) == (tc.down || tc.wan) {
				t.Errorf("err %v", err)
			}
			var asked []string
			for _, f := range l.started {
				asked = append(asked, f.tag())
			}
			if !slices.Equal(asked, tc.asked) {
				t.Errorf("asked through %v, want %v", asked, tc.asked)
			}
			// Names under .example resolve nowhere, so the provider's way shows as a lookup that failed.
			if wan := err != nil && !errors.Is(err, errFeedPathDown); wan != tc.wan {
				t.Errorf("over the provider: %v, err %v", wan, err)
			}
			if err == nil && l.feedFetchedOverWAN(&path, list) {
				t.Error("noted as downloaded over the provider")
			}
			if note := feedPathNote(l.Server, list); note != "" {
				t.Errorf("the page says %q", note)
			}
		})
	}
}

// The other downloads of a list take the same way: the rule-set WayHop reads itself, and the page's check
// of the source.
func TestTheChosenProxyCarriesARuleSetToo(t *testing.T) {
	for _, via := range []string{"de", "mixed"} { // mixed: a tunnel that is down, then the proxy
		t.Run(via, func(t *testing.T) { theChosenProxyCarriesARuleSet(t, via) })
	}
}

func theChosenProxyCarriesARuleSet(t *testing.T, via string) {
	list := model.RoutingList{ID: "rs", Name: "rs", Enabled: true, Outbound: "nl", DownloadVia: via,
		Source: "http://feed.example/set.json", Format: "source"}
	p := proxyProfile(list)
	p.Groups = append(p.Groups, model.Group{ID: "mixed", Name: "Mixed", Type: model.GroupFallback, Members: []string{"wg", "de"}})
	l := newFeedCoreLab(t, p, map[string]http.HandlerFunc{
		"de": feedText(`{"version":1,"rules":[{"domain_suffix":["yt.example"]}]}`)})
	set, err := l.fetchRemoteSet(context.Background(), list)
	if err != nil || !slices.Contains(set.Domains, "yt.example") {
		t.Fatalf("names %v, %v", set.Domains, err)
	}
	if everyone, err := l.fetchListShape(context.Background(), list); err != nil || everyone {
		t.Fatalf("shape %v, %v", everyone, err)
	}
	rec := httptest.NewRecorder()
	l.handleRoutingStatus(rec, httptest.NewRequest(http.MethodGet, "/api/routing/status", nil))
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Errorf("the page says %s", rec.Body)
	}
	if len(l.started) != 1 || l.started[0].tag() != "de" || len(l.started[0].hosts()) != 3 {
		t.Errorf("%d helpers", len(l.started))
	}
}

// The helper's port is picked before the helper starts, so another program can take it in between.
func TestAHelperWhosePortWasTakenStartsOnAnother(t *testing.T) {
	list := youTubeList("nl")
	list.DownloadVia = "de"
	l := newFeedCoreLab(t, proxyProfile(list), map[string]http.HandlerFunc{"de": feedText("youtube.com\n")})
	start, ports := l.feedCore.start, []string{}
	l.feedCore.start = func(bin string, conf []byte) (feedCoreProc, error) {
		var c struct {
			Inbounds []struct {
				Port int `json:"listen_port"`
			} `json:"inbounds"`
		}
		if err := json.Unmarshal(conf, &c); err != nil {
			return nil, err
		}
		ports = append(ports, fmt.Sprintf("127.0.0.1:%d", c.Inbounds[0].Port))
		if len(ports) == 1 {
			other, err := net.Listen("tcp4", ports[0])
			if err != nil {
				return nil, err
			}
			defer other.Close()
		}
		return start(bin, conf)
	}
	if _, _, err := l.fetchDomainsOne(context.Background(), list); err != nil || len(ports) != 2 || len(l.started) != 1 {
		t.Errorf("err %v, asked for %v, %d helpers", err, ports, len(l.started))
	}
}

// Without a core to lend the proxy the download goes as it always did, and the page says so.
func TestAProxyNoCoreCanLend(t *testing.T) {
	list := youTubeList("nl")
	list.DownloadVia = "de"
	l := newFeedCoreLab(t, proxyProfile(list), nil)
	l.feedCore.start = nil
	l.cfg.SingBox.Bin = filepath.Join(t.TempDir(), "sing-box")
	if note := feedPathNote(l.Server, list); !strings.Contains(note, "over your provider") {
		t.Errorf("the page says %q", note)
	}
	if _, _, err := l.fetchDomainsOne(context.Background(), list); err == nil || errors.Is(err, errFeedPathDown) || !l.feedLeftOverWAN(list) {
		t.Errorf("err %v", err)
	}
}

// A group's members are asked in order, its direct member is the way that already failed, and a dead
// member is not waited for once more by the next list.
func TestAGroupsMembersAreAskedInOrder(t *testing.T) {
	other := youTubeList("main")
	other.ID, other.DomainSource = "other", "http://feed.example/other.lst"
	l := newFeedCoreLab(t, proxyProfile(youTubeList("main"), other), map[string]http.HandlerFunc{"de": feedText("youtube.com\n")})
	if changed, errs := l.refreshAll(context.Background()); !changed || len(errs) != 0 {
		t.Fatalf("changed %v errors %v", changed, errs)
	}
	var tags []string
	for _, f := range l.started {
		tags = append(tags, f.tag())
	}
	if !slices.Equal(tags, []string{"nl", "de"}) {
		t.Errorf("helpers %v, want nl once and then de", tags)
	}
	if !l.started[0].closed.Load() {
		t.Error("the first helper still runs beside the second")
	}
	if st := l.feedState("other"); st.Through != "de" {
		t.Errorf("recorded through %q", st.Through)
	}
}

func TestBothWaysFailed(t *testing.T) {
	list := youTubeList("nl")
	l := newFeedCoreLab(t, proxyProfile(list), nil)
	before := unfetchedFeedFindings(&model.Profile{RoutingLists: []model.RoutingList{list}}, l.feedOpensNoWay)
	_, errs := l.refreshAll(context.Background())
	if len(errs) != 1 {
		t.Fatalf("errors %v", errs)
	}
	text := l.feedFailuresNow()["yt"].err
	if !strings.HasSuffix(text, `; through "nl": dial tcp: i/o timeout`) || strings.Contains(text, "198.51.100.7") {
		t.Errorf("the reason reads %q", text)
	}
	after := unfetchedFeedFindings(&model.Profile{RoutingLists: []model.RoutingList{list}}, l.feedOpensNoWay)
	if len(before) != 1 || len(after) != 1 || before[0].Remedy == after[0].Remedy {
		t.Fatalf("the review says %+v before and %+v after", before, after)
	}
	if f := after[0]; f.ID != "list.domain_unfetched" || f.Blocks != platform.BlocksApply || !strings.Contains(f.Remedy, "Switch the list off") {
		t.Errorf("finding %+v", f)
	}
	if v := foldFindings(append(before, after...), func(string) bool { return false }); len(v) != 2 {
		t.Errorf("two causes under one sentence: %+v", v)
	}
	// A list with two sources that both open no way says it once.
	two := list
	two.CIDRSource = "http://feed.example/youtube.cidr"
	if got := unfetchedFeedFindings(&model.Profile{RoutingLists: []model.RoutingList{two}}, func(*model.RoutingList, string) bool { return true }); len(got) != 1 {
		t.Errorf("one list, the same words %d times", len(got))
	}
	// Given another source, the list has not been asked yet.
	list.DomainSource = "http://other.example/l"
	if l.feedOpensNoWay(&list, list.DomainSource) {
		t.Error("the old source's failure is told of the new one")
	}
}

// What the source itself says at the far end is the answer, not a failure of the way.
func TestTheSourcesOwnAnswerThroughTheConnection(t *testing.T) {
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{
		"nl": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }})
	_, _, err := l.fetchDomainsOne(context.Background(), youTubeList("nl"))
	if err == nil || !strings.Contains(err.Error(), "404") || len(failedBothWays(err)) != 0 {
		t.Fatalf("err %v", err)
	}
}

// A refusal is about one address on the host: the next list on it is still asked for.
func TestARefusedFeedDoesNotStopTheNextOne(t *testing.T) {
	other := youTubeList("nl")
	other.ID, other.DomainSource = "other", "http://feed.example/other.lst"
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl"), other), map[string]http.HandlerFunc{
		"nl": func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "youtube.lst") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			feedText("other.example\n")(w, r)
		}})
	if changed, errs := l.refreshAll(context.Background()); !changed || len(errs) != 1 || len(failedBothWays(errs[0])) != 1 {
		t.Fatalf("changed %v errors %v", changed, errs)
	}
	if l.feedState("other").Through != "nl" {
		t.Error("the second list was not asked for")
	}
}

func TestTheHelperNeedsFreeMemory(t *testing.T) {
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{"nl": feedText("youtube.com\n")})
	l.feedCore.mem = func() (int64, bool) { return 40 << 20, true }
	_, _, err := l.fetchDomainsOne(context.Background(), youTubeList("nl"))
	if len(failedBothWays(err)) != 1 || !strings.Contains(err.Error(), "40 MB free, 64 MB needed") || len(l.started) != 0 {
		t.Fatalf("err %v, %d started", err, len(l.started))
	}
}

func TestAConnectionWhoseInterfaceIsDown(t *testing.T) {
	up := feedLinkUp
	feedLinkUp = func(string) bool { return false }
	t.Cleanup(func() { feedLinkUp = up })
	l := newFeedCoreLab(t, proxyProfile(youTubeList("wg")), nil)
	_, _, err := l.fetchDomainsOne(context.Background(), youTubeList("wg"))
	if len(failedBothWays(err)) != 1 || !strings.Contains(err.Error(), "its interface is not up") || len(l.started) != 0 {
		t.Fatalf("err %v", err)
	}
}

func TestTheHelperStopsWhenIdleAndWhenCalledOff(t *testing.T) {
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{"nl": feedText("youtube.com\n")})
	l.feedCore.idleAfter = time.Hour
	fetch := func() {
		t.Helper()
		if _, _, err := l.fetchDomainsOne(context.Background(), youTubeList("nl")); err != nil {
			t.Fatal(err)
		}
	}
	fetch()
	if !l.started[0].Alive() {
		t.Error("closed before the next feed could use it")
	}
	l.feedCore.idleAfter = 50 * time.Millisecond
	if fetch(); len(l.started) != 1 {
		t.Fatalf("%d started for two feeds in a row", len(l.started))
	}
	for end := time.Now().Add(5 * time.Second); l.started[0].Alive(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still running long after the last feed")
		}
	}

	l.feedCore.idleAfter = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	e := proxied("nl")
	err := l.fetchThroughCore(ctx, &e, func(context.Context, *http.Client) error { cancel(); return context.Canceled })
	if !errors.Is(err, context.Canceled) || len(l.started) != 2 || l.started[1].Alive() {
		t.Fatalf("err %v, %d started", err, len(l.started))
	}
}

// The far end resolves the name, so nothing on this side sees the address: what a URL or a redirect
// says by itself is refused before it is asked for.
func TestTheFarEndIsNotAskedForInternalHosts(t *testing.T) {
	for host, ok := range map[string]bool{
		"feed.example": true, "raw.example.com.": true, "203.0.113.9": true, "2001:db8::1": true, "feed.0x.example": true,
		"127.0.0.1": false, "10.0.0.8": false, "192.168.77.1": false, "169.254.169.254": false, "100.64.0.1": false,
		"::1": false, "fe80::1%eth0": false, "fd00::1": false, "::ffff:127.0.0.1": false, "127.0.0.1.": false,
		"127.1": false, "2130706433": false, "0x7f000001": false, "0x7f.1": false, "localhost": false, "a.localhost": false,
		"nas.lan": false, "router": false, "": false,
	} {
		if err := refuseFarHost(host); (err == nil) != ok || err != nil && !errors.Is(err, errFarHost) {
			t.Errorf("%q: %v", host, err)
		}
	}
	for _, target := range []string{"http://127.0.0.1:8088/api", "http://192.168.77.1/", "http://nas.lan/", "http://2130706433/"} {
		l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{
			"nl": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }})
		_, _, err := l.fetchDomainsOne(context.Background(), youTubeList("nl"))
		if err == nil || !strings.Contains(err.Error(), "refusing to fetch from internal address") {
			t.Errorf("a redirect to %s: %v", target, err)
		}
		if got := l.started[0].hosts(); !slices.Equal(got, []string{"feed.example"}) {
			t.Errorf("a redirect to %s was followed: %v", target, got)
		}
	}
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{
		"nl": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path+"x", http.StatusFound) }})
	if _, _, err := l.fetchDomainsOne(context.Background(), youTubeList("nl")); err == nil || len(l.started[0].hosts()) != 5 {
		t.Errorf("redirects without end: %v, asked %d times", err, len(l.started[0].hosts()))
	}
}

// The helper knows the names of the connection's servers and can ask nobody about any other.
func TestTheHelpersConfig(t *testing.T) {
	names := map[string][]netip.Addr{"de.example.com": {netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("198.51.100.7")}}
	render := func(e model.Endpoint) string {
		t.Helper()
		exit, err := feedCoreExit(&e, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(feedCoreConfig(exit, 12345, "u", "p", names))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	vless := render(proxied("nl"))
	for _, want := range []string{`"servers":[{"predefined":{"de.example.com":["198.51.100.7","2001:db8::7"]},"tag":"servers","type":"hosts"}]`,
		`"final":"nl"`, `"listen":"127.0.0.1"`, `"password":"p"`} {
		if !strings.Contains(vless, want) {
			t.Errorf("no %s in %s", want, vless)
		}
	}
	for _, never := range []string{`"local"`, `"tun"`, `"cache_file"`, `"clash_api"`} {
		if strings.Contains(vless, never) {
			t.Errorf("%s in %s", never, vless)
		}
	}
	ech := proxied("nl")
	ech.TLS = &model.TLS{Enabled: true, SNI: "de.example.com", ECH: &model.ECH{Enabled: true}}
	if got := render(ech); !strings.Contains(got, `{"query_type":["HTTPS"],"server":"router"}`) {
		t.Errorf("nobody to ask for the ECH record: %s", got)
	}
	for _, e := range []model.Endpoint{adopted("wg", "nwg7", true), {ID: "o", Engine: model.EngineSingBox, Protocol: model.ProtoOpenVPN},
		{ID: "x", Engine: model.EngineXray, Protocol: model.ProtoVLESS}} {
		var unusable *feedExitError
		if _, err := feedCoreExit(&e, ""); !errors.As(err, &unusable) {
			t.Errorf("%s/%s: %v", e.Engine, e.Protocol, err)
		}
	}
}

// TestFeedCoreSingBoxRuntime runs the whole way with a real core on loopback: a feed that only a VPN
// server can reach, whose name nobody here knows.
func TestFeedCoreSingBoxRuntime(t *testing.T) {
	bin := os.Getenv("WR_SINGBOX")
	if bin == "" {
		t.Skip("WR_SINGBOX not set")
	}
	feed := httptest.NewServer(feedText("youtube.com\nyt.example\n"))
	defer feed.Close()
	_, feedPort, _ := net.SplitHostPort(feed.Listener.Addr().String())
	vlessPort, err := freeLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	vless := proxied("nl")
	vless.Server, vless.Port = "vpn.example", vlessPort
	conf := fmt.Sprintf(`{"log":{"level":"error"},
		"dns":{"servers":[{"type":"hosts","tag":"h","predefined":{"feed.example":["127.0.0.1"]}}]},
		"inbounds":[{"type":"vless","listen":"127.0.0.1","listen_port":%d,"users":[{"uuid":%q}]}],
		"outbounds":[{"type":"direct","tag":"d"}],
		"route":{"final":"d","default_domain_resolver":{"server":"h"}}}`, vlessPort, vless.Params["uuid"])
	file := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	server := runCore(t, bin, file)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", vlessPort)); err == nil {
			c.Close()
			break
		}
		if time.Now().After(end) {
			t.Fatal("the VPN server did not start")
		}
	}

	list := youTubeList("nl")
	list.DomainSource = "http://feed.example:" + feedPort + "/youtube.lst"
	p := proxyProfile(list)
	p.Endpoints[0] = vless
	lookup := tunnelLookup
	defer func() { tunnelLookup = lookup }()
	tunnelLookup = func(_ context.Context, name string) ([]netip.Addr, error) {
		if name != "vpn.example" {
			t.Errorf("%s was looked up here", name)
		}
		return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil // loopback would read as a blocklist's answer
	}
	s := bindTestServer(t, p, "")
	s.cfg.SingBox.Bin = bin
	s.feedCore.mem = func() (int64, bool) { return 512 << 20, true }
	dir := t.TempDir()
	var helper *core.SideCore
	s.feedCore.start = func(bin string, config []byte) (feedCoreProc, error) {
		config = []byte(strings.Replace(string(config), "198.51.100.7", "127.0.0.1", 1))
		var err error
		helper, err = core.StartSideCore(bin, dir, config)
		return helper, err
	}
	if changed, errs := s.refreshAll(context.Background()); !changed || len(errs) != 0 {
		t.Fatalf("changed %v errors %v", changed, errs)
	}
	now := s.store.Profile()
	if got := now.RoutingListByID("yt").DomainCache; !slices.Equal(got, []string{"youtube.com", "yt.example"}) {
		t.Errorf("domains %v", got)
	}
	if runtime.GOOS == "linux" {
		if !processRunning(core.SideCoreName) {
			t.Error("the helper runs under another name")
		}
	}

	// The server is gone: the reason says so, without its address.
	_ = server.Process.Kill()
	time.Sleep(200 * time.Millisecond)
	for _, scheme := range []string{"http", "https"} { // the proxy fails the two in different ways
		dead := list
		dead.DomainSource = scheme + strings.TrimPrefix(list.DomainSource, "http")
		if _, _, err := s.fetchDomainsOne(context.Background(), dead); err == nil || !strings.HasSuffix(err.Error(), `through "nl": dial tcp: connect: connection refused`) {
			t.Errorf("%s: %v", scheme, err)
		}
	}

	_ = s.feedCore.take(context.Background())
	s.feedCore.close()
	<-s.feedCore.turn
	if helper.Alive() {
		t.Error("the helper outlived its close")
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	t.Run("wireguard", func(t *testing.T) { feedCoreWireGuard(t, bin, list, feedPort) })

	// A config the core refuses names its reason.
	bad, err := core.StartSideCore(bin, "", []byte(`{"outbounds":[{"type":"nothing"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer bad.Stop()
	if why := feedCoreUp(context.Background(), bad, 1); !strings.Contains(why, "nothing") {
		t.Errorf("refused with %q", why)
	}
}

func runCore(t *testing.T, bin, file string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(bin, "run", "-c", file)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

// feedCoreWireGuard: before the first Apply a WireGuard connection has no interface either. It carries
// packets, so the feed's name is asked inside the tunnel, and an internal answer is refused.
func feedCoreWireGuard(t *testing.T, bin string, list model.RoutingList, feedPort string) {
	if routes, _ := os.ReadFile("/proc/net/route"); !strings.Contains(string(routes), "\t00000000\t") {
		t.Log("not run: without a default route a 1.14 core holds its WireGuard down")
		return
	}
	key := func() (private, public string) {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	serverKey, serverPub := key()
	clientKey, clientPub := key()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	conf := fmt.Sprintf(`{"log":{"level":"error"},
		"dns":{"servers":[{"type":"hosts","tag":"h","predefined":{"feed.example":["203.0.113.80"],"trap.example":["127.0.0.1"]}}]},
		"endpoints":[{"type":"wireguard","tag":"wg","address":["192.0.2.1/24"],"private_key":%q,"listen_port":%d,
			"peers":[{"public_key":%q,"allowed_ips":["192.0.2.2/32"]}]}],
		"outbounds":[{"type":"direct","tag":"d"}],
		"route":{"final":"d","default_domain_resolver":{"server":"h"},"rules":[{"port":53,"action":"hijack-dns"},
			{"ip_cidr":["203.0.113.80/32"],"action":"route","outbound":"d","override_address":"127.0.0.1","override_port":%s}]}}`,
		serverKey, port, clientPub, feedPort)
	file := filepath.Join(t.TempDir(), "wg.json")
	if err := os.WriteFile(file, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	runCore(t, bin, file)
	time.Sleep(time.Second)

	p := proxyProfile(list)
	p.Endpoints[0] = model.Endpoint{ID: "nl", Name: "NL", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Enabled: true,
		Server: "127.0.0.1", Port: port,
		Params: map[string]any{"private_key": clientKey, "peer_public_key": serverPub, "local_address": []string{"192.0.2.2/32"}}}
	s := bindTestServer(t, p, "")
	s.cfg.SingBox.Bin = bin
	s.feedCore.mem = func() (int64, bool) { return 512 << 20, true }
	s.feedCore.start = func(bin string, config []byte) (feedCoreProc, error) {
		// WireGuard's socket is not told where it will send, so it is bound to the default route's device,
		// and the server of this test is on loopback.
		config = []byte(strings.Replace(string(config), `"auto_detect_interface":true`, `"auto_detect_interface":false`, 1))
		return core.StartSideCore(bin, "", config)
	}
	defer func() {
		_ = s.feedCore.take(context.Background())
		s.feedCore.close()
		<-s.feedCore.turn
	}()
	got, _, err := s.fetchDomainsOne(context.Background(), list)
	if err != nil || !slices.Equal(got, []string{"youtube.com", "yt.example"}) {
		t.Errorf("domains %v, err %v", got, err)
	}
	list.DomainSource = strings.Replace(list.DomainSource, "feed.example", "trap.example", 1)
	if got, _, err := s.fetchDomainsOne(context.Background(), list); err == nil {
		t.Errorf("a name with an internal address was fetched: %v", got)
	}
}

// Once a core runs with the connection in it, that core is asked: no second one, and no memory for it.
func TestTheRunningCoreCarriesTheFeed(t *testing.T) {
	l := newFeedCoreLab(t, proxyProfile(youTubeList("nl")), map[string]http.HandlerFunc{"nl": feedText("youtube.com\n")})
	port, err := freeLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	conf := fmt.Appendf(nil, `{"inbounds":[{"tag":%q,"listen":"127.0.0.1","listen_port":%d,"users":[{"username":%q,"password":"q"}]}],"route":{"final":"nl"}}`,
		generator.ProbeInboundTag, port, generator.ProbeUser("nl"))
	l.cfg.SingBox.Config = filepath.Join(t.TempDir(), "singbox.json")
	if err := os.WriteFile(l.cfg.SingBox.Config, conf, 0o600); err != nil {
		t.Fatal(err)
	}
	running, err := l.feedCore.start("", conf)
	if err != nil {
		t.Fatal(err)
	}
	defer running.Stop()
	l.platformOf = func() platform.Platform { return platform.OpenWrt }
	l.throughputCoreRunningOf = func() bool { return true }
	l.feedCore.mem = func() (int64, bool) { return 0, true }
	if changed, errs := l.refreshAll(context.Background()); !changed || len(errs) != 0 {
		t.Fatalf("changed %v errors %v", changed, errs)
	}
	if len(l.started) != 1 || l.feedState("yt").Through != "nl" {
		t.Errorf("%d cores, recorded through %q", len(l.started), l.feedState("yt").Through)
	}
}

// A server that is up and does not take this connection's key closes it without a word. The core answers a
// plain request with a 502 of its own, which was told as the source's answer.
func TestAConnectionThatBringsNothingIsNotTheSourcesAnswer(t *testing.T) {
	for name, far := range map[string]http.HandlerFunc{
		"the core's 502":  func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) },
		"a closed answer": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		list := youTubeList("nl")
		l := newFeedCoreLab(t, proxyProfile(list), map[string]http.HandlerFunc{"nl": far})
		_, errs := l.refreshAll(context.Background())
		text := l.feedFailuresNow()["yt"].err
		if len(errs) != 1 || !strings.HasSuffix(text, `; through "nl": no answer came through it`) || !l.feedOpensNoWay(&list, list.DomainSource) {
			t.Errorf("%s: the reason reads %q", name, text)
		}
	}
}

func TestTheReasonComesFromTheHelpersLog(t *testing.T) {
	e := proxied("nl")
	noise := "ERROR[0002] [7 0ms] inbound/http[in]: process connection from 127.0.0.1:4: read http request: EOF"
	for line, want := range map[string]string{
		"ERROR[0010] [33 10.0s] connection: open connection to feed.example:443 using outbound/vless[nl]: dial tcp 198.51.100.7:443: i/o timeout":                 "dial tcp: i/o timeout",
		"ERROR[0010] [33 10.0s] connection: open connection to feed.example:443 using outbound/vless[nl]: lookup de.example.com: no such host":                    "lookup its server: no such host",
		"ERROR[0010] [33 1.0s] connection: open connection to feed.example:443 using outbound/hysteria2[nl]: read udp 192.0.2.4:9->198.51.100.7:443: i/o timeout": "read udp: i/o timeout",
		"ERROR[0010] [33 10.0s] dns: lookup failed for feed.example: context deadline exceeded":                                                                   "the source's name was not found through it: context deadline exceeded",
		`ERROR[0000] [33 0ms] inbound/http[in]: process connection from 127.0.0.1:42250: (rejected | Get "http://trap.example/": EOF)`:                            "refusing to fetch from internal address",
		noise: "",
		"ERROR[0000] [33 0ms] connection: open connection to feed.example:443 using outbound/vless[nl]: bad 11111111-2222-3333-4444-555555555555": "bad …",
	} {
		if got := feedCoreReason([]string{line, noise}, &e); got != want {
			t.Errorf("%s\nreads %q, want %q", line, got, want)
		}
	}
}

// A connection with a link of its own needs no core: the socket is bound to the link.
func TestTheSecondWayOverALink(t *testing.T) {
	up := feedLinkUp
	feedLinkUp = func(string) bool { return true }
	t.Cleanup(func() { feedLinkUp = up })
	feed := httptest.NewServer(feedText("youtube.com\n"))
	defer feed.Close()
	p := proxyProfile()
	p.Endpoints[2].Params["interface"] = "lo"
	l := newFeedCoreLab(t, p, nil)
	l.allowInternalFetch = true
	var note feedDialNote
	err := l.fetchThroughExit(context.Background(), &p.Endpoints[2], &note, func(ctx context.Context, c *http.Client) error {
		resp, err := c.Get(feed.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	})
	if err != nil || !note.dialed.Load() || note.unbound.Load() || len(l.started) != 0 {
		t.Fatalf("err %v, dialed %v, over the provider %v", err, note.dialed.Load(), note.unbound.Load())
	}
}
