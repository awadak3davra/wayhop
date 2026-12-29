//go:build linux

package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/cidrfeed"
	"wayhop/internal/model"
)

// The socket really is bound: through the link the feed answers, and through a link that is not there
// the fetch fails rather than finding another way out. The second half is the whole point of the
// feature, and only a real socket can show it.
func TestListFetchClientBindsItsSocket(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.0/24\n"))
	}))
	defer h.Close()
	profile := model.Profile{Endpoints: []model.Endpoint{
		adopted("through-lo", "lo", true),
		adopted("gone", "wh-no-such-link", true),
	}}
	s := bindTestServer(t, profile, "")
	s.allowInternalFetch = true

	got, _, err := cidrfeed.Fetch(context.Background(), s.listFetchClientNoting("through-lo", nil), h.URL)
	if err != nil || len(got) != 1 {
		t.Fatalf("through a link that reaches the feed: %v %v", got, err)
	}
	if got, _, err := cidrfeed.Fetch(context.Background(), s.listFetchClientNoting("gone", nil), h.URL); err == nil {
		t.Fatalf("a socket bound to a missing link reached the feed: %v", got)
	}
}

// A tunnel that does not answer is the path being down, which is what sends the list back for another
// try at the next tick. A feed answering 502 through a working tunnel is the feed's own failure.
func TestBoundFetchThatGetsNoAnswerIsThePathBeingDown(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer h.Close()
	dead := model.RoutingList{ID: "dead", Enabled: true, Outbound: "direct", CIDRSource: h.URL, DownloadVia: "gone"}
	bad := model.RoutingList{ID: "bad", Enabled: true, Outbound: "direct", CIDRSource: h.URL, DownloadVia: "through-lo"}
	profile := model.Profile{
		Endpoints:    []model.Endpoint{adopted("through-lo", "lo", true), adopted("gone", "wh-no-such-link", true)},
		RoutingLists: []model.RoutingList{dead, bad},
	}
	s := bindTestServer(t, profile, "")
	s.allowInternalFetch = true
	if _, _, err := s.fetchOne(context.Background(), dead); !errors.Is(err, errFeedPathDown) {
		t.Errorf("no answer through the tunnel: %v", err)
	}
	if _, _, err := s.fetchOne(context.Background(), bad); err == nil || errors.Is(err, errFeedPathDown) {
		t.Errorf("the feed's own 502: %v", err)
	}
}

// A feed that came through its link stays one that did, whatever the rule answers afterwards.
func TestABoundFetchIsRememberedAsBound(t *testing.T) {
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("203.0.113.0/24\n"))
	}))
	defer h.Close()
	rl := model.RoutingList{ID: "l", Enabled: true, Outbound: "direct", CIDRSource: h.URL, DownloadVia: "through-lo"}
	s := bindTestServer(t, model.Profile{Endpoints: []model.Endpoint{adopted("through-lo", "lo", true)},
		RoutingLists: []model.RoutingList{rl}}, "")
	s.allowInternalFetch = true
	var path feedDialNote
	if _, _, err := s.fetchOne(withFeedDialNote(context.Background(), &path), rl); err != nil {
		t.Fatal(err)
	}
	if !path.dialed.Load() || path.unbound.Load() {
		t.Fatalf("a bound fetch recorded dialed %v unbound %v", path.dialed.Load(), path.unbound.Load())
	}
	// The same id is a proxy outbound now, with no link to bind to: asked now, the rule says provider.
	if err := s.store.Replace(model.Profile{Endpoints: []model.Endpoint{proxied("through-lo")}, RoutingLists: []model.RoutingList{rl}}); err != nil {
		t.Fatal(err)
	}
	if !s.feedLeftOverWAN(rl) {
		t.Fatal("the fixture did not change the rule's answer")
	}
	if s.feedFetchedOverWAN(&path, rl) {
		t.Fatal("a feed downloaded through its link reads as downloaded over the provider")
	}
}
