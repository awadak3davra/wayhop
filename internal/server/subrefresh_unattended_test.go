package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// A server stored under a number of its own, because another connection holds its plain id (the
// operator's own account on it, another subscription's), is updated in place like any other. Matched by
// the plain id alone, a rotated password was stored as one more connection, and the group kept the one
// that can no longer sign in.
func TestSubRefresh_UpdatesAServerStoredUnderANumber(t *testing.T) {
	const (
		own = "trojan://own@203.0.113.10:443?security=tls&sni=a.example.com#Own"
		one = "trojan://one@203.0.113.10:443?security=tls&sni=a.example.com#Sub"
		two = "trojan://two@203.0.113.10:443?security=tls&sni=a.example.com#Sub"
	)
	s, prov := subprune_setup(t, true)
	mine := subfieldsParse(t, own)
	mine.Import = ""
	if err := s.store.UpsertEndpoint(mine); err != nil {
		t.Fatal(err)
	}
	prov.set(one, subprune_b)
	subprune_refresh(t, s)
	sub, ok := subprune_byName(s)["Sub"]
	if !ok || sub.ID == mine.ID {
		t.Fatalf("the subscription's server was stored as %q", sub.ID)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{sub.ID}}); err != nil {
		t.Fatal(err)
	}

	prov.set(two, subprune_b)
	_, res := subprune_refresh(t, s)
	p := s.store.Profile()
	got := p.EndpointByID(sub.ID)
	if got == nil || got.Params["password"] != "two" || len(p.Endpoints) != 3 || res.Updated != 1 || res.added != 0 {
		t.Fatalf("%d connections, the group's one %+v, result %+v: want it updated in place", len(p.Endpoints), got, res)
	}
	if o := p.EndpointByID(mine.ID); o == nil || o.Params["password"] != "own" || o.Origin != "" {
		t.Fatalf("the operator's own connection was touched: %+v", o)
	}

	// Two that could be it: none is guessed at.
	prov.set(two, "trojan://x@203.0.113.10:443?security=tls&sni=a.example.com#Sub2", subprune_b)
	subprune_refresh(t, s)
	prov.set("trojan://y@203.0.113.10:443?security=tls&sni=a.example.com#New", subprune_b)
	if _, res := subprune_refresh(t, s); res.Updated != 0 {
		t.Fatalf("one entry for two dropped servers: %+v, want no guess", res)
	}
}

// A refresh that fails is tried again within the hour, not after another whole interval (up to a week),
// and further apart as it goes on failing; one that worked waits its interval, a tick that comes a
// moment early included.
func TestSubRefreshTick_AFailureIsRetriedSoon(t *testing.T) {
	var asked atomic.Int32
	var down atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		if down.Load() {
			http.Error(w, "maintenance", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(subrefresh_sub(subprune_a)))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)
	s.cfg.Subscription.RefreshHours = 24
	tried := map[string]subAttempt{}
	start := time.Now()
	at := func(hour int) bool {
		n := asked.Load()
		// Each tick a little earlier than an exact hour after the first.
		s.subRefreshTick(context.Background(), tried, start.Add(time.Duration(hour)*time.Hour-time.Duration(hour)*time.Millisecond))
		return asked.Load() > n
	}
	var hours []int
	for h := 0; h <= 80; h++ {
		down.Store(h >= 24 && h < 30)
		if at(h) {
			hours = append(hours, h)
		}
	}
	want := []int{0, 24, 25, 27, 31, 55, 79}
	if len(hours) != len(want) {
		t.Fatalf("asked at hours %v, want %v", hours, want)
	}
	for i := range want {
		if hours[i] != want[i] {
			t.Fatalf("asked at hours %v, want %v", hours, want)
		}
	}
	s.cfg.Subscription = config.Subscription{}
	at(81)
	if len(tried) != 0 {
		t.Errorf("a removed subscription is still remembered: %v", tried)
	}
}
