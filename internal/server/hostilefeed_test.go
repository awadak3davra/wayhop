package server

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a subscription's servers take in profile.json is bounded as their number is: two thousand
// servers of some kilobytes each would be written to flash by a refresh nobody watches.
func TestRefreshRefusesServersTooLargeToStore(t *testing.T) {
	s, p := subprune_setup(t, true)
	p.set(subprune_a)
	subprune_refresh(t, s)
	links := []string{subprune_a}
	for i := 0; i < 1000; i++ {
		links = append(links, fmt.Sprintf("trojan://pw-%d@203.0.113.20:%d?security=tls&sni=%s.example.com", i, 1000+i, strings.Repeat("s", 5000)))
	}
	p.raw(strings.Join(links, "\n"))
	if n, err := s.refreshSubscriptionOnce(t.Context()); err == nil || n != 0 || !strings.Contains(err.Error(), "to store") {
		t.Fatalf("added %d, err %v; want a refusal", n, err)
	}
	if got := s.store.Profile().Endpoints; len(got) != 1 {
		t.Fatalf("%d endpoints after the refusal, want the one from before", len(got))
	}
}

// The source form of a rule-set is read rule by rule, with the bounds the binary form has, and the
// matcher names it brings to the panel are few and short whatever the file holds.
func TestRuleSetSourceIsBounded(t *testing.T) {
	if _, err := parseRuleSetSource([]byte(`{"rules":[{}` + strings.Repeat(",{}", fastRemoteMaxRules) + `]}`)); err == nil {
		t.Error("too many rules accepted")
	}
	if _, err := parseRuleSetSource([]byte(`{"rules":[{"domain":[""` + strings.Repeat(`,""`, fastRemoteMaxPrefixes+1) + `]}]}`)); err == nil {
		t.Error("too many names in one rule accepted")
	}
	var b strings.Builder
	b.WriteString(`{"rules":[{"domain":["a.example.com"],"ip_cidr":"192.0.2.0/24"},{`)
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&b, `"%d%s":[{"domain":1}],`, i, strings.Repeat("k", 1000))
	}
	b.WriteString(`"domain":"b.example.com"}]}`)
	set, err := parseRuleSetSource([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(set.Domains, set.CIDRs) != "[a.example.com] [192.0.2.0/24]" {
		t.Errorf("content: %v %v", set.Domains, set.CIDRs)
	}
	if n := len(strings.Join(set.Unrepresentable, "")); len(set.Unrepresentable) > 64 || n > 64*40 {
		t.Errorf("%d matcher names, %d bytes", len(set.Unrepresentable), n)
	}
	for _, bad := range []string{`{"rules":{}}`, `{"rules":[1]}`, `{"rules":[[]]}`, `[]`} {
		if _, err := parseRuleSetSource([]byte(bad)); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
	if set, err := parseRuleSetSource([]byte(`{"version":3}`)); err != nil || len(set.Domains) != 0 {
		t.Errorf("no rules: %v %v", set, err)
	}
}

// A fetch leaves nothing behind: the server never closing its side kept a connection and two
// goroutines for each refresh, for as long as the daemon ran.
func TestFetchLeavesNoConnectionOpen(t *testing.T) {
	old := fetchIdleTimeout
	fetchIdleTimeout = 50 * time.Millisecond
	t.Cleanup(func() { fetchIdleTimeout = old })
	var mu sync.Mutex
	open := map[net.Conn]bool{}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(subprune_a)) }))
	ts.Config.ConnState = func(c net.Conn, st http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if st == http.StateClosed {
			delete(open, c)
		} else {
			open[c] = true
		}
	}
	ts.Start()
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)
	for i := 0; i < 5; i++ {
		if _, err := s.refreshSubscriptionOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		mu.Lock()
		n := len(open)
		mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d of 5 connections still open", n)
		}
	}
}
