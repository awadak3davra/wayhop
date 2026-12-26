package panelacme

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

const testToken = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"

// duckServer records the last query and answers with body.
type duckServer struct {
	mu   sync.Mutex
	last url.Values
	path string
	hits int
	body string
	code int
}

func (s *duckServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.last, s.path = r.URL.Query(), r.URL.Path
	s.hits++
	if s.code != 0 {
		w.WriteHeader(s.code)
	}
	fmt.Fprint(w, s.body)
}

func (s *duckServer) query() (url.Values, string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last, s.path, s.hits
}

func newDuck(t *testing.T, domain string) (*DuckDNS, *duckServer) {
	t.Helper()
	ds := &duckServer{body: "OK\n192.0.2.10\n\nUPDATED"}
	srv := httptest.NewServer(ds)
	t.Cleanup(srv.Close)
	d, err := NewDuckDNS(domain, testToken, srv.Client(), srv.URL+"/update")
	if err != nil {
		t.Fatal(err)
	}
	return d, ds
}

func TestDuckDNSRequests(t *testing.T) {
	d, ds := newDuck(t, "Panel.Home-K7f3q.duckdns.org.")
	ctx := t.Context()
	check := func(step string, want map[string]string) {
		t.Helper()
		q, path, _ := ds.query()
		if path != "/update" {
			t.Errorf("%s: path %q", step, path)
		}
		want["domains"], want["token"], want["verbose"] = "home-k7f3q", testToken, "true"
		if len(q) != len(want) {
			t.Errorf("%s: query %v, want %v", step, q, want)
		}
		for k, v := range want {
			if q.Get(k) != v {
				t.Errorf("%s: %s=%q, want %q", step, k, q.Get(k), v)
			}
		}
	}
	if err := d.SetTXT(ctx, "_acme-challenge.home-k7f3q.duckdns.org", "abc-DEF_123"); err != nil {
		t.Fatal(err)
	}
	check("SetTXT", map[string]string{"txt": "abc-DEF_123"})
	if err := d.ClearTXT(ctx, "_acme-challenge.home-k7f3q.duckdns.org"); err != nil {
		t.Fatal(err)
	}
	check("ClearTXT", map[string]string{"txt": "removed", "clear": "true"})
	if err := d.SetAddress(ctx, "home-k7f3q.duckdns.org", net.ParseIP("192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	check("SetAddress v4", map[string]string{"ip": "192.0.2.10"})
	if err := d.SetAddress(ctx, "home-k7f3q.duckdns.org", net.ParseIP("2001:db8::10")); err != nil {
		t.Fatal(err)
	}
	check("SetAddress v6", map[string]string{"ipv6": "2001:db8::10"})
	if err := d.ClearAddress(ctx, "home-k7f3q.duckdns.org"); err != nil {
		t.Fatal(err)
	}
	check("ClearAddress", map[string]string{"clear": "true"})

	var _ AddressPublisher = d
	_, _, hits := ds.query()
	if err := d.SetTXT(ctx, "_acme-challenge.k7f3q.example.net", "abc"); err == nil {
		t.Error("name outside the domain accepted")
	}
	if err := d.SetAddress(ctx, "home-k7f3q.duckdns.org", nil); err == nil {
		t.Error("nil address accepted")
	}
	if _, _, after := ds.query(); after != hits {
		t.Error("rejected call still reached the server")
	}
}

func TestDuckDNSErrorsHideToken(t *testing.T) {
	cases := map[string]func(ds *duckServer){
		"KO":         func(ds *duckServer) { ds.body = "KO" },
		"HTTP 500":   func(ds *duckServer) { ds.code, ds.body = http.StatusInternalServerError, "token: "+testToken },
		"redirect":   func(ds *duckServer) { ds.code = http.StatusFound },
		"unexpected": func(ds *duckServer) { ds.body = "<html>" + testToken },
	}
	for name, setup := range cases {
		d, ds := newDuck(t, "home-k7f3q.duckdns.org")
		ds.mu.Lock()
		setup(ds)
		ds.mu.Unlock()
		err := d.SetTXT(t.Context(), "home-k7f3q.duckdns.org", "abc")
		if err == nil || strings.Contains(err.Error(), testToken) {
			t.Errorf("%s: err = %v", name, err)
		}
		if _, _, hits := ds.query(); hits != 1 {
			t.Errorf("%s: %d requests, want 1 (no redirect following)", name, hits)
		}
	}

	// Unreachable server: net/http would embed the full URL with the token.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	d, err := NewDuckDNS("home-k7f3q.duckdns.org", testToken, nil, "http://"+addr+"/update")
	if err != nil {
		t.Fatal(err)
	}
	err = d.ClearTXT(t.Context(), "home-k7f3q.duckdns.org")
	if err == nil || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "token=") {
		t.Errorf("unreachable: err = %v", err)
	}
	for _, s := range []string{fmt.Sprint(d), fmt.Sprintf("%+v", d), fmt.Sprintf("%#v", d)} {
		if strings.Contains(s, testToken) {
			t.Errorf("formatting leaks the token: %s", s)
		}
	}
}

func TestNewDuckDNSValidation(t *testing.T) {
	for _, dom := range []string{"", "duckdns.org", ".duckdns.org", "home.example.net", "-bad.duckdns.org", "a_b.duckdns.org", "home.duckdns.org.example.net"} {
		if _, err := NewDuckDNS(dom, testToken, nil, ""); err == nil {
			t.Errorf("domain %q accepted", dom)
		}
	}
	badTokens := []string{"", "short", strings.ReplaceAll(testToken, "-", "0"), "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1fg", "0f1e2d3c4-b5a-6978-8796-a5b4c3d2e1f0"}
	for _, tok := range badTokens {
		_, err := NewDuckDNS("home-k7f3q.duckdns.org", tok, nil, "")
		if err == nil {
			t.Errorf("token %q accepted", tok)
		} else if tok != "" && strings.Contains(err.Error(), tok) {
			t.Errorf("error echoes the token: %v", err)
		}
	}
	for _, ep := range []string{"ftp://example.net/update", "https://", "https://example.net/update?x=1"} {
		if _, err := NewDuckDNS("home-k7f3q.duckdns.org", testToken, nil, ep); err == nil {
			t.Errorf("endpoint %q accepted", ep)
		}
	}
	d, err := NewDuckDNS("x.home-k7f3q.duckdns.org", strings.ToUpper(testToken), nil, "")
	if err != nil || d.label != "home-k7f3q" || d.endpoint != duckDNSEndpoint {
		t.Errorf("subdomain form: %v %+v", err, d)
	}
}
