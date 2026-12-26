package server

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
)

// The name service mode: switching it on registers the router once, every LAN address gets its own
// public and local name under the label, the certificate is the wildcard, and switching off clears
// the public records.
func TestPanelACMEServiceMode(t *testing.T) {
	s, _ := acmeTestServer(t)
	ctx := context.Background()
	p := s.panelACMEState()

	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(body)))
		return w
	}
	// No service known to this build: refused.
	if w := put(`{"provider":"service"}`); w.Code != http.StatusConflict {
		t.Fatalf("without a service: %d %s", w.Code, w.Body)
	}

	old := panelacme.DefaultNameService
	panelacme.DefaultNameService = "https://names.example"
	t.Cleanup(func() { panelacme.DefaultNameService = old })
	registered := 0
	p.register = func(_ context.Context, url string, key ed25519.PrivateKey) (string, error) {
		registered++
		if url != "https://names.example" || key == nil {
			t.Errorf("register(%q, %v)", url, key != nil)
		}
		return "abcdefgh2345.names.example", nil
	}
	if w := put(`{"provider":"service","domain":"evil.example","token":"x"}`); w.Code != http.StatusOK {
		t.Fatalf("switch on: %d %s", w.Code, w.Body)
	}
	a := s.config().PanelTLS.ACME
	if a.Provider != config.PanelACMEService || a.Domain != "abcdefgh2345.names.example" || len(a.Token) != 43 || a.Service != "https://names.example" {
		t.Fatalf("stored %+v", *a)
	}
	seed := a.Token
	// Switched on again: the same key (registered again, which gives a known key its label back).
	if w := put(`{"provider":"service"}`); w.Code != http.StatusOK || registered != 2 || s.config().PanelTLS.ACME.Token != seed {
		t.Fatalf("again: %d registered=%d", w.Code, registered)
	}
	if fi, err := os.Stat(filepath.Join(s.panelTLSDir(), panelServiceFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	w := httptest.NewRecorder()
	s.handleGetPanelTLS(w, httptest.NewRequest(http.MethodGet, "/api/panel/tls", nil))
	var v panelTLSView
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if v.Provider != config.PanelACMEService || !v.TokenSet || !v.ServiceAvailable || strings.Contains(w.Body.String(), seed) {
		t.Fatalf("view %s", w.Body)
	}

	oldIfaces := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{
			{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}},
			{name: "br-guest", up: true, addrs: []net.IP{net.ParseIP("10.77.8.1")}},
		}
	}
	t.Cleanup(func() { systemPanelIfaces = oldIfaces })
	var published [][]net.IP
	p.publish = func(_ context.Context, a config.PanelACME, ips []net.IP) error {
		published = append(published, ips)
		return nil
	}
	calls := 0
	var asked []string
	inner := fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	p.obtain = func(ctx context.Context, a config.PanelACME, ak, ck crypto.Signer, names []string) ([]byte, error) {
		asked = names
		return inner(ctx, a, ak, ck, names)
	}
	s.panelACMETick(ctx, false)
	if calls != 1 || strings.Join(asked, ",") != "*.abcdefgh2345.names.example" {
		t.Fatalf("obtain: calls=%d names=%v", calls, asked)
	}
	if len(published) != 1 || len(published[0]) != 2 {
		t.Fatalf("published %v", published)
	}
	b, _ := os.ReadFile(filepath.Join(p.hosts.dir, panelHostsFile))
	for _, line := range []string{"10.77.0.1 10-77-0-1.abcdefgh2345.names.example wayhop.lan", "10.77.8.1 10-77-8-1.abcdefgh2345.names.example wayhop.lan"} {
		if !strings.Contains(string(b), line) {
			t.Fatalf("hosts file lacks %q:\n%s", line, b)
		}
	}
	// The certificate's wildcard lets in the router's own address names, over TLS only.
	if names := s.panelCertHosts(); strings.Join(names, " ") != "*.abcdefgh2345.names.example" {
		t.Fatalf("certificate hosts %v", names)
	}
	if strings.Contains(strings.Join(s.allowedHosts(), " "), "names.example") {
		t.Fatalf("certificate names allowed over plain HTTP: %v", s.allowedHosts())
	}
	// Unchanged: nothing published again.
	s.panelACMETick(ctx, false)
	if len(published) != 1 {
		t.Fatalf("published again: %v", published)
	}
	// A restart: the wildcard certificate on disk goes back into service without a new order.
	s2 := &Server{cfg: s.cfg}
	p2 := s2.panelACMEState()
	p2.hosts, p2.obtain, p2.renewalInfo, p2.keenetic, p2.ctSearch = p.hosts, p.obtain, p.renewalInfo, p.keenetic, nil
	p2.publish = func(context.Context, config.PanelACME, []net.IP) error { return nil }
	s2.panelACMETick(ctx, false)
	if calls != 1 || s2.currentPanelCert() == nil {
		t.Fatalf("after a restart: calls=%d cert=%v", calls, s2.currentPanelCert())
	}
	// Switched off: the public records are cleared, the local ones removed.
	if w := put(`{"provider":""}`); w.Code != http.StatusOK {
		t.Fatalf("off: %d", w.Code)
	}
	s.panelACMETick(ctx, false)
	if len(published) != 2 || len(published[1]) != 0 {
		t.Fatalf("not cleared: %v", published)
	}
	if _, err := os.Stat(filepath.Join(p.hosts.dir, panelHostsFile)); !os.IsNotExist(err) {
		t.Fatalf("hosts file kept: %v", err)
	}
	// On again after off: config.json had forgotten the key, tls/ kept it, so the name stays.
	if w := put(`{"provider":"service"}`); w.Code != http.StatusOK || s.config().PanelTLS.ACME.Token != seed {
		t.Fatalf("on after off: %d, same key %v", w.Code, s.config().PanelTLS.ACME.Token == seed)
	}
}

// A manual renewal does not replace a certificate a few days old that is not due (Let's Encrypt's
// five-per-week limit for one set of names), but does once it is older.
func TestPanelRenewNowRefusesAFreshCertificate(t *testing.T) {
	s, _ := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	p.now = func() time.Time { return now }
	calls := 0
	p.obtain = fakeObtain(t, p.now, 90*24*time.Hour, &calls)
	s.panelACMETick(context.Background(), false)
	renew := func() int {
		w := httptest.NewRecorder()
		s.handleRenewPanelTLS(w, httptest.NewRequest(http.MethodPost, "/api/panel/tls/renew", nil))
		return w.Code
	}
	if code := renew(); code != http.StatusTooManyRequests {
		t.Fatalf("fresh certificate: %d", code)
	}
	now = now.Add(4 * 24 * time.Hour)
	if code := renew(); code != http.StatusAccepted {
		t.Fatalf("four days old: %d", code)
	}
}

// Over plain HTTP the certificate's names are refused (a rebind by whoever holds their DNS needs no
// certificate there); over TLS they are let in, a wildcard only for the router's own addresses.
func TestHostGuardCertificateNamesOverTLSOnly(t *testing.T) {
	old := localAddrs
	localAddrs = func() map[string]struct{} { return map[string]struct{}{"10.77.0.1": {}} }
	t.Cleanup(func() { localAddrs = old })
	d := newHostDecider(func() []string { return []string{panelLocalName} }, nil)
	d.tlsOnly = func() []string { return []string{"myhome.duckdns.org", "*.abcdefgh2345.names.example"} }
	for _, c := range []struct {
		host string
		tls  bool
		want bool
	}{
		{"myhome.duckdns.org:8088", false, false},
		{"myhome.duckdns.org:8088", true, true},
		{"10-77-0-1.abcdefgh2345.names.example", false, false},
		{"10-77-0-1.abcdefgh2345.names.example", true, true},
		{"10-77-0-9.abcdefgh2345.names.example", true, false},
		{"wayhop.lan:8088", false, true},
		{"10.77.0.1:8088", false, true},
	} {
		if got := d.allowConn(c.host, c.tls); got != c.want {
			t.Errorf("allowConn(%q, tls=%v) = %v, want %v", c.host, c.tls, got, c.want)
		}
	}
}
