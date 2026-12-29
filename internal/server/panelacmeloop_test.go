package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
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

const testPanelToken = "00000000-0000-4000-8000-000000000000"

// fakeObtain signs a leaf for names with certKey's public key, valid from now for life.
func fakeObtain(t *testing.T, now func() time.Time, life time.Duration, calls *int) func(context.Context, config.PanelACME, crypto.Signer, crypto.Signer, []string) ([]byte, error) {
	return func(_ context.Context, _ config.PanelACME, _, certKey crypto.Signer, names []string) ([]byte, error) {
		*calls++
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(*calls)), Subject: pkix.Name{CommonName: names[0]},
			DNSNames: names, NotBefore: now().Add(-time.Minute), NotAfter: now().Add(life),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, certKey.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
	}
}

// acmeTestServer is a Server whose config.json lives in a temporary directory and asks for an ACME
// certificate for myhome.duckdns.org.
func acmeTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := config.Default()
	c.PanelTLS = &config.PanelTLS{ACME: &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "myhome.duckdns.org", Token: testPanelToken}}
	b, _ := json.Marshal(c)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: loaded}
	p := s.panelACMEState()
	p.hosts = &panelHosts{dir: filepath.Join(dir, "hosts"), reload: func() error { return nil }}
	p.publish = func(context.Context, config.PanelACME, []net.IP) error { t.Error("unexpected publish"); return nil }
	p.keenetic = func() bool { return false }
	p.renewalInfo = func(context.Context, *x509.Certificate) (panelacme.RenewalWindow, error) {
		return panelacme.RenewalWindow{}, panelacme.ErrNoARI
	}
	p.ctSearch = nil
	if err := os.Mkdir(p.hosts.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return s, dir
}

// ARI brings renewal forward (a window in the past: the CA is about to revoke), is asked again only
// after its Retry-After, and never holds renewal back: a failure or a window later than the fixed
// schedule leaves the fixed schedule in charge.
func TestPanelACMEFollowsTheRenewalWindow(t *testing.T) {
	s, _ := acmeTestServer(t)
	now := time.Now()
	clock := func() time.Time { return now }
	calls, asked := 0, 0
	p := s.panelACMEState()
	p.now = clock
	p.obtain = fakeObtain(t, clock, 90*24*time.Hour, &calls)
	var window panelacme.RenewalWindow
	var ariErr error
	p.renewalInfo = func(_ context.Context, leaf *x509.Certificate) (panelacme.RenewalWindow, error) {
		asked++
		return window, ariErr
	}
	ctx := context.Background()
	s.panelACMETick(ctx, false) // the first certificate
	if calls != 1 {
		t.Fatalf("first tick: calls=%d", calls)
	}

	// A window far ahead: not renewed, and not asked again before Retry-After.
	window = panelacme.RenewalWindow{Start: now.Add(50 * 24 * time.Hour), End: now.Add(52 * 24 * time.Hour), RetryAfter: 6 * time.Hour}
	s.panelACMETick(ctx, false)
	s.panelACMETick(ctx, false)
	if calls != 1 || asked != 1 {
		t.Fatalf("window ahead: calls=%d asked=%d", calls, asked)
	}
	st := s.panelACMEStatus()
	if st.RenewAfter.Before(window.Start) || st.RenewAfter.After(window.End) {
		t.Fatalf("renew_after %s outside the window", st.RenewAfter)
	}

	// Seven hours on, the CA has moved the window into the past: renewed at once.
	now = now.Add(7 * time.Hour)
	window = panelacme.RenewalWindow{Start: now.Add(-2 * time.Hour), End: now.Add(-time.Hour), RetryAfter: 6 * time.Hour}
	s.panelACMETick(ctx, false)
	if calls != 2 || asked != 2 {
		t.Fatalf("window in the past: calls=%d asked=%d", calls, asked)
	}

	// The new certificate is asked about afresh; a failure leaves the fixed schedule alone.
	ariErr = errors.New("directory unreachable")
	s.panelACMETick(ctx, false)
	if calls != 2 || asked != 3 {
		t.Fatalf("ARI failing: calls=%d asked=%d", calls, asked)
	}
	// A window later than the fixed schedule does not hold renewal back.
	ariErr = nil
	now = now.Add(61 * 24 * time.Hour)
	window = panelacme.RenewalWindow{Start: now.Add(20 * 24 * time.Hour), End: now.Add(21 * 24 * time.Hour), RetryAfter: time.Hour}
	s.panelACMETick(ctx, false)
	if calls != 3 {
		t.Fatalf("fixed schedule overruled: calls=%d", calls)
	}
}

func TestPanelACMEObtainsRenewsAndBacksOff(t *testing.T) {
	s, dir := acmeTestServer(t)
	now := time.Now()
	clock := func() time.Time { return now }
	calls := 0
	p := s.panelACMEState()
	p.now = clock
	p.obtain = fakeObtain(t, clock, 90*24*time.Hour, &calls)
	old := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	t.Cleanup(func() { systemPanelIfaces = old })

	s.panelACMETick(context.Background(), false)
	if calls != 1 || s.currentPanelCert() == nil || s.currentPanelCert().Names()[0] != "myhome.duckdns.org" {
		t.Fatalf("first tick: calls=%d cert=%v", calls, s.currentPanelCert())
	}
	if fi, err := os.Stat(filepath.Join(dir, "tls", "key.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(p.hosts.dir, panelHostsFile)); err != nil ||
		!strings.Contains(string(b), "10.77.0.1 myhome.duckdns.org wayhop.lan") {
		t.Fatalf("local DNS record: %q %v", b, err)
	}
	// Not due: nothing asked of the CA.
	s.panelACMETick(context.Background(), false)
	if calls != 1 {
		t.Fatalf("renewed while not due: %d", calls)
	}
	// A restart: the files from the earlier run go into service without asking the CA.
	s2 := &Server{cfg: s.cfg}
	p2 := s2.panelACMEState()
	p2.hosts, p2.now, p2.obtain, p2.renewalInfo, p2.ctSearch = p.hosts, clock, p.obtain, p.renewalInfo, nil
	s2.panelACMETick(context.Background(), false)
	if calls != 1 || s2.currentPanelCert() == nil {
		t.Fatalf("after a restart: calls=%d cert=%v", calls, s2.currentPanelCert())
	}
	// Two thirds of the lifetime later: due, renewed.
	now = now.Add(61 * 24 * time.Hour)
	s.panelACMETick(context.Background(), false)
	if calls != 2 {
		t.Fatalf("not renewed when due: %d", calls)
	}
	// A failing provider: the certificate in service stays, and the next try waits an hour, then two.
	now = now.Add(61 * 24 * time.Hour)
	p.obtain = func(context.Context, config.PanelACME, crypto.Signer, crypto.Signer, []string) ([]byte, error) {
		calls++
		return nil, errors.New("duckdns update: KO")
	}
	served := s.currentPanelCert()
	s.panelACMETick(context.Background(), false)
	st := s.panelACMEStatus()
	if s.currentPanelCert() != served || st.LastError == "" || !st.NextAttempt.Equal(now.Add(time.Hour)) {
		t.Fatalf("after a failure: status %+v", st)
	}
	before := calls
	s.panelACMETick(context.Background(), false)
	if calls != before {
		t.Fatal("retried before the backoff")
	}
	now = now.Add(time.Hour)
	s.panelACMETick(context.Background(), false)
	if st := s.panelACMEStatus(); !st.NextAttempt.Equal(now.Add(2 * time.Hour)) {
		t.Fatalf("second failure: next %v, want two hours", st.NextAttempt.Sub(now))
	}
	// Forced: tries now, whatever the backoff.
	s.panelACMETick(context.Background(), true)
	if calls != before+2 {
		t.Fatalf("a forced renewal did not try: %d", calls-before)
	}
}

// A backup restored without secrets has no token: nothing is sent, the reason is shown.
func TestPanelACMEWithoutTheTokenAsksForIt(t *testing.T) {
	s, _ := acmeTestServer(t)
	s.cfg.PanelTLS.ACME.Token = config.RedactedMark
	calls := 0
	p := s.panelACMEState()
	p.obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	s.panelACMETick(context.Background(), false)
	if calls != 0 || !strings.Contains(s.panelACMEStatus().LastError, "token") {
		t.Fatalf("calls=%d status=%+v", calls, s.panelACMEStatus())
	}
}

func TestPanelTLSAPI(t *testing.T) {
	s, _ := acmeTestServer(t)
	put := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(body)))
		return w
	}
	get := func() panelTLSView {
		w := httptest.NewRecorder()
		s.handleGetPanelTLS(w, httptest.NewRequest(http.MethodGet, "/api/panel/tls", nil))
		var v panelTLSView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(w.Body.String(), testPanelToken) {
			t.Fatal("the token was sent back")
		}
		return v
	}
	if v := get(); v.Mode != "acme" || !v.TokenSet || v.Domain != "myhome.duckdns.org" {
		t.Fatalf("view %+v", v)
	}
	// An empty token keeps the stored one; a bad name is refused and nothing changes.
	if w := put(`{"provider":"duckdns","domain":"MyHome.duckdns.org.","publish_lan":true}`); w.Code != http.StatusOK {
		t.Fatalf("keep token: %d %s", w.Code, w.Body.String())
	}
	if s.config().PanelTLS.ACME.Token != testPanelToken || !s.config().PanelTLS.ACME.PublishLAN {
		t.Fatal("the stored token or the flag was not kept")
	}
	if w := put(`{"provider":"duckdns","domain":"panel.example.org"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("a name outside duckdns.org: %d", w.Code)
	}
	if w := put(`{"provider":"duckdns","domain":"myhome.duckdns.org","token":"nope"}`); w.Code != http.StatusBadRequest ||
		strings.Contains(w.Body.String(), "nope") {
		t.Fatalf("a bad token: %d %s", w.Code, w.Body.String())
	}
	// Off: the setting goes and so does the certificate in service.
	s.SetPanelCert(panelCertFor(t, "myhome.duckdns.org"))
	if w := put(`{"provider":""}`); w.Code != http.StatusOK || s.config().PanelTLS != nil || s.currentPanelCert() != nil {
		t.Fatalf("off: %d %v", w.Code, s.config().PanelTLS)
	}
	// A certificate set by hand in config.json is not this form's to change.
	s.cfg.PanelTLS = &config.PanelTLS{Cert: "/etc/wayhop/tls/fullchain.pem", Key: "/etc/wayhop/tls/key.pem"}
	if w := put(`{"provider":"duckdns","domain":"myhome.duckdns.org","token":"` + testPanelToken + `"}`); w.Code != http.StatusConflict {
		t.Fatalf("over a hand-set certificate: %d", w.Code)
	}
}

// Review fixes, 2026-12-17.
func TestPanelACMEReviewFixes(t *testing.T) {
	lanIfaces := func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	old := systemPanelIfaces
	systemPanelIfaces = lanIfaces
	t.Cleanup(func() { systemPanelIfaces = old })

	t.Run("the token stays out of GET /api/config", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		w := httptest.NewRecorder()
		s.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/api/config", nil))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), testPanelToken) || strings.Contains(w.Body.String(), "panel_tls") {
			t.Fatalf("GET /api/config: %d, panel_tls or token present", w.Code)
		}
	})

	t.Run("wayhop.lan is a name the panel answers to", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		if !newHostDecider(s.allowedHosts, s.allowAnyHost).allow("wayhop.lan:8088") {
			t.Fatal("wayhop.lan refused while the router answers it")
		}
		s.cfg.PanelTLS = nil
		if newHostDecider(s.allowedHosts, s.allowAnyHost).allow("wayhop.lan:8088") {
			t.Fatal("wayhop.lan allowed without HTTPS")
		}
	})

	t.Run("switched off while obtaining: not put in service", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		calls := 0
		real := fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
		p := s.panelACMEState()
		p.obtain = func(ctx context.Context, a config.PanelACME, ak, ck crypto.Signer, n []string) ([]byte, error) {
			s.cfgMu.Lock()
			s.cfg.PanelTLS = nil // the operator switches HTTPS off meanwhile
			s.cfgMu.Unlock()
			return real(ctx, a, ak, ck, n)
		}
		s.panelACMETick(context.Background(), false)
		if calls != 1 || s.currentPanelCert() != nil {
			t.Fatalf("calls=%d, in service: %v", calls, s.currentPanelCert())
		}
	})

	t.Run("off and on again reuses the certificate on disk", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		calls := 0
		p := s.panelACMEState()
		p.obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
		s.panelACMETick(context.Background(), false)
		put := func(body string) {
			w := httptest.NewRecorder()
			s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(body)))
			if w.Code != http.StatusOK {
				t.Fatalf("PUT %s: %d %s", body, w.Code, w.Body.String())
			}
		}
		put(`{"provider":""}`)
		s.panelACMETick(context.Background(), false)
		put(`{"provider":"duckdns","domain":"myhome.duckdns.org","token":"` + testPanelToken + `"}`)
		select {
		case force := <-p.kick:
			if force {
				t.Fatal("switching on forced a new order")
			}
		default:
			t.Fatal("switching on did not wake the loop")
		}
		s.panelACMETick(context.Background(), false)
		if calls != 1 || s.currentPanelCert() == nil {
			t.Fatalf("calls=%d, in service: %v", calls, s.currentPanelCert())
		}
	})

	t.Run("a corrected setting is tried at once, not after the backoff", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		p := s.panelACMEState()
		p.obtain = func(context.Context, config.PanelACME, crypto.Signer, crypto.Signer, []string) ([]byte, error) {
			return nil, errors.New("duckdns update: KO")
		}
		s.panelACMETick(context.Background(), false)
		if s.panelACMEStatus().NextAttempt.IsZero() {
			t.Fatal("no backoff after a failure")
		}
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls",
			strings.NewReader(`{"provider":"duckdns","domain":"myhome.duckdns.org","token":"`+testPanelToken+`"}`)))
		if !s.panelACMEStatus().NextAttempt.IsZero() {
			t.Fatal("the backoff survived a new setting")
		}
	})

	t.Run("the LAN address is published once, again on a change, and cleared when switched off", func(t *testing.T) {
		s, _ := acmeTestServer(t)
		calls := 0
		p := s.panelACMEState()
		p.obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
		var got []string
		p.publish = func(_ context.Context, a config.PanelACME, ips []net.IP) error {
			ip := "<nil>"
			if len(ips) > 0 {
				ip = ips[0].String()
			}
			got = append(got, a.Domain+"="+ip)
			return nil
		}
		s.cfg.PanelTLS.ACME.PublishLAN = true
		s.panelACMETick(context.Background(), false)
		s.panelACMETick(context.Background(), false)
		systemPanelIfaces = func() []panelIface {
			return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.5.1")}}}
		}
		s.panelACMETick(context.Background(), false)
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls",
			strings.NewReader(`{"provider":"duckdns","domain":"myhome.duckdns.org","publish_lan":false}`)))
		s.panelACMETick(context.Background(), false)
		want := []string{"myhome.duckdns.org=10.77.0.1", "myhome.duckdns.org=10.77.5.1", "myhome.duckdns.org=<nil>"}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("published %v, want %v", got, want)
		}
		systemPanelIfaces = lanIfaces
	})
}

// A token made anew at duckdns.org and publishing switched off in one save: the published address is
// cleared with the token that works, also when that one is corrected only later.
func TestPanelACMEClearsTheAddressWithTheTokenInForce(t *testing.T) {
	const good, bad = "00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002"
	for name, tokens := range map[string][]string{"at once": {good}, "corrected later": {bad, good}} {
		s, _ := acmeTestServer(t)
		s.cfg.PanelTLS.ACME.PublishLAN = true
		p := s.panelACMEState()
		calls, cleared := 0, false
		p.obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
		p.publish = func(_ context.Context, a config.PanelACME, ips []net.IP) error {
			if a.Token != good {
				return errors.New("duckdns update rejected (KO)")
			}
			cleared = cleared || ips == nil
			return nil
		}
		for _, token := range tokens {
			w := httptest.NewRecorder()
			s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(`{"token":"`+token+`","publish_lan":false}`)))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", name, w.Code, w.Body)
			}
			s.panelACMETick(context.Background(), false)
		}
		if !cleared || len(p.uncleared) != 0 {
			t.Errorf("%s: the published address was not cleared", name)
		}
	}
}

func TestDuckNameIsCompleted(t *testing.T) {
	for in, want := range map[string]string{"myhome": "myhome.duckdns.org", " https://myhome.duckdns.org/ ": "myhome.duckdns.org", "http://myhome.duckdns.org:8088/#x": "myhome.duckdns.org",
		"myhome.duckdns.org": "myhome.duckdns.org", "a.myhome.duckdns.org": "a.myhome.duckdns.org", "www.example.org": "www.example.org", "": "", "://": ""} {
		if got := duckName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	s, _ := acmeTestServer(t)
	w := httptest.NewRecorder()
	s.handlePutPanelTLS(w, httptest.NewRequest(http.MethodPut, "/api/panel/tls", strings.NewReader(`{"provider":"duckdns","domain":"https://a.myhome.duckdns.org"}`)))
	if got := s.config().PanelTLS.ACME.Domain; w.Code != http.StatusOK || got != "a.myhome.duckdns.org" {
		t.Errorf("%d %q", w.Code, got)
	}
}
