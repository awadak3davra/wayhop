package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
	"wayhop/internal/panelacme/acmetest"
)

// panelRun is one run of the daemon as far as the panel's HTTPS goes: its port answers plain HTTP and
// TLS, the certificate loop runs, and nothing inside is replaced but the clock and the network's ends.
type panelRun struct {
	t     *testing.T
	s     *Server
	addr  string
	hosts string
	clock func() time.Time
	stop  func()
}

func startPanel(t *testing.T, s *Server, hosts string, clock func() time.Time) *panelRun {
	t.Helper()
	s.SetDevNoAuth(true)
	p := s.panelACMEState()
	p.hosts = &panelHosts{dir: hosts, reload: func() error { return nil }}
	p.keenetic = func() bool { return false }
	p.ctSearch = nil
	p.now = clock
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plain, secure := SplitTLS(ln, s.PanelTLSConfig())
	h := s.Handler()
	servers := []*http.Server{{Handler: h}, {Handler: h}}
	var wg sync.WaitGroup
	wg.Go(func() { _ = servers[0].Serve(plain) })
	wg.Go(func() { _ = servers[1].Serve(secure) })
	ctx, cancel := context.WithCancel(context.Background())
	wg.Go(func() { s.PanelACMELoop(ctx) })
	r := &panelRun{t: t, s: s, addr: ln.Addr().String(), hosts: filepath.Join(hosts, "wayhop-panel"), clock: clock}
	r.stop = sync.OnceFunc(func() {
		cancel()
		for _, srv := range servers {
			_ = srv.Close()
		}
		_ = ln.Close()
		wg.Wait()
	})
	t.Cleanup(r.stop)
	return r
}

// api asks the panel over plain HTTP, as the page does.
func (r *panelRun) api(method, path, body string) (int, string) {
	r.t.Helper()
	req, _ := http.NewRequest(method, "http://"+r.addr+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (r *panelRun) view() (v panelTLSView, raw string) {
	r.t.Helper()
	code, raw := r.api("GET", "/api/panel/tls", "")
	if err := json.Unmarshal([]byte(raw), &v); err != nil || code != http.StatusOK {
		r.t.Fatalf("GET /api/panel/tls = %d %s", code, raw)
	}
	return v, raw
}

// until waits for the loop, which works beside the request that woke it.
func (r *panelRun) until(what string, ok func(panelTLSView) bool) panelTLSView {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		v, raw := r.view()
		if ok(v) {
			return v
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("%s: not in 20 s, the panel says %s", what, raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// secure opens the panel by name over TLS as a browser that trusts root does. The serial is the
// certificate's.
func (r *panelRun) secure(root *x509.Certificate, name, path string) (code int, body, serial string, err error) {
	r.t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(root)
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, Time: r.clock},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", r.addr)
		},
		DisableKeepAlives: true,
	}
	_, port, _ := net.SplitHostPort(r.addr)
	resp, err := (&http.Client{Transport: tr, Timeout: 10 * time.Second}).Get("https://" + net.JoinHostPort(name, port) + path)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.TLS.PeerCertificates[0].SerialNumber.String(), nil
}

// The whole way of a name and a token, through the real server, loop, ACME client and DuckDNS client:
// a wrong token, the right one, the page's move to HTTPS, a restart, a renewal while the authority is
// down and after, the public address, off and on again.
func TestPanelDomainCertificateEndToEnd(t *testing.T) {
	const name = "myhome.duckdns.org"
	const token = "12345678-90ab-cdef-1234-567890abcdef"
	const wrong = "00000000-90ab-cdef-1234-567890abcdef"
	duck := acmetest.NewDuckDNS("myhome", token)
	defer duck.Server.Close()
	ca, err := acmetest.NewCA(duck.TXT)
	if err != nil {
		t.Fatal(err)
	}
	defer ca.Server.Close()
	ca.LeafLife = 90 * 24 * time.Hour
	oldDir, oldDuck, oldWait := panelacme.TestDirectoryURL, panelacme.TestDuckDNSURL, panelPropagation
	panelacme.TestDirectoryURL, panelacme.TestDuckDNSURL, panelPropagation = ca.Directory(), duck.Server.URL+"/update", time.Millisecond
	defer func() {
		panelacme.TestDirectoryURL, panelacme.TestDuckDNSURL, panelPropagation = oldDir, oldDuck, oldWait
	}()
	oldIfaces := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	defer func() { systemPanelIfaces = oldIfaces }()
	logged := &lockedBuffer{}
	oldLog := log.Writer()
	log.SetOutput(logged)
	defer log.SetOutput(oldLog)

	var clockMu sync.Mutex
	ahead := time.Duration(0)
	clock := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return time.Now().Add(ahead) }
	jump := func(d time.Duration) { clockMu.Lock(); ahead += d; clockMu.Unlock() }

	ca.Now = clock
	s, _, cfgPath := authTestServer(t)
	if err := s.cfg.Save(); err != nil {
		t.Fatal(err)
	}
	tlsDir, hosts := filepath.Join(filepath.Dir(cfgPath), "tls"), t.TempDir()
	r := startPanel(t, s, hosts, clock)
	put := func(tok string, publish bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"provider": "duckdns", "domain": name, "token": tok, "publish_lan": publish})
		if code, out := r.api("PUT", "/api/panel/tls", string(body)); code != http.StatusOK {
			t.Fatalf("PUT = %d %s", code, out)
		}
	}
	served := func() string {
		t.Helper()
		code, body, serial, err := r.secure(ca.Cert, name, "/api/health")
		if err != nil || code != http.StatusOK || !strings.Contains(body, `"status"`) {
			t.Fatalf("https://%s = %d %v %s", name, code, err, body)
		}
		return serial
	}

	// A mistyped token: said in the panel, nothing ordered, the panel is where it was.
	put(wrong, false)
	v := r.until("the refusal", func(v panelTLSView) bool { return v.Renewal.LastError != "" })
	if v.Mode != "acme" || !strings.Contains(v.Renewal.LastError, "KO") || !v.NotAfter.IsZero() {
		t.Fatalf("after a wrong token: %+v", v)
	}
	if _, _, _, err := r.secure(ca.Cert, name, "/api/health"); err == nil {
		t.Fatal("TLS answered without a certificate")
	}

	// The right one is tried at once: not after the back-off the wrong one earned, and not after an
	// attempt with the wrong one that is still under way.
	duck.SetSlow(time.Minute)
	put(strings.Replace(wrong, "0000", "0001", 1), false)
	r.until("the second attempt", func(v panelTLSView) bool { return v.Renewal.Working })
	time.Sleep(100 * time.Millisecond)
	duck.SetSlow(0)
	put(token, false)
	v = r.until("the certificate", func(v panelTLSView) bool { return !v.NotAfter.IsZero() })
	if v.Renewal.LastError != "" || !slices.Equal(v.Names, []string{name}) || !v.TokenSet {
		t.Fatalf("obtained: %+v", v)
	}
	first := served()
	if ip, txt, sets, _ := duck.State(); ip != "" || txt != "" || sets != 1 {
		t.Fatalf("DuckDNS holds address %q, TXT %q after %d sets", ip, txt, sets)
	}
	if b, err := os.ReadFile(r.hosts); err != nil || !strings.Contains(string(b), "10.77.0.1 "+name) {
		t.Fatalf("the router's DNS does not answer the name: %s %v", b, err)
	}
	for _, f := range []string{"key.pem", "account.key"} {
		if st, err := os.Stat(filepath.Join(tlsDir, f)); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}

	// The page opened over plain HTTP is offered the name, and the probe there knows this router.
	var offer panelHTTPSAnswer
	_, raw := r.api("GET", "/api/panel/https", "")
	_ = json.Unmarshal([]byte(raw), &offer)
	_, port, _ := net.SplitHostPort(r.addr)
	if offer.URL != "https://"+net.JoinHostPort(name, port) {
		t.Fatalf("offer %s", raw)
	}
	if _, body, _, err := r.secure(ca.Cert, name, "/api/panel/probe?n="+offer.Nonce); err != nil || !strings.Contains(body, offer.Answer) || offer.Answer == "" {
		t.Fatalf("probe %q %v, want %q", body, err, offer.Answer)
	}

	// A restart, or an update: the same certificate at once, and no new order.
	r.stop()
	s2, _, _ := authTestServer(t)
	s2.cfg = reloadConfig(t, cfgPath)
	r = startPanel(t, s2, hosts, clock)
	r.until("the certificate after a restart", func(v panelTLSView) bool { return !v.NotAfter.IsZero() })
	if got := served(); got != first {
		t.Fatal("another certificate after a restart")
	}
	if _, _, issued := ca.Stats(); issued != 1 {
		t.Fatalf("%d certificates issued, want 1", issued)
	}

	// Due for renewal while the authority is down: the old one stays in service and the reason is shown.
	jump(61 * 24 * time.Hour)
	ca.SetDown(true)
	r.s.KickPanelACME(false)
	v = r.until("the failed renewal", func(v panelTLSView) bool { return v.Renewal.LastError != "" })
	if got := served(); got != first || v.Renewal.NextAttempt.IsZero() {
		t.Fatalf("while the authority is down: serial %s, %+v", got, v.Renewal)
	}
	// It comes back: the next try, an hour later, renews under the same account.
	ca.SetDown(false)
	jump(time.Hour + time.Minute)
	r.s.KickPanelACME(false)
	r.until("the renewal", func(v panelTLSView) bool { return v.Renewal.LastError == "" })
	second := served()
	if second == first {
		t.Fatal("the renewed certificate is not in service")
	}
	if _, accounts, issued := ca.Stats(); issued != 2 || accounts[0] != http.StatusCreated || slices.Contains(accounts[1:], http.StatusCreated) {
		t.Fatalf("issued %d, account answers %v, want one account for them all", issued, accounts)
	}

	// The public address: set on request, with the stored token (the form sends none), and cleared.
	put("", true)
	waitFor(t, "the published address", func() bool { ip, _, _, _ := duck.State(); return ip == "10.77.0.1" })
	put("", false)
	waitFor(t, "the cleared address", func() bool { ip, _, _, _ := duck.State(); return ip == "" })
	if got := served(); got != second {
		t.Fatal("changing the address setting replaced the certificate")
	}

	// Off: plain HTTP only, and the router's DNS forgets the name. On again: the certificate on disk is
	// used, no order is spent.
	if code, out := r.api("PUT", "/api/panel/tls", `{"provider":""}`); code != http.StatusOK {
		t.Fatalf("off = %d %s", code, out)
	}
	if _, _, _, err := r.secure(ca.Cert, name, "/api/health"); err == nil {
		t.Fatal("TLS still answers after HTTPS was switched off")
	}
	waitFor(t, "the hosts file to go", func() bool { _, err := os.Stat(r.hosts); return os.IsNotExist(err) })
	put(token, false)
	r.until("the certificate, switched on again", func(v panelTLSView) bool { return !v.NotAfter.IsZero() })
	if got := served(); got != second {
		t.Fatal("switching on again changed the certificate")
	}
	if _, _, issued := ca.Stats(); issued != 2 {
		t.Fatalf("%d certificates issued, want 2", issued)
	}

	// Renew now: refused for a fresh certificate, started for one a few days old, and both answers are
	// JSON, which is how the page reads them.
	for _, step := range []struct {
		after time.Duration
		code  int
	}{{0, http.StatusTooManyRequests}, {4 * 24 * time.Hour, http.StatusAccepted}} {
		jump(step.after)
		if code, out := r.api("POST", "/api/panel/tls/renew", "{}"); code != step.code || !json.Valid([]byte(out)) {
			t.Fatalf("renew now = %d %q, want %d", code, out, step.code)
		}
	}
	waitFor(t, "the certificate asked for", func() bool { _, _, issued := ca.Stats(); return issued == 3 && served() != second })

	// A router whose clock is two months ahead of the authority's orders once, not at every round.
	ca.Now = func() time.Time { return clock().Add(-61 * 24 * time.Hour) }
	jump(61 * 24 * time.Hour)
	r.s.KickPanelACME(false)
	r.until("the word about the clock", func(v panelTLSView) bool { return v.Renewal.LastError == panelClockAhead })
	jump(2 * time.Hour)
	r.s.KickPanelACME(false)
	time.Sleep(300 * time.Millisecond)
	if _, _, issued := ca.Stats(); issued != 4 {
		t.Fatalf("%d certificates issued with the clock ahead, want 4", issued)
	}

	r.stop()
	_, raw = "", logged.String()
	for _, secret := range []string{token, wrong} {
		if strings.Contains(raw, secret) {
			t.Fatal("a DuckDNS token is in the log")
		}
	}
}

func reloadConfig(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Demo = true
	return c
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not in 20 s", what)
		}
	}
}
