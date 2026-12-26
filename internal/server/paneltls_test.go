package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"wayhop/internal/config"
)

// writePanelPair writes a self-signed pair for names and returns its certificate (for a client pool).
func writePanelPair(t *testing.T, certPath, keyPath string, names ...string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

// touch moves both files' modification time forward, as a renewal writing them does.
func touch(t *testing.T, at time.Time, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
}

// The certificate is served, its exact names are names the panel answers to, a renewal written over
// the files is served from the next look on without a restart, and a renewal that does not load
// leaves the certificate in service.
func TestPanelCertLoadsReloadsAndKeepsTheGoodOne(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	writePanelPair(t, cp, kp, "WayHop.Example.org", "*.example.org")
	pc, err := LoadPanelCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	pc.now = func() time.Time { return now }
	if got := pc.Names(); !slices.Equal(got, []string{"wayhop.example.org"}) {
		t.Fatalf("names %v: want the exact name lowercased, no wildcard", got)
	}

	// Renewed: another pair over the same files.
	writePanelPair(t, cp, kp, "panel.example.org")
	touch(t, now.Add(time.Minute), cp, kp)
	if c, _ := pc.GetCertificate(nil); c.Leaf.DNSNames[0] != "WayHop.Example.org" {
		t.Fatalf("reloaded before panelCertRecheck passed: %v", c.Leaf.DNSNames)
	}
	now = now.Add(panelCertRecheck)
	if c, _ := pc.GetCertificate(nil); c.Leaf.DNSNames[0] != "panel.example.org" {
		t.Fatalf("the renewal was not served: %v", c.Leaf.DNSNames)
	}
	if !slices.Equal(pc.Names(), []string{"panel.example.org"}) {
		t.Fatalf("names after the renewal: %v", pc.Names())
	}

	// A half-written renewal: the key does not parse. The certificate in service stays.
	if err := os.WriteFile(kp, []byte("cut short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	touch(t, now.Add(2*time.Minute), kp)
	now = now.Add(panelCertRecheck)
	if c, err := pc.GetCertificate(nil); err != nil || c == nil || c.Leaf.DNSNames[0] != "panel.example.org" {
		t.Fatalf("a bad renewal replaced the certificate in service: %v %v", c, err)
	}

	if _, err := LoadPanelCert(cp, filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("a missing key must not load")
	}
}

// End to end: a browser that trusts the certificate reaches the panel by its name over HTTPS, and
// the Host guard lets that name in without allowed_hosts.
func TestPanelHTTPSServesTheNameTheCertificateCarries(t *testing.T) {
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "key.pem")
	leaf := writePanelPair(t, cp, kp, "wayhop.example.org")
	pc, err := LoadPanelCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: &config.Config{}}
	guard := newHostDecider(s.allowedHosts, s.allowAnyHost)
	guard.tlsOnly = s.panelCertHosts
	if guard.allowConn("wayhop.example.org:8443", true) {
		t.Fatal("setup: the name is allowed before the certificate is handed over")
	}
	s.SetPanelCert(pc)
	if !guard.allowConn("wayhop.example.org:8443", true) || guard.allowConn("evil.example.net", true) {
		t.Fatal("the certificate's name must be allowed over TLS, and only it")
	}
	// Over plain HTTP the name is refused: a rebind by whoever holds its DNS needs no certificate.
	if guard.allowConn("wayhop.example.org:8443", false) {
		t.Fatal("the certificate's name was allowed over plain HTTP")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !requestHTTPS(r) {
			http.Error(w, "not over TLS", http.StatusInternalServerError)
			return
		}
		io.WriteString(w, "ok")
	}), TLSConfig: pc.TLSConfig()}
	go hs.Serve(tls.NewListener(ln, hs.TLSConfig))
	t.Cleanup(func() { hs.Close() })

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "wayhop.example.org"}}}
	resp, err := cl.Get("https://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != 200 || string(b) != "ok" {
		t.Fatalf("status %d body %q", resp.StatusCode, b)
	}
}
