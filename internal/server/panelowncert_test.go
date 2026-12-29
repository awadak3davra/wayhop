package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// ownPair is a certificate from an operator's own CA, as they would paste it.
type ownPair struct {
	cert, caPEM, key string // PEM: the router's certificate, the CA's, the router's key
}

func makeOwnPair(t *testing.T, notBefore, notAfter time.Time, dns []string, ips []net.IP) ownPair {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Home CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: notBefore.Add(-time.Hour), NotAfter: notAfter.Add(time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "router"},
		DNSNames: dns, IPAddresses: ips, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return ownPair{
		cert:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		caPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		key:   string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})),
	}
}

func goodOwnPair(t *testing.T) ownPair {
	return makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour),
		[]string{"wayhop.lan"}, []net.IP{net.ParseIP("10.77.0.1")})
}

// panelOwnCertFor is a PanelCert from an own CA for these names and addresses.
func panelOwnCertFor(t *testing.T, dns []string, ips []net.IP) *PanelCert {
	t.Helper()
	p := makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), dns, ips)
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	if err := os.WriteFile(cp, []byte(p.cert+p.caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(p.key), 0o600); err != nil {
		t.Fatal(err)
	}
	pc, err := LoadPanelCert(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	return pc
}

// Every refusal names the field it is about and says why, before anything is kept.
func TestPanelOwnPairIsCheckedBeforeItIsKept(t *testing.T) {
	now := time.Now()
	good := goodOwnPair(t)
	other := goodOwnPair(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1 := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}))
	day := 24 * time.Hour
	expired := makeOwnPair(t, now.Add(-400*day), now.Add(-day), []string{"wayhop.lan"}, nil)
	future := makeOwnPair(t, now.Add(2*day), now.Add(300*day), []string{"wayhop.lan"}, nil)
	lapsing := makeOwnPair(t, now.Add(-300*day), now.Add(2*time.Hour), []string{"wayhop.lan"}, nil)
	bare := makeOwnPair(t, now.Add(-time.Hour), now.Add(300*day), nil, nil)
	junk := func(typ string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: []byte{1, 2, 3}}))
	}
	oldLocked := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3},
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-256-CBC,00"}}))
	for _, tc := range []struct {
		name, cert, key string
		field, code     string
	}{
		{"the certificate with its chain, and the key", good.cert + good.caPEM, good.key, "", ""},
		{"both in one text", good.cert + good.caPEM + good.key, "", "", ""},
		{"the two fields the other way round", good.key, good.cert, "", ""},
		{"nothing pasted", "", "", "cert", "cert_missing"},
		{"no key", good.cert, "", "key", "key_missing"},
		{"a key under a password", good.cert, junk("ENCRYPTED PRIVATE KEY"), "key", "key_encrypted"},
		{"a key that is not one", good.cert, junk("PRIVATE KEY"), "key", "key_bad"},
		{"another certificate's key", good.cert, other.key, "key", "key_mismatch"},
		{"an RSA key of another pair", good.cert, pkcs1, "key", "key_mismatch"},
		{"the chain first", good.caPEM + good.cert, good.key, "", ""},
		{"copied from an indented file", "    " + strings.ReplaceAll(good.cert, "\n", "\n    "), "\t" + strings.ReplaceAll(good.key, "\n", "\n\t"), "", ""},
		{"in one line", strings.ReplaceAll(good.cert+good.caPEM, "\n", " "), strings.ReplaceAll(good.key, "\n", " "), "", ""},
		{"a JSON value", strings.ReplaceAll(good.cert, "\n", `\n`), strings.ReplaceAll(good.key, "\n", `\n`), "", ""},
		{"an old key under a password", good.cert, oldLocked, "key", "key_encrypted"},
		{"a certificate that is not one", junk("CERTIFICATE"), good.key, "cert", "cert_bad"},
		{"expired", expired.cert, expired.key, "cert", "expired"},
		{"not valid yet", future.cert, future.key, "cert", "not_yet"},
		{"lapsing within the day", lapsing.cert, lapsing.key, "cert", "expiring"},
		{"no address at all", bare.cert, bare.key, "cert", "no_names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			certPEM, keyPEM, leaf, err := parsePanelOwnPair(tc.cert, tc.key, now)
			if tc.code == "" {
				if err != nil || leaf == nil || !strings.HasPrefix(string(keyPEM), "-----BEGIN PRIVATE KEY-----") ||
					strings.Count(string(certPEM), "BEGIN CERTIFICATE") != strings.Count(tc.cert+tc.key, "BEGIN CERTIFICATE") {
					t.Fatalf("refused or mangled: %v", err)
				}
				return
			}
			e, ok := err.(*panelOwnError)
			if !ok || e.Field != tc.field || e.Code != tc.code || e.Msg == "" {
				t.Fatalf("got %#v, want %s at %s", err, tc.code, tc.field)
			}
			if (tc.code == "expired" || tc.code == "not_yet" || tc.code == "expiring") && e.At.IsZero() {
				t.Fatal("a dated refusal without its date")
			}
		})
	}
}

// What only some systems refuse: a kind of key or certificate no browser takes is refused, one that only
// Apple's devices do not take is kept and named. A key from a binary file is labelled by the page, which
// does not tell its format.
func TestPanelOwnCertKindsBrowsersTake(t *testing.T) {
	now := time.Now()
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	pair := func(curve elliptic.Curve, days int, eku []x509.ExtKeyUsage, marshal func(*ecdsa.PrivateKey) ([]byte, error)) (string, string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"wayhop.lan"}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(-time.Hour).AddDate(0, 0, days), ExtKeyUsage: eku}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		kb, err := marshal(key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
	}
	pkcs8 := func(k *ecdsa.PrivateKey) ([]byte, error) { return x509.MarshalPKCS8PrivateKey(k) }
	for _, tc := range []struct {
		name    string
		curve   elliptic.Curve
		days    int
		eku     []x509.ExtKeyUsage
		marshal func(*ecdsa.PrivateKey) ([]byte, error)
		code    string
		apple   []string
	}{
		{"P-256, 825 days", elliptic.P256(), 825, server, pkcs8, "", nil},
		{"P-384, its key in the EC format", elliptic.P384(), 90, server, x509.MarshalECPrivateKey, "", nil},
		{"P-521", elliptic.P521(), 90, server, pkcs8, "key_weak", nil},
		{"P-224", elliptic.P224(), 90, server, pkcs8, "key_weak", nil},
		{"for a client", elliptic.P256(), 90, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, pkcs8, "not_server", nil},
		{"for anything", elliptic.P256(), 90, []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, pkcs8, "", []string{"purpose"}},
		{"ten years, no purpose", elliptic.P256(), 3650, nil, pkcs8, "", []string{"days", "purpose"}},
	} {
		cert, key := pair(tc.curve, tc.days, tc.eku, tc.marshal)
		_, _, leaf, err := parsePanelOwnPair(cert, key, now)
		var e *panelOwnError
		if errors.As(err, &e); tc.code != "" {
			if e == nil || e.Code != tc.code {
				t.Errorf("%s: got %v, want %s", tc.name, err, tc.code)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		} else if got := panelAppleRefuses(leaf); !slices.Equal(got, tc.apple) {
			t.Errorf("%s: Apple refuses for %v, want %v", tc.name, got, tc.apple)
		}
	}
}

// ownTestServer is a router with a config file and no panel HTTPS, whose LAN address is 10.77.0.1.
func ownTestServer(t *testing.T, tlsSetting *config.PanelTLS) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c := config.Default()
	c.PanelTLS = tlsSetting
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
	p.keenetic = func() bool { return false }
	p.ctSearch = nil
	if err := os.Mkdir(p.hosts.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	t.Cleanup(func() { systemPanelIfaces = old })
	return s, dir
}

func putOwn(s *Server, cert, key string) *httptest.ResponseRecorder {
	b, _ := json.Marshal(panelOwnRequest{Cert: cert, Key: key})
	w := httptest.NewRecorder()
	s.handlePutPanelOwnCert(w, httptest.NewRequest("PUT", "/api/panel/tls/cert", strings.NewReader(string(b))))
	return w
}

// Added in Settings: kept in tls/ for the owner only, in service at once and after a restart, wayhop.lan
// answered by the router's DNS, a plain page offered the address the certificate carries. A refused
// pair changes nothing. Removed: plain HTTP again, and the files and the DNS record go.
func TestPanelOwnCertAddedServedAndRemoved(t *testing.T) {
	s, dir := ownTestServer(t, nil)
	good := goodOwnPair(t)

	w := putOwn(s, good.cert+good.caPEM, good.key)
	var v panelTLSView
	if err := json.Unmarshal(w.Body.Bytes(), &v); w.Code != http.StatusOK || err != nil {
		t.Fatalf("PUT answered %d %s", w.Code, w.Body.String())
	}
	if v.Mode != "own" || !slices.Equal(v.Covers, []string{"wayhop.lan", "10.77.0.1"}) || v.NotAfter.IsZero() ||
		!slices.Equal(v.IPs, []string{"10.77.0.1"}) {
		t.Fatalf("view %+v", v)
	}
	certPath, keyPath := filepath.Join(dir, "tls", panelOwnCertFile), filepath.Join(dir, "tls", panelOwnKeyFile)
	for _, p := range []string{certPath, keyPath} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	if s.currentPanelCert() == nil {
		t.Fatal("not in service")
	}
	// A restart reads the same pair through config.json's cert and key.
	reloaded, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil || reloaded.PanelTLS == nil || reloaded.PanelTLS.Cert != certPath || reloaded.PanelTLS.Key != keyPath {
		t.Fatalf("config after a restart: %+v %v", reloaded.PanelTLS, err)
	}
	if _, err := LoadPanelCert(reloaded.PanelTLS.Cert, reloaded.PanelTLS.Key); err != nil {
		t.Fatal(err)
	}

	// The router's DNS answers wayhop.lan, and the plain page is offered the address it came to.
	s.panelACMETick(context.Background(), false)
	hosts, _ := os.ReadFile(filepath.Join(dir, "hosts", panelHostsFile))
	if !strings.Contains(string(hosts), "10.77.0.1") || !strings.Contains(string(hosts), "wayhop.lan") {
		t.Fatalf("hosts: %q", hosts)
	}
	if !slices.Contains(s.allowedHosts(), "wayhop.lan") {
		t.Fatal("wayhop.lan is refused at the door")
	}
	aw := httptest.NewRecorder()
	s.handlePanelHTTPS(aw, upgradeRequest("GET", "/api/panel/https", "10.77.0.1:8088", "10.77.0.1:8088", false))
	var ans panelHTTPSAnswer
	if err := json.Unmarshal(aw.Body.Bytes(), &ans); err != nil || ans.URL != "https://10.77.0.1:8088" {
		t.Fatalf("offered %s", aw.Body.String())
	}

	// A refused pair: said at its field, and the certificate in service stays.
	inService := s.currentPanelCert()
	stale := makeOwnPair(t, time.Now().Add(-400*24*time.Hour), time.Now().Add(-time.Hour), []string{"wayhop.lan"}, nil)
	w = putOwn(s, stale.cert, stale.key)
	var refusal map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &refusal)
	if w.Code != http.StatusBadRequest || refusal["field"] != "cert" || refusal["code"] != "expired" || refusal["at"] == nil {
		t.Fatalf("refusal %d %s", w.Code, w.Body.String())
	}
	if s.currentPanelCert() != inService {
		t.Fatal("a refused pair replaced the one in service")
	}

	// The certificate WayHop obtains cannot be switched on over it.
	b, _ := json.Marshal(map[string]any{"provider": config.PanelACMEDuckDNS, "domain": "myhome.duckdns.org", "token": testPanelToken})
	pw := httptest.NewRecorder()
	s.handlePutPanelTLS(pw, httptest.NewRequest("PUT", "/api/panel/tls", strings.NewReader(string(b))))
	if pw.Code != http.StatusConflict || !strings.Contains(pw.Body.String(), "Remove your own certificate first.") {
		t.Fatalf("switching ACME on over it: %d %s", pw.Code, pw.Body.String())
	}

	// A replacement is served at once.
	next := makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour), []string{"wayhop.lan", "router.home"}, nil)
	if w := putOwn(s, next.cert, next.key); w.Code != http.StatusOK {
		t.Fatalf("replace: %d %s", w.Code, w.Body.String())
	}
	if names := s.currentPanelCert().Names(); !slices.Contains(names, "router.home") {
		t.Fatalf("in service: %v", names)
	}

	dw := httptest.NewRecorder()
	s.handleDeletePanelOwnCert(dw, httptest.NewRequest("DELETE", "/api/panel/tls/cert", nil))
	if err := json.Unmarshal(dw.Body.Bytes(), &v); dw.Code != http.StatusOK || err != nil || v.Mode != "off" {
		t.Fatalf("DELETE answered %d %s", dw.Code, dw.Body.String())
	}
	if s.currentPanelCert() != nil || s.config().PanelTLS != nil {
		t.Fatal("still in service after removal")
	}
	for _, p := range []string{certPath, keyPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s left behind: %v", p, err)
		}
	}
	s.panelACMETick(context.Background(), false)
	if hosts, _ := os.ReadFile(filepath.Join(dir, "hosts", panelHostsFile)); strings.Contains(string(hosts), "wayhop.lan") {
		t.Fatalf("the DNS record stayed: %q", hosts)
	}
	aw = httptest.NewRecorder()
	s.handlePanelHTTPS(aw, upgradeRequest("GET", "/api/panel/https", "10.77.0.1:8088", "10.77.0.1:8088", false))
	if strings.Contains(aw.Body.String(), "https://") {
		t.Fatalf("still offered: %s", aw.Body.String())
	}
}

// A certificate WayHop obtains, or one named in config.json by hand, is not replaced from the form.
func TestPanelOwnCertLeavesOtherSettingsAlone(t *testing.T) {
	good := goodOwnPair(t)
	acme := &config.PanelTLS{ACME: &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "myhome.duckdns.org", Token: testPanelToken}}
	hand := &config.PanelTLS{Cert: "/etc/ssl/panel.pem", Key: "/etc/ssl/panel.key"}
	for _, setting := range []*config.PanelTLS{acme, hand} {
		s, _ := ownTestServer(t, setting)
		if w := putOwn(s, good.cert, good.key); w.Code != http.StatusConflict {
			t.Fatalf("PUT over %+v: %d %s", setting, w.Code, w.Body.String())
		}
		dw := httptest.NewRecorder()
		s.handleDeletePanelOwnCert(dw, httptest.NewRequest("DELETE", "/api/panel/tls/cert", nil))
		if dw.Code != http.StatusConflict || s.config().PanelTLS == nil {
			t.Fatalf("DELETE over %+v: %d", setting, dw.Code)
		}
	}
}

// Room for the pair and none for the setting: the upload is refused, and the private key does not stay on
// the router. A pair in service stays when the next one is refused.
func TestPanelOwnCertRefusedLeavesNoKey(t *testing.T) {
	good := goodOwnPair(t)
	for _, inService := range []bool{false, true} {
		s, dir := ownTestServer(t, nil)
		certPath, keyPath := s.panelOwnPaths()
		if inService {
			if w := putOwn(s, good.cert, good.key); w.Code != http.StatusOK {
				t.Fatalf("PUT answered %d %s", w.Code, w.Body.String())
			}
		}
		conf := filepath.Join(dir, "config.json")
		if err := os.Remove(conf); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(conf, "in-the-way"), 0o700); err != nil {
			t.Fatal(err)
		}
		next := goodOwnPair(t)
		if w := putOwn(s, next.cert, next.key); w.Code != http.StatusInternalServerError {
			t.Fatalf("PUT without a place for the setting answered %d %s", w.Code, w.Body.String())
		}
		for _, p := range []string{certPath, keyPath} {
			if _, err := os.Stat(p); inService != (err == nil) {
				t.Errorf("in service before: %v, %s after the refusal: %v", inService, filepath.Base(p), err)
			}
		}
		if on := s.config().PanelTLS != nil; on != inService {
			t.Errorf("HTTPS is on: %v, was %v", on, inService)
		}
	}
}
