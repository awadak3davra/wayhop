package server

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"wayhop/internal/panelacme"
)

// panelView is GET /api/panel/tls as the page reads it.
func panelView(t *testing.T, s *Server, r *http.Request) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleGetPanelTLS(w, r)
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("%v: %s", err, w.Body)
	}
	return v
}

// A power cut can leave an empty account key. The account is only a name at the authority: a new key
// makes a new one, where an error here would end renewal for good.
func TestPanelRenewalSurvivesADamagedAccountKey(t *testing.T) {
	s, dir := acmeTestServer(t)
	calls := 0
	s.panelACMEState().obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	path := filepath.Join(dir, "tls", "account.key")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s.panelACMETick(context.Background(), false)
	if s.currentPanelCert() == nil {
		t.Fatalf("no certificate after a damaged account key: %q", s.panelACMEStatus().LastError)
	}
	if b, _ := os.ReadFile(path); len(b) == 0 {
		t.Fatal("the damaged account key is still there")
	}
}

// Switched off while a round waits for the DNS provider: the round must not put the certificate back.
func TestPanelRoundDoesNotUndoTheSwitchOff(t *testing.T) {
	s, _ := acmeTestServer(t)
	old := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br-lan", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	t.Cleanup(func() { systemPanelIfaces = old })
	calls := 0
	p := s.panelACMEState()
	p.obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	s.panelACMETick(context.Background(), false)
	if s.currentPanelCert() == nil {
		t.Fatal("no certificate to begin with")
	}
	s.cfg.PanelTLS.ACME.PublishLAN = true
	p.publish = func(context.Context, config.PanelACME, []net.IP) error {
		w := httptest.NewRecorder()
		s.handlePutPanelTLS(w, httptest.NewRequest("PUT", "/api/panel/tls", strings.NewReader(`{"provider":""}`)))
		if w.Code != http.StatusOK {
			t.Errorf("switch off = %d %s", w.Code, w.Body)
		}
		return errors.New("the provider hangs")
	}
	s.panelACMETick(context.Background(), false)
	if s.config().PanelTLS != nil || s.currentPanelCert() != nil {
		t.Fatal("HTTPS is off in Settings and the certificate is back in service")
	}
}

// The new pair cannot be written whole (a full flash): the pair on disk stays the old one, or the next
// start would find a new key beside the old certificate and serve none.
func TestPanelPairOnDiskStaysWholeWhenOneFileFails(t *testing.T) {
	s, dir := acmeTestServer(t)
	calls := 0
	s.panelACMEState().obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	s.panelACMETick(context.Background(), false)
	certPath, keyPath := filepath.Join(dir, "tls", "fullchain.pem"), filepath.Join(dir, "tls", "key.pem")
	if _, err := LoadPanelCert(certPath, keyPath); err != nil {
		t.Fatal(err)
	}
	// A directory where the staged certificate goes makes that write fail.
	if err := os.Mkdir(certPath+panelStaged, 0o700); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(panelManualRenewMinAge + time.Hour) // a certificate only days old is not ordered again
	s.panelACMEState().now = func() time.Time { return later }
	s.panelACMETick(context.Background(), true)
	if s.panelACMEStatus().LastError == "" {
		t.Fatal("the failed write is not reported")
	}
	if _, err := LoadPanelCert(certPath, keyPath); err != nil {
		t.Fatalf("the pair on disk no longer matches: %v", err)
	}
}

// With no room for the answer nothing is ordered: Let's Encrypt gives five certificates a week for a name.
func TestPanelOrdersNothingWithoutRoomForIt(t *testing.T) {
	s, _ := acmeTestServer(t)
	calls := 0
	s.panelACMEState().obtain = fakeObtain(t, time.Now, 90*24*time.Hour, &calls)
	old := panelFreeBytes
	panelFreeBytes = func(string) (uint64, bool) { return 8 << 10, true }
	t.Cleanup(func() { panelFreeBytes = old })
	s.panelACMETick(context.Background(), false)
	if calls != 0 || !strings.Contains(s.panelACMEStatus().LastError, "free space") {
		t.Fatalf("calls = %d, said %q", calls, s.panelACMEStatus().LastError)
	}
}

// An authority that answers a window in the past for every certificate, the new one too, gets one
// order a day, not one a round.
func TestPanelRenewalWindowOrdersOnceADay(t *testing.T) {
	s, _ := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	p.now = func() time.Time { return now }
	calls := 0
	p.obtain = fakeObtain(t, p.now, 90*24*time.Hour, &calls)
	p.renewalInfo = func(context.Context, *x509.Certificate) (panelacme.RenewalWindow, error) {
		return panelacme.RenewalWindow{Start: now.Add(-48 * time.Hour), End: now.Add(-24 * time.Hour), RetryAfter: time.Hour}, nil
	}
	for range 48 {
		s.panelACMETick(context.Background(), false)
		now = now.Add(time.Hour)
	}
	if calls > 3 {
		t.Fatalf("%d orders in two days", calls)
	}
}

// Files that could not be used at start (a disk mounted late, an empty file after a power cut) go into
// service once they can, with no restart; until then Settings says what is wrong.
func TestPanelFilesAreTriedAgainAndTheReasonIsShown(t *testing.T) {
	pair := goodOwnPair(t)
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	s, _ := ownTestServer(t, &config.PanelTLS{Cert: cp, Key: kp})
	get := func() map[string]any { return panelView(t, s, httptest.NewRequest("GET", "/api/panel/tls", nil)) }
	if v := get(); v["problem"] != "unreadable" || v["problem_detail"] == nil {
		t.Fatalf("missing files are not explained: %v", v)
	}
	// http://wayhop.lan keeps working meanwhile, and KeeneticOS's saved records are not touched.
	p := s.panelACMEState()
	p.keenetic = func() bool { return true }
	p.ndm = &panelNDMHost{managed: []string{"wayhop.lan"}, loaded: true, read: func(context.Context) (string, error) {
		t.Error("NDM was asked while the certificate cannot be read")
		return "", nil
	}}
	s.panelACMETick(context.Background(), false)
	p.keenetic = func() bool { return false }
	if b, _ := os.ReadFile(filepath.Join(p.hosts.dir, panelHostsFile)); !strings.Contains(string(b), "10.77.0.1 wayhop.lan") {
		t.Errorf("wayhop.lan is not answered while the files cannot be used: %q", b)
	}
	if !slices.Contains(s.allowedHosts(), "wayhop.lan") {
		t.Error("http://wayhop.lan is refused while the files cannot be used")
	}
	write := func(p ownPair) {
		for path, text := range map[string]string{cp: p.cert, kp: p.key} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(pair)
	s.panelACMETick(context.Background(), false)
	if s.currentPanelCert() == nil {
		t.Fatal("the files are good again and not in service")
	}
	if v := get(); v["problem"] != nil {
		t.Fatalf("a certificate in service has a problem: %v", v)
	}
	for want, p := range map[string]ownPair{
		"expired": makeOwnPair(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), []string{"wayhop.lan"}, nil),
		"not_yet": makeOwnPair(t, time.Now().Add(48*time.Hour), time.Now().Add(96*time.Hour), []string{"wayhop.lan"}, nil),
	} {
		write(p)
		s.SetPanelCert(nil)
		s.panelACMETick(context.Background(), false)
		if v := get(); v["problem"] != want {
			t.Errorf("problem = %v, want %s", v["problem"], want)
		}
	}
}

// signedBy is a certificate for wayhop.lan over key, and the key, as PEM.
func signedBy(t *testing.T, key crypto.Signer) (cert, keyPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "router"}, DNSNames: []string{"wayhop.lan"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
}

// A key no browser accepts is refused when it is added, not shown as a certificate in service.
func TestPanelOwnPairRefusesAKeyBrowsersDoNotTake(t *testing.T) {
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	long, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		key  crypto.Signer
		code string
	}{{"rsa 1024", short, "key_weak"}, {"ed25519", ed, "key_weak"}, {"rsa 2048", long, ""}} {
		cert, key := signedBy(t, c.key)
		_, _, _, err := parsePanelOwnPair(cert, key, time.Now())
		var e *panelOwnError
		if errors.As(err, &e); c.code == "" && err != nil || c.code != "" && (e == nil || e.Code != c.code || e.Field != "key") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// The page that switched HTTPS off came over HTTPS: it is told the plain address to go to.
func TestPanelTellsAnHTTPSPageItsPlainAddress(t *testing.T) {
	s, _ := ownTestServer(t, nil)
	s.cfg.Listen = ":8088"
	for _, c := range []struct {
		local string
		tls   bool
		want  any
	}{
		{"10.77.0.1:8088", true, "http://10.77.0.1:8088"},
		{"10.77.0.1:8443", true, "http://10.77.0.1:8088"}, // the HTTPS-only port
		{"[fd00::1]:8088", true, "http://[fd00::1]:8088"},
		{"10.77.0.1:8088", false, nil},
	} {
		v := panelView(t, s, upgradeRequest("GET", "/api/panel/tls", "wayhop.lan:8088", c.local, c.tls))
		if v["plain_url"] != c.want {
			t.Errorf("%s tls=%v: plain_url = %v, want %v", c.local, c.tls, v["plain_url"], c.want)
		}
	}
}
