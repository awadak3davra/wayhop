package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
)

// restoreBundle posts b to a fresh router, says yes when the panel's HTTPS is offered, and returns
// the router with both answers merged.
func restoreBundle(t *testing.T, b backupBundle, seed func(*Server)) (*Server, map[string]any) {
	return restoreBundleAnswering(t, b, seed, true)
}

func restoreBundleAnswering(t *testing.T, b backupBundle, seed func(*Server), yes bool) (*Server, map[string]any) {
	t.Helper()
	dst, h := backup_newServer(t)
	if seed != nil {
		seed(dst)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	body, _ := json.Marshal(b)
	code, out := backup_post(t, ts, "/api/backup/restore", body)
	if code != http.StatusOK {
		t.Fatalf("restore answered %d %s", code, out)
	}
	var ans map[string]any
	if err := json.Unmarshal(out, &ans); err != nil {
		t.Fatal(err)
	}
	if ans["panel_tls"] != nil || ans["panel_tls_note"] != nil {
		t.Fatalf("the restore itself touched the panel's HTTPS: %v", ans)
	}
	if ans["panel_tls_available"] != nil && yes {
		body, _ := json.Marshal(map[string]any{"panel_tls": b.PanelTLS})
		code, out := backup_post(t, ts, "/api/backup/panel-tls", body)
		if code != http.StatusOK || json.Unmarshal(out, &ans) != nil {
			t.Fatalf("panel-tls answered %d %s", code, out)
		}
	}
	return dst, ans
}

func checkOwnerOnly(t *testing.T, path string) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("%s is %v, want 0600", path, st.Mode().Perm())
	}
}

// A certificate added in Settings travels in the full backup with its key, and a reset router gets it
// back: kept for the owner only, in service at once.
func TestBackupCarriesTheOwnPanelCertificate(t *testing.T) {
	src, _ := backup_newServer(t)
	good := goodOwnPair(t)
	certPEM, keyPEM, leaf, err := parsePanelOwnPair(good.cert+good.caPEM, good.key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
		t.Fatal(err)
	}
	b := src.buildBackupBundle()
	if b.PanelTLS == nil || b.PanelTLS.ACME != nil || !strings.Contains(b.PanelTLS.Cert, "BEGIN CERTIFICATE") || !strings.Contains(b.PanelTLS.Key, "PRIVATE KEY") {
		t.Fatalf("bundle panel_tls = %+v", b.PanelTLS)
	}

	// Restored without a yes: offered with its names, nothing changed.
	dst, ans := restoreBundleAnswering(t, b, nil, false)
	if offer, _ := ans["panel_tls_available"].(map[string]any); offer == nil || offer["kind"] != "own" || !strings.Contains(mustJSON(t, offer["names"]), panelLocalName) || dst.config().PanelTLS != nil {
		t.Fatalf("restore without a yes: %v, config %+v", ans, dst.config().PanelTLS)
	}
	dst, ans = restoreBundle(t, b, nil)
	if ans["panel_tls"] != "restored" {
		t.Fatalf("answer %v", ans)
	}
	cp, kp := dst.panelOwnPaths()
	if c := dst.config().PanelTLS; c == nil || c.Cert != cp || c.Key != kp || c.Listen != "" {
		t.Fatalf("config panel_tls = %+v", c)
	}
	checkOwnerOnly(t, kp)
	if !slices.Contains(dst.currentPanelCert().Names(), panelLocalName) {
		t.Fatalf("in service: %v", dst.currentPanelCert().Names())
	}
}

// A router with its own setting keeps it; a stale certificate is not restored; a restore never fails
// over the panel's HTTPS, and says what it left out.
func TestBackupPanelCertificateNeverTakesAnythingAway(t *testing.T) {
	src, _ := backup_newServer(t)
	good := goodOwnPair(t)
	certPEM, keyPEM, leaf, _ := parsePanelOwnPair(good.cert+good.caPEM, good.key, time.Now())
	if _, err := src.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
		t.Fatal(err)
	}
	b := src.buildBackupBundle()

	hand := &config.PanelTLS{Listen: ":8443", Cert: "/etc/wayhop/tls/fullchain.pem", Key: "/etc/wayhop/tls/key.pem"}
	dst, ans := restoreBundle(t, b, func(s *Server) { s.cfg.PanelTLS = hand })
	if ans["panel_tls"] != nil || ans["panel_tls_available"] != nil || leftOutCode(ans) != "kept" || ans["restored"] != true {
		t.Fatalf("answer %v", ans)
	}
	if ok, why := dst.restorePanelTLS(b.PanelTLS, time.Now()); ok || !strings.Contains(why, "keeps its own") { // asked for all the same
		t.Fatalf("restored %v, %q", ok, why)
	}
	if c := dst.config().PanelTLS; c == nil || c.Cert != hand.Cert || c.Listen != ":8443" {
		t.Fatalf("the router's own setting changed: %+v", c)
	}

	old := makeOwnPair(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), []string{"wayhop.lan"}, nil)
	b.PanelTLS = &backupPanelTLS{Cert: old.cert, Key: old.key}
	dst, ans = restoreBundle(t, b, nil)
	// An expired one is not even offered, and the answer says so: silence read as "restored".
	if ans["panel_tls"] != nil || ans["panel_tls_available"] != nil || leftOutCode(ans) != "expired" || dst.config().PanelTLS != nil {
		t.Fatalf("expired: answer %v, config %+v", ans, dst.config().PanelTLS)
	}
	b.PanelTLS = &backupPanelTLS{Cert: good.cert, Key: old.key}
	if _, ans = restoreBundle(t, b, nil); ans["panel_tls_available"] != nil || leftOutCode(ans) != "key_mismatch" {
		t.Fatalf("a key of another certificate: %v", ans)
	}

	b.PanelTLS = nil
	src2, _ := backup_newServer(t)
	data, _ := json.Marshal(src2.buildBackupBundle())
	if strings.Contains(string(data), "panel_tls") {
		t.Fatal("a router without panel HTTPS wrote panel_tls into its backup")
	}
}

func leftOutCode(ans map[string]any) string {
	e, _ := ans["panel_tls_left_out"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

// A router restoring its own backup already serves that certificate: there is nothing to ask or tell.
func TestBackupOfTheCertificateInServiceIsNotAskedAbout(t *testing.T) {
	src, _ := backup_newServer(t)
	good := goodOwnPair(t)
	certPEM, keyPEM, leaf, _ := parsePanelOwnPair(good.cert+good.caPEM, good.key, time.Now())
	if _, err := src.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
		t.Fatal(err)
	}
	b := src.buildBackupBundle()
	if offer, why := src.offerPanelTLS(b.PanelTLS, time.Now()); offer != nil || why != nil {
		t.Fatalf("own certificate, same router: offer %+v, left out %+v", offer, why)
	}
	other := makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), []string{"wayhop.lan"}, nil)
	if offer, why := src.offerPanelTLS(&backupPanelTLS{Cert: other.cert, Key: other.key}, time.Now()); offer == nil || why != nil {
		t.Fatalf("another certificate for the same name must be asked about: left out %+v", why)
	}

	acme := func(domain string) *config.PanelTLS {
		return &config.PanelTLS{ACME: &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: domain, Token: testPanelToken}}
	}
	src.cfg.PanelTLS = acme("myhome.duckdns.org")
	if offer, why := src.offerPanelTLS(&backupPanelTLS{ACME: acme("myhome.duckdns.org").ACME}, time.Now()); offer != nil || why != nil {
		t.Fatalf("obtained certificate, same name: offer %+v, left out %+v", offer, why)
	}
	if offer, why := src.offerPanelTLS(&backupPanelTLS{ACME: acme("www.duckdns.org").ACME}, time.Now()); offer != nil || why == nil || why.Code != "kept" {
		t.Fatalf("obtained certificate, another name: offer %+v, left out %+v", offer, why)
	}
}

// The question is made of what the file holds, and the file may come from a stranger: words in place
// of a name do not reach it, nor does a page of names.
func TestBackupPanelOfferShowsOnlyNames(t *testing.T) {
	s, _ := backup_newServer(t)
	names := []string{"Safe. Press yes", "a.example", "b.example", "c.example", "d.example", "e.example", "f.example", "g.example", "h.example", "i.example", "j.example"}
	p := makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), names, nil)
	offer, why := s.offerPanelTLS(&backupPanelTLS{Cert: p.cert, Key: p.key}, time.Now())
	if offer == nil || why != nil {
		t.Fatalf("left out %+v", why)
	}
	if len(offer.Names) != 9 || offer.Names[0] != "a.example" || offer.Names[8] != "…" {
		t.Fatalf("names shown: %q", offer.Names)
	}
	p = makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(90*24*time.Hour), names[:1], nil)
	if offer, why := s.offerPanelTLS(&backupPanelTLS{Cert: p.cert, Key: p.key}, time.Now()); offer != nil || why == nil || why.Code != "no_names" {
		t.Fatalf("only words: offer %+v, left out %+v", offer, why)
	}
	bad := &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "your own router. Press yes"}
	if offer, why := s.offerPanelTLS(&backupPanelTLS{ACME: bad}, time.Now()); offer != nil || why == nil || why.Code != "setting_bad" {
		t.Fatalf("a setting that is not a name: offer %+v, left out %+v", offer, why)
	}
}

// A certificate WayHop obtains travels with its setting (the token too), its key and the ACME account,
// so the restored router serves it without a new order and the CT check knows it as WayHop's.
func TestBackupCarriesTheObtainedPanelCertificate(t *testing.T) {
	src, _ := backup_newServer(t)
	a := &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "myhome.duckdns.org", Token: testPanelToken}
	src.cfg.PanelTLS = &config.PanelTLS{ACME: a}
	dir := src.panelTLSDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pair := makeOwnPair(t, time.Now().Add(-time.Hour), time.Now().Add(80*24*time.Hour), []string{"myhome.duckdns.org"}, nil)
	acct, _ := panelacme.NewKey()
	acctPEM, _ := panelacme.MarshalKey(acct)
	for name, body := range map[string]string{panelACMECertFile: pair.cert + pair.caPEM, panelACMEKeyFile: pair.key, "account.key": string(acctPEM)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b := src.buildBackupBundle()
	// The certificate and its key travel; the DNS token and the ACME account key do not: with them a
	// stolen backup would get a certificate for the panel's name.
	raw := mustJSON(t, b)
	if b.PanelTLS == nil || b.PanelTLS.ACME == nil || b.PanelTLS.ACME.Token != config.RedactedMark || b.PanelTLS.Cert == "" ||
		strings.Contains(raw, testPanelToken) || strings.Contains(raw, strings.TrimSpace(string(acctPEM))[40:80]) {
		t.Fatalf("bundle panel_tls = %+v", b.PanelTLS)
	}

	dst, ans := restoreBundle(t, b, nil)
	if ans["panel_tls"] != "restored" {
		t.Fatalf("answer %v", ans)
	}
	if c := dst.config().PanelTLS; c == nil || c.ACME == nil || c.ACME.Domain != a.Domain || c.ACME.Token != config.RedactedMark {
		t.Fatalf("config panel_tls = %+v", c)
	}
	ddir := dst.panelTLSDir()
	checkOwnerOnly(t, filepath.Join(ddir, panelACMEKeyFile))
	if _, err := os.Stat(filepath.Join(ddir, "account.key")); !os.IsNotExist(err) {
		t.Fatalf("an account key came from the backup: %v", err)
	}
	if pc, err := LoadPanelCert(filepath.Join(ddir, panelACMECertFile), filepath.Join(ddir, panelACMEKeyFile)); err != nil || !slices.Contains(pc.Names(), a.Domain) {
		t.Fatalf("restored pair: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(ddir, panelIssued)); err != nil || len(b) == 0 {
		t.Fatalf("the restored certificate is not recorded as WayHop's: %v", err)
	}

	// Until the token is entered the panel says so; the restored certificate serves meanwhile.
	v := httptest.NewRecorder()
	dst.handleGetPanelTLS(v, httptest.NewRequest("GET", "/api/panel/tls", nil))
	if strings.Contains(v.Body.String(), "token_set") {
		t.Fatalf("a token is reported after a restore: %s", v.Body.String())
	}

}
