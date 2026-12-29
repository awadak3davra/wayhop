package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"wayhop/internal/config"
)

// panelowncert.go is the operator's own certificate, added in Settings: the PEM text of a certificate
// (with its chain) and of its private key, pasted or read from a file by the browser. WayHop checks
// the pair, keeps it in tls/ beside config.json and serves it the way it serves files named in
// config.json (panel_tls cert and key point at these two): in service at once, kept over restarts.
//
// It suits a certificate from the operator's own CA, issued for wayhop.lan and the router's LAN
// addresses. A device that trusts that CA moves to https by itself (panelupgrade.go); any other stays
// on plain HTTP and sees no warning, because nothing sends it to the HTTPS address unless its probe
// succeeds. Removing the certificate leaves the panel on plain HTTP.

const (
	panelOwnCertFile = "own-cert.pem"
	panelOwnKeyFile  = "own-key.pem"
	// panelOwnMaxPEM bounds each pasted text: a chain of a few certificates is a few KiB.
	panelOwnMaxPEM = 64 << 10
)

// panelOwnRequest is PUT /api/panel/tls/cert. Key may be empty when Cert holds both.
type panelOwnRequest struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// panelOwnError is a refusal shown at one field of the form. Code and At let the page say it in the
// reader's language with the date in their format; Msg is the same in English, for scripts.
type panelOwnError struct {
	Field string    `json:"field"` // "cert" or "key"
	Code  string    `json:"code"`
	At    time.Time `json:"at,omitzero"`
	Msg   string    `json:"error"`
}

func (e *panelOwnError) Error() string { return e.Msg }

func ownRefusal(field, code, msg string) *panelOwnError {
	return &panelOwnError{Field: field, Code: code, Msg: msg}
}

// panelOwnPaths is where a certificate added in Settings is kept, "" without a config directory.
func (s *Server) panelOwnPaths() (cert, key string) {
	dir := s.panelTLSDir()
	if dir == "" {
		return "", ""
	}
	return filepath.Join(dir, panelOwnCertFile), filepath.Join(dir, panelOwnKeyFile)
}

// panelIsOwn reports whether t serves a certificate added in Settings (paths from panelOwnPaths).
func panelIsOwn(t *config.PanelTLS, certPath, keyPath string) bool {
	return t != nil && t.ACME == nil && certPath != "" && t.Cert == certPath && t.Key == keyPath
}

// parsePanelOwnPair checks a pasted pair and returns it as WayHop keeps it: the certificates in the
// order given, and the key as PKCS #8. The certificate the key belongs to is the router's own and comes
// first, wherever it was in the text; the rest is the chain.
func parsePanelOwnPair(certText, keyText string, now time.Time) (certPEM, keyPEM []byte, leaf *x509.Certificate, err error) {
	// Either field may hold both (one file with the certificate and the key), or the two the other
	// way round: the certificates come from the certificate field when it has any, the key from the
	// key field when it has one.
	certs, ck, ce := scanPanelPEM(certText)
	kc, keyBlock, encrypted := scanPanelPEM(keyText)
	if len(certs) == 0 {
		certs = kc
	}
	if keyBlock == nil {
		keyBlock, encrypted = ck, encrypted || ce
	}
	if len(certs) == 0 {
		return nil, nil, nil, ownRefusal("cert", "cert_missing",
			"No certificate found. Paste the text that starts with -----BEGIN CERTIFICATE-----, or pick the certificate file.")
	}
	if keyBlock == nil {
		if encrypted {
			return nil, nil, nil, ownRefusal("key", "key_encrypted", "The private key is protected by a password. Export it without one.")
		}
		return nil, nil, nil, ownRefusal("key", "key_missing",
			"No private key found. Paste the text that starts with -----BEGIN PRIVATE KEY-----, or pick the key file.")
	}
	if _, err := x509.ParseCertificate(certs[0]); err != nil {
		return nil, nil, nil, ownRefusal("cert", "cert_bad", "The certificate could not be read.")
	}
	key, err := parsePanelOwnKey(keyBlock)
	if err != nil {
		return nil, nil, nil, ownRefusal("key", "key_bad", "The private key could not be read.")
	}
	i := slices.IndexFunc(certs, func(der []byte) bool { return certHasKey(der, key) })
	if i < 0 {
		return nil, nil, nil, ownRefusal("key", "key_mismatch", "This key does not belong to the certificate.")
	}
	certs = slices.Concat(certs[i:i+1], certs[:i], certs[i+1:])
	if leaf, err = x509.ParseCertificate(certs[0]); err != nil {
		return nil, nil, nil, ownRefusal("cert", "cert_bad", "The certificate could not be read.")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, ownRefusal("key", "key_bad", "The private key could not be read.")
	}
	var cb bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&cb, &pem.Block{Type: "CERTIFICATE", Bytes: c})
	}
	certPEM, keyPEM = cb.Bytes(), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, nil, nil, ownRefusal("key", "key_mismatch", "This key does not belong to the certificate.")
	}
	if !panelKeyForBrowsers(key) {
		return nil, nil, nil, ownRefusal("key", "key_weak",
			"Browsers do not accept this kind of key. Make one with RSA of 2048 bits or more, or EC P-256.")
	}
	switch {
	case now.Before(leaf.NotBefore):
		e := ownRefusal("cert", "not_yet", "The certificate is not valid yet: it starts on "+leaf.NotBefore.UTC().Format(time.DateOnly)+".")
		e.At = leaf.NotBefore
		return nil, nil, nil, e
	case !now.Before(leaf.NotAfter):
		e := ownRefusal("cert", "expired", "The certificate expired on "+leaf.NotAfter.UTC().Format(time.DateOnly)+".")
		e.At = leaf.NotAfter
		return nil, nil, nil, e
	case leaf.NotAfter.Sub(now) < panelCertMinLeft:
		e := ownRefusal("cert", "expiring", "The certificate expires on "+leaf.NotAfter.UTC().Format(time.DateOnly)+", in less than a day.")
		e.At = leaf.NotAfter
		return nil, nil, nil, e
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, nil, nil, ownRefusal("cert", "no_names",
			"The certificate names no address (it has no Subject Alternative Name), so browsers will not accept it.")
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !certForServer(leaf) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, nil, nil, ownRefusal("cert", "not_server",
			"This certificate is not for a web server (its extendedKeyUsage has no serverAuth), so browsers will not accept it.")
	}
	return certPEM, keyPEM, leaf, nil
}

// certHasKey reports whether the certificate der carries key's public half.
func certHasKey(der []byte, key any) bool {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return false
	}
	priv, ok := key.(crypto.Signer)
	if !ok {
		return false
	}
	pub, ok := priv.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && pub.Equal(c.PublicKey)
}

// certForServer reports whether leaf says it is for a web server (extendedKeyUsage serverAuth).
func certForServer(leaf *x509.Certificate) bool {
	return slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
}

// panelAppleRefuses is why iPhone, iPad and Mac do not accept leaf, though other systems do:
// "days", valid for more than 825 days, and "purpose", no serverAuth in its extendedKeyUsage
// (Apple, "Requirements for trusted certificates"). The panel stays on http there, and nothing else says why.
func panelAppleRefuses(leaf *x509.Certificate) []string {
	var out []string
	if leaf.NotAfter.Sub(leaf.NotBefore) > 825*24*time.Hour {
		out = append(out, "days")
	}
	if !certForServer(leaf) {
		out = append(out, "purpose")
	}
	return out
}

// pemMark is a BEGIN or END line with the white space around it.
var pemMark = regexp.MustCompile(`\s*(-----(?:BEGIN|END) [A-Z0-9 ]+-----)\s*`)

// tidyPEM puts each BEGIN and END on a line of its own, at its start: text copied from an indented file,
// a messenger or a JSON value comes indented, in one line or with "\n" spelled out, and the PEM reader
// takes such a text for one with no certificate in it.
func tidyPEM(text string) string {
	return pemMark.ReplaceAllString(strings.ReplaceAll(text, `\n`, "\n"), "\n$1\n")
}

// scanPanelPEM picks the certificates and the first unencrypted private key out of text; encrypted
// reports a key protected by a password.
func scanPanelPEM(text string) (certs [][]byte, key *pem.Block, encrypted bool) {
	rest := []byte(tidyPEM(text))
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return certs, key, encrypted
		}
		switch {
		case b.Type == "CERTIFICATE":
			certs = append(certs, b.Bytes)
		case key == nil && strings.HasSuffix(b.Type, "PRIVATE KEY"):
			if b.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED") {
				encrypted = true
			} else {
				key = b
			}
		}
	}
}

// parsePanelOwnKey reads the key formats openssl and the usual tools write.
func parsePanelOwnKey(b *pem.Block) (any, error) {
	switch b.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(b.Bytes)
	}
	key, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err == nil {
		return key, nil
	}
	// The page labels a key from a binary file "PRIVATE KEY" whatever its format.
	if k, e := x509.ParsePKCS1PrivateKey(b.Bytes); e == nil {
		return k, nil
	}
	if k, e := x509.ParseECPrivateKey(b.Bytes); e == nil {
		return k, nil
	}
	return nil, err
}

// panelKeyForBrowsers reports a key a browser accepts in a server's certificate: RSA below 2048 bits is
// refused by phones and newer systems (below 1024 the handshake itself fails), Ed25519 by the browsers, and
// an EC key off P-256 and P-384 by Chrome and what is built on it (ERR_SSL_VERSION_OR_CIPHER_MISMATCH).
func panelKeyForBrowsers(key any) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k.N.BitLen() >= 2048
	case *ecdsa.PrivateKey:
		return k.Curve == elliptic.P256() || k.Curve == elliptic.P384()
	}
	return false
}

// panelCovers is which of the panel's own addresses leaf is valid for: wayhop.lan and the router's
// LAN addresses, in that order.
func panelCovers(leaf *x509.Certificate, lan []net.IP) []string {
	if leaf == nil {
		return nil
	}
	var out []string
	if leaf.VerifyHostname(panelLocalName) == nil {
		out = append(out, panelLocalName)
	}
	for _, ip := range lan {
		if slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
			out = append(out, ip.String())
		}
	}
	return out
}

// writeOwnRefusal answers a refused upload.
func writeOwnRefusal(w http.ResponseWriter, err error) bool {
	var e *panelOwnError
	if !errors.As(err, &e) {
		return false
	}
	writeJSON(w, http.StatusBadRequest, e)
	return true
}

// handlePutPanelOwnCert is PUT /api/panel/tls/cert: check the pair, keep it, serve it.
func (s *Server) handlePutPanelOwnCert(w http.ResponseWriter, r *http.Request) {
	var req panelOwnRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*panelOwnMaxPEM)).Decode(&req); err != nil {
		if writeBodyTooLarge(w, err, "the certificate and key") {
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	for _, f := range []struct{ field, text string }{{"cert", req.Cert}, {"key", req.Key}} {
		if len(f.text) > panelOwnMaxPEM {
			writeOwnRefusal(w, ownRefusal(f.field, "too_long", "This text is too long for a certificate or a key."))
			return
		}
	}
	certPEM, keyPEM, leaf, err := parsePanelOwnPair(req.Cert, req.Key, time.Now())
	if err != nil {
		if !writeOwnRefusal(w, err) {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if status, err := s.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
		writeErr(w, status, err.Error())
		return
	}
	s.handleGetPanelTLS(w, r)
}

// panelOwnConflict is a refusal the page shows as it is (page-api.js PANEL_OWN_CONFLICTS matches the
// sentence word for word, full stop included).
type panelOwnConflict string

func (e panelOwnConflict) Error() string { return string(e) }

// installPanelOwn keeps a pair parsePanelOwnPair accepted in tls/ (owner only) and puts it in service,
// as the Settings form and a restored backup do. A certificate WayHop obtains, or one named by hand
// in config.json, is not replaced. The status is the HTTP answer for a failure.
func (s *Server) installPanelOwn(certPEM, keyPEM []byte, leaf *x509.Certificate) (int, error) {
	certPath, keyPath := s.panelOwnPaths()
	if certPath == "" {
		return http.StatusConflict, errors.New("this router keeps no settings on disk")
	}
	s.panelOwnMu.Lock()
	defer s.panelOwnMu.Unlock()
	if cur := s.config().PanelTLS; cur != nil && !panelIsOwn(cur, certPath, keyPath) {
		if cur.ACME != nil {
			return http.StatusConflict, panelOwnConflict("Switch off the certificate WayHop obtains first.")
		}
		return http.StatusConflict, errors.New("this router serves a certificate set by hand in config.json (panel_tls cert and key): change it there")
	}
	err := os.MkdirAll(filepath.Dir(certPath), 0o700)
	if err == nil {
		err = replacePanelPair(certPath, certPEM, 0o600, keyPath, keyPEM)
	}
	var pc *PanelCert
	if err == nil {
		pc, err = LoadPanelCert(certPath, keyPath)
	}
	if err != nil {
		s.dropUnusedPanelOwn(certPath, keyPath)
		return http.StatusInternalServerError, errors.New("the certificate could not be kept: " + err.Error())
	}
	s.cfgMu.Lock()
	cur := s.cfg.PanelTLS
	if cur != nil && !panelIsOwn(cur, certPath, keyPath) {
		s.cfgMu.Unlock()
		s.dropUnusedPanelOwn(certPath, keyPath)
		return http.StatusConflict, errors.New("the panel's HTTPS setting changed meanwhile: reload the page")
	}
	next := &config.PanelTLS{Cert: certPath, Key: keyPath}
	if cur != nil {
		next.Listen = cur.Listen
	}
	s.cfg.PanelTLS = next
	if err := s.cfg.Save(); err != nil {
		s.cfg.PanelTLS = cur
		s.cfgMu.Unlock()
		s.dropUnusedPanelOwn(certPath, keyPath)
		return http.StatusInternalServerError, errors.New("the setting could not be saved: " + err.Error())
	}
	s.panelCert = pc
	s.cfgMu.Unlock()
	log.Printf("panel HTTPS: own certificate in service (%s, valid until %s)",
		strings.Join(panelCertAddrs(leaf), ", "), leaf.NotAfter.UTC().Format(time.DateOnly))
	s.keepPanelPairLocked()
	s.KickPanelACME(false) // wayhop.lan in the router's DNS, when the certificate carries it
	return 0, nil
}

// dropUnusedPanelOwn removes the pair of an upload that was refused after it had been written (a full disk
// had room for the files and none for the setting): Settings shows no certificate then, so the private key
// would stay on the router with nothing to remove it. The pair in service stays.
func (s *Server) dropUnusedPanelOwn(certPath, keyPath string) {
	if !panelIsOwn(s.config().PanelTLS, certPath, keyPath) {
		removePanelOwn(certPath, keyPath)
	}
}

func removePanelOwn(certPath, keyPath string) {
	for _, p := range []string{keyPath, certPath, keyPath + panelStaged, certPath + panelStaged,
		keyPath + panelGood, certPath + panelGood} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			log.Printf("panel HTTPS: %v", err)
		}
	}
}

// handleDeletePanelOwnCert is DELETE /api/panel/tls/cert: back to plain HTTP.
func (s *Server) handleDeletePanelOwnCert(w http.ResponseWriter, r *http.Request) {
	certPath, keyPath := s.panelOwnPaths()
	s.panelOwnMu.Lock()
	defer s.panelOwnMu.Unlock()
	s.cfgMu.Lock()
	cur := s.cfg.PanelTLS
	if !panelIsOwn(cur, certPath, keyPath) {
		s.cfgMu.Unlock()
		writeErr(w, http.StatusConflict, "no certificate was added in Settings")
		return
	}
	s.cfg.PanelTLS = nil
	if err := s.cfg.Save(); err != nil {
		s.cfg.PanelTLS = cur
		s.cfgMu.Unlock()
		writeErr(w, http.StatusInternalServerError, "the setting could not be saved: "+err.Error())
		return
	}
	s.panelCert = nil
	s.cfgMu.Unlock()
	removePanelOwn(certPath, keyPath)
	log.Printf("panel HTTPS: own certificate removed, the panel is on plain HTTP")
	s.KickPanelACME(false)
	s.handleGetPanelTLS(w, r)
}

// panelCertAddrs is every name and address leaf carries, for the log.
func panelCertAddrs(leaf *x509.Certificate) []string {
	out := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}
