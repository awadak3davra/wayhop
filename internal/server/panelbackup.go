package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"wayhop/internal/config"
)

// panelbackup.go carries the panel's HTTPS in the full backup: the setting, and the certificate in
// service with its private key, so a router back from a reset or a reflash serves the same certificate
// at once. The backup is personal and holds every connection's keys already; this key is one more
// secret of the same kind, and the file is written for the owner only (auto-backups 0600).
//
// What a backup does NOT carry (security review, 23.12): the DNS provider's token (or the name service's
// key) and the ACME account key. With the token, whoever holds a copy of the backup could get a valid
// certificate for the panel's name and, pointing the name at their own server, run a page the browser
// takes for the panel. Without it a stolen backup opens no way in. After a restore the certificate works
// until it is due; the panel then asks for the token, as for any backup restored without secrets.
//
// A restore does not put the panel's HTTPS back by itself: it changes which names the panel answers to
// and where browsers are sent, and a backup can come from someone else. The restore answers what the
// backup holds (panel_tls_available), or why it cannot be used here (panel_tls_left_out), and the page asks
// the operator; POST /api/backup/panel-tls then
// puts it in place, only where it takes nothing away: on a router with no panel HTTPS, or one whose
// certificate was added in Settings. A certificate WayHop obtains, or one named by hand in config.json,
// stays.

// backupPanelTLS is the panel's HTTPS in a backup.
type backupPanelTLS struct {
	// ACME is the setting of a certificate WayHop obtains, its token replaced by RedactedMark; nil: the
	// operator's own certificate, which Cert and Key are.
	ACME *config.PanelACME `json:"acme,omitempty"`
	Cert string            `json:"cert,omitempty"` // PEM: the router's certificate, then its chain
	Key  string            `json:"key,omitempty"`  // PEM: its private key
}

// panelBackupOffer is what the restore answers about a backup's panel HTTPS, for the page to ask with.
type panelBackupOffer struct {
	Kind     string   `json:"kind"`               // "own" or "acme"
	Names    []string `json:"names"`              // the names and addresses the panel would answer to
	Provider string   `json:"provider,omitempty"` // acme: duckdns or service
	Service  string   `json:"service,omitempty"`  // acme, service: the name service's address
}

// panelACMEFiles are the names, in tls/, of what WayHop obtains: the chain and its key.
const (
	panelACMECertFile = "fullchain.pem"
	panelACMEKeyFile  = "key.pem"
)

// backupPanel is cfg's panel HTTPS for a backup, nil when it is off or its files cannot be used.
func (s *Server) backupPanel(cfg config.Config) *backupPanelTLS {
	t := cfg.PanelTLS
	if t == nil {
		return nil
	}
	read := func(p string) string {
		if p == "" {
			return ""
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) > panelOwnMaxPEM {
			return ""
		}
		return string(b)
	}
	if t.ACME != nil {
		a := *t.ACME
		if a.Token != "" {
			a.Token = config.RedactedMark
		}
		out := &backupPanelTLS{ACME: &a}
		if dir := s.panelTLSDir(); dir != "" {
			out.Cert, out.Key = read(filepath.Join(dir, panelACMECertFile)), read(filepath.Join(dir, panelACMEKeyFile))
			if _, err := tls.X509KeyPair([]byte(out.Cert), []byte(out.Key)); err != nil {
				out.Cert, out.Key = "", ""
			}
		}
		return out
	}
	c, k := read(t.Cert), read(t.Key)
	if _, err := tls.X509KeyPair([]byte(c), []byte(k)); err != nil {
		return nil // damaged files are no backup
	}
	return &backupPanelTLS{Cert: c, Key: k}
}

// offerPanelTLS describes b for the operator, or says why it cannot be put back here (a certificate that
// ran out since, a key of another one, a setting of this router's own). Neither when the backup has no
// panel HTTPS, or has the one this router serves already: then there is nothing to ask or tell.
func (s *Server) offerPanelTLS(b *backupPanelTLS, now time.Time) (*panelBackupOffer, *panelOwnError) {
	if b == nil {
		return nil, nil
	}
	cur := s.config().PanelTLS
	kept := ownRefusal("", "kept", "this router keeps its own panel HTTPS setting")
	if a := b.ACME; a != nil {
		if cur != nil {
			if cur.ACME != nil && cur.ACME.Provider == a.Provider && cur.ACME.Domain == a.Domain && cur.ACME.Service == a.Service {
				return nil, nil
			}
			return nil, kept
		}
		// Checked before it is shown: the page asks with these words, and the file may be someone else's.
		probe := *a
		probe.Token = config.RedactedMark
		if err := probe.Validate(); err != nil {
			return nil, ownRefusal("", "setting_bad", err.Error())
		}
		return &panelBackupOffer{Kind: "acme", Names: []string{panelCertName(*a)}, Provider: a.Provider, Service: a.Service}, nil
	}
	certPath, keyPath := s.panelOwnPaths()
	if cur != nil && !panelIsOwn(cur, certPath, keyPath) {
		return nil, kept
	}
	certPEM, _, leaf, err := parsePanelOwnPair(b.Cert, b.Key, now)
	if err != nil {
		var refusal *panelOwnError
		if !errors.As(err, &refusal) {
			refusal = ownRefusal("cert", "cert_bad", err.Error())
		}
		return nil, refusal
	}
	if cur != nil {
		if have, err := os.ReadFile(certPath); err == nil && bytes.Equal(have, certPEM) {
			return nil, nil
		}
	}
	names := panelOfferNames(leaf)
	if len(names) == 0 {
		return nil, ownRefusal("cert", "no_names", "The certificate names no address a browser could open.")
	}
	return &panelBackupOffer{Kind: "own", Names: names}, nil
}

// panelOfferNames are the names and addresses of leaf for the question. A name is any text the
// certificate's maker chose: only what can be a host name is shown, and not a page of them.
func panelOfferNames(leaf *x509.Certificate) []string {
	const most = 8
	var out []string
	for _, n := range panelCertAddrs(leaf) {
		if strings.Trim(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_*:") != "" || len(n) > 253 {
			continue
		}
		if len(out) == most {
			return append(out, "…")
		}
		out = append(out, n)
	}
	return out
}

// handleRestorePanelTLS (POST /api/backup/panel-tls) puts a backup's panel HTTPS back, after the
// operator saw what it is: {"panel_tls": <the backup's panel_tls>}.
func (s *Server) handleRestorePanelTLS(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PanelTLS *backupPanelTLS `json:"panel_tls"`
	}
	if err := decodeJSONBody(r.Body, &req); err != nil || req.PanelTLS == nil {
		if !writeBodyTooLarge(w, err, "the certificate") {
			writeErr(w, http.StatusBadRequest, "invalid JSON body: panel_tls is required")
		}
		return
	}
	if ok, why := s.restorePanelTLS(req.PanelTLS, time.Now()); !ok {
		writeJSON(w, http.StatusOK, map[string]any{"panel_tls_note": why})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"panel_tls": "restored"})
}

// restorePanelTLS puts the backup's panel HTTPS in place. restored is true when it did; otherwise why
// says what was left out ("" when the backup has none).
func (s *Server) restorePanelTLS(b *backupPanelTLS, now time.Time) (restored bool, why string) {
	if b == nil {
		return false, ""
	}
	if b.ACME == nil {
		certPEM, keyPEM, leaf, err := parsePanelOwnPair(b.Cert, b.Key, now)
		if err != nil {
			return false, err.Error()
		}
		if _, err := s.installPanelOwn(certPEM, keyPEM, leaf); err != nil {
			return false, "this router keeps its own panel HTTPS setting (" + err.Error() + ")"
		}
		return true, ""
	}
	return s.restorePanelACME(*b, now)
}

// restorePanelACME restores a certificate WayHop obtains: the setting, and the files when they are a
// usable pair for its name (else WayHop orders a new one).
func (s *Server) restorePanelACME(b backupPanelTLS, now time.Time) (bool, string) {
	a := *b.ACME
	// The token never travels (see the top of this file): the panel asks for it when the certificate
	// is due, and until then the restored one is in service.
	a.Token = config.RedactedMark
	dir := s.panelTLSDir()
	if dir == "" {
		return false, "this router keeps no settings on disk"
	}
	cur := s.config()
	if cur.PanelTLS != nil {
		return false, "this router keeps its own panel HTTPS setting"
	}
	next := &config.PanelTLS{ACME: &a}
	if err := next.Validate(&cur); err != nil {
		return false, err.Error()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err.Error()
	}
	if leaf := panelBackupPair(b.Cert, b.Key, panelCertName(a), now); leaf != nil {
		err := replacePanelPair(filepath.Join(dir, panelACMECertFile), []byte(b.Cert), 0o644, filepath.Join(dir, panelACMEKeyFile), []byte(b.Key))
		if err != nil {
			return false, "the certificate could not be kept: " + err.Error()
		}
		// WayHop's own, for the weekly CT check: a reset router has no record of it.
		if err := recordIssued(dir, leaf); err != nil {
			log.Printf("backup restore: the certificate was not recorded as WayHop's (the CT check may report it): %v", err)
		}
	}
	s.cfgMu.Lock()
	if s.cfg.PanelTLS != nil {
		s.cfgMu.Unlock()
		return false, "the panel's HTTPS setting changed meanwhile"
	}
	s.cfg.PanelTLS = next
	if err := s.cfg.Save(); err != nil {
		s.cfg.PanelTLS = nil
		s.cfgMu.Unlock()
		return false, "the setting could not be saved: " + err.Error()
	}
	s.cfgMu.Unlock()
	log.Printf("backup restore: panel HTTPS for %s restored", a.Domain)
	// The loop puts the restored files in service (they carry the name) or orders a certificate.
	s.KickPanelACME(false)
	return true, ""
}

// panelBackupPair is the leaf of cert when cert and key are a pair whose certificate carries name and
// is valid now for at least a day; nil otherwise.
func panelBackupPair(cert, key, name string, now time.Time) *x509.Certificate {
	if cert == "" || key == "" || len(cert) > panelOwnMaxPEM || len(key) > panelOwnMaxPEM {
		return nil
	}
	pair, err := tls.X509KeyPair([]byte(cert), []byte(key))
	if err != nil || len(pair.Certificate) == 0 {
		return nil
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || !slices.Contains(leaf.DNSNames, name) || now.Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) < 24*time.Hour {
		return nil
	}
	return leaf
}
