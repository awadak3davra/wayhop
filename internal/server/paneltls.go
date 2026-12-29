package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
)

// paneltls.go is the panel's HTTPS certificate (config.PanelTLS, docs/PANEL_HTTPS.md).
//
// The certificate is one the operator keeps current with their own tool (acme.sh with a DNS-01
// challenge, so a panel that only the home network reaches still gets a public certificate). WayHop
// reads the two PEM files at start and, at most once per panelCertRecheck, looks at their
// modification times on a handshake: a renewal written over the same files is served from the next
// connection on, with no restart and no hook. A renewal that does not load (a half-written pair, a
// key that does not match) is logged once and the certificate already in service stays.
//
// The certificate's own DNS names are names the panel answers to (hostAllowGuard), so the operator
// does not have to repeat the domain in allowed_hosts. Only exact names: a wildcard covers names of
// the operator's choosing, which still go in allowed_hosts by hand.

// panelCertRecheck is the least time between two looks at the files' modification times.
const panelCertRecheck = 30 * time.Second

// PanelCert is the certificate the HTTPS listener serves.
type PanelCert struct {
	certPath, keyPath string

	mu              sync.Mutex
	cur             *tls.Certificate
	names           []string
	certMod, keyMod time.Time
	checked         time.Time
	failSaid        string // the last failed reload, logged once
	now             func() time.Time
}

// LoadPanelCert reads the pair; an error means the HTTPS listener does not start.
func LoadPanelCert(certPath, keyPath string) (*PanelCert, error) {
	p := &PanelCert{certPath: certPath, keyPath: keyPath, now: time.Now}
	cm, km, err := p.mtimes()
	if err != nil {
		return nil, err
	}
	cert, names, err := loadPanelPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	p.cur, p.names, p.certMod, p.keyMod, p.checked = cert, names, cm, km, p.now()
	return p, nil
}

func (p *PanelCert) mtimes() (cert, key time.Time, err error) {
	ci, err := os.Stat(p.certPath)
	if err != nil {
		return cert, key, fmt.Errorf("panel certificate: %w", err)
	}
	ki, err := os.Stat(p.keyPath)
	if err != nil {
		return cert, key, fmt.Errorf("panel certificate key: %w", err)
	}
	return ci.ModTime(), ki.ModTime(), nil
}

// loadPanelPair loads the pair and the leaf's exact DNS names.
func loadPanelPair(certPath, keyPath string) (*tls.Certificate, []string, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("panel certificate %s / %s: %w", certPath, keyPath, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("panel certificate %s: %w", certPath, err)
	}
	cert.Leaf = leaf
	var names []string
	for _, n := range leaf.DNSNames {
		if n = strings.ToLower(strings.TrimSuffix(n, ".")); n != "" && !strings.Contains(n, "*") {
			names = append(names, n)
		}
	}
	return &cert, names, nil
}

// refreshLocked reloads the pair when either file changed since it was loaded.
func (p *PanelCert) refreshLocked() {
	now := p.now()
	if now.Sub(p.checked) < panelCertRecheck {
		return
	}
	p.checked = now
	cm, km, err := p.mtimes()
	if err == nil && cm.Equal(p.certMod) && km.Equal(p.keyMod) {
		p.failSaid = "" // put back as they were
		return
	}
	var cert *tls.Certificate
	var names []string
	if err == nil {
		cert, names, err = loadPanelPair(p.certPath, p.keyPath)
	}
	if err != nil {
		if msg := err.Error(); msg != p.failSaid {
			p.failSaid = msg
			log.Printf("panel HTTPS: the certificate was not reloaded, the one in service stays: %v", err)
		}
		return
	}
	p.cur, p.names, p.certMod, p.keyMod, p.failSaid = cert, names, cm, km, ""
	log.Printf("panel HTTPS: certificate reloaded (%s, valid until %s)", strings.Join(names, ", "),
		cert.Leaf.NotAfter.UTC().Format("2006-01-02"))
}

// NotReloaded says why the files, changed since the certificate in service was loaded, cannot be used. "":
// they did not change, or can.
func (p *PanelCert) NotReloaded() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshLocked()
	return p.failSaid
}

// GetCertificate is the listener's tls.Config.GetCertificate.
func (p *PanelCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refreshLocked()
	return p.cur, nil
}

// Names is the certificate's exact DNS names, lowercased.
func (p *PanelCert) Names() []string {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.names...)
}

// Wildcards is the certificate's wildcard names ("*.<zone>", the name service's), left out of Names:
// the Host guard matches them only against the router's own address names (hostguard.go).
func (p *PanelCert) Wildcards() []string {
	leaf := p.Leaf()
	if leaf == nil {
		return nil
	}
	var out []string
	for _, n := range leaf.DNSNames {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if z, ok := strings.CutPrefix(n, "*."); ok && z != "" && !strings.Contains(z, "*") {
			out = append(out, n)
		}
	}
	return out
}

// TLSConfig is the HTTPS listener's configuration: TLS 1.2 and up, HTTP/1.1 (the panel's streams are
// server-sent events, which need nothing more).
func (p *PanelCert) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: p.GetCertificate, NextProtos: []string{"http/1.1"}}
}

// SetPanelCert hands the server the HTTPS listener's certificate, whose names the Host guard allows.
func (s *Server) SetPanelCert(p *PanelCert) {
	s.cfgMu.Lock()
	s.panelCert = p
	s.cfgMu.Unlock()
}

// servePanelCertFor is SetPanelCert unless the setting pc was loaded for has changed meanwhile: a round
// that waited minutes for a DNS provider must not undo a switch-off.
func (s *Server) servePanelCertFor(pc *PanelCert, still func(*config.PanelTLS) bool) bool {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if s.cfg.PanelTLS == nil || !still(s.cfg.PanelTLS) {
		return false
	}
	s.panelCert = pc
	return true
}

// loadPanelFiles puts the operator's certificate (added in Settings or named in config.json) in service
// when it is not: files that could not be used at start, on a disk mounted late or cut short by a power
// loss, are looked at again by the certificate loop and by Settings. nil: in service, or none set.
func (s *Server) loadPanelFiles() error {
	t := s.config().PanelTLS
	if t == nil || t.ACME != nil || t.Cert == "" || s.currentPanelCert() != nil {
		return nil
	}
	pc, err := LoadPanelCert(t.Cert, t.Key)
	if err != nil {
		return err
	}
	if s.servePanelCertFor(pc, func(cur *config.PanelTLS) bool { return cur.Cert == t.Cert && cur.Key == t.Key }) {
		log.Printf("panel HTTPS: certificate in service (%s, valid until %s)", strings.Join(pc.Names(), ", "),
			pc.Leaf().NotAfter.UTC().Format(time.DateOnly))
	}
	return nil
}

// currentPanelCert is the certificate in service, or nil.
func (s *Server) currentPanelCert() *PanelCert {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.panelCert
}

// errNoPanelCert fails a handshake on the panel's own port while no certificate is in service.
var errNoPanelCert = errors.New("panel HTTPS: no certificate in service")

// PanelTLSConfig is the TLS configuration of the panel's own port (SplitTLS). The certificate is
// looked up at each handshake, so one put in service later (SetPanelCert) needs no restart, and while
// there is none the handshake fails and plain HTTP on the same port is unaffected.
func (s *Server) PanelTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// A resumed session asks for no certificate, so GetCertificate alone let a browser with a session
		// ticket in after HTTPS was switched off.
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			if s.currentPanelCert() == nil {
				return nil, errNoPanelCert
			}
			return nil, nil
		},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			p := s.currentPanelCert()
			if p == nil {
				return nil, errNoPanelCert
			}
			return p.GetCertificate(hello)
		},
	}
}

// Leaf is the certificate in service, parsed, or nil.
func (p *PanelCert) Leaf() *x509.Certificate {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cur == nil {
		return nil
	}
	return p.cur.Leaf
}
