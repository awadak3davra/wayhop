package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

// panelsecond.go keeps a second copy of the panel's certificate and key, as WayHop does of config.json and
// of the applied state. A file lost or damaged on the flash took HTTPS away at the next start: the
// operator had to find the certificate again, and one WayHop obtains cost another of the five orders
// Let's Encrypt allows in a week.

// panelGood ends the name of the second copy of a file in tls/.
const panelGood = ".good"

// panelKeptPair is the pair in tls/ the setting serves and WayHop looks after: the one added in Settings
// or the one it obtains. "": HTTPS is off, or its files are named by hand and somebody else's to keep.
func (s *Server) panelKeptPair() (cert, key string, certMode os.FileMode) {
	t, dir := s.config().PanelTLS, s.panelTLSDir()
	if t == nil || dir == "" {
		return "", "", 0
	}
	if t.ACME != nil {
		return filepath.Join(dir, panelACMECertFile), filepath.Join(dir, panelACMEKeyFile), 0o644
	}
	if c, k := s.panelOwnPaths(); panelIsOwn(t, c, k) {
		return c, k, 0o600
	}
	return "", "", 0
}

// panelPairFiles is a pair as it lies on the disk.
type panelPairFiles struct {
	cert, key []byte
	usable    bool // both sound, and the key is the certificate's
	// damaged: a file is gone, cut short or overwritten. Two sound files that do not belong together are
	// not damaged: somebody put one of them there, and it is not to be overwritten.
	damaged bool
}

// cutFrom reports a chain that is the beginning of good's. Cut exactly between two certificates, what is
// left is sound and still not the whole chain.
func (p panelPairFiles) cutFrom(good panelPairFiles) bool {
	return len(p.cert) < len(good.cert) && bytes.HasPrefix(good.cert, p.cert)
}

func readPanelPair(certPath, keyPath string) (p panelPairFiles) {
	var certErr, keyErr error
	p.cert, certErr = os.ReadFile(certPath)
	p.key, keyErr = os.ReadFile(keyPath)
	p.damaged = certErr != nil || keyErr != nil || !soundPanelCerts(p.cert) || !soundPanelKey(p.key)
	if !p.damaged {
		_, err := tls.X509KeyPair(p.cert, p.key)
		p.usable = err == nil
	}
	return p
}

// soundPanelCerts reports whether every certificate begun in b is there whole. A chain that lost its
// second half still loads, and browsers refuse what is left of it.
func soundPanelCerts(b []byte) bool {
	certs, _, _ := scanPanelPEM(string(b))
	if len(certs) == 0 || len(certs) != bytes.Count(b, []byte("-----BEGIN CERTIFICATE-----")) || bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	for _, der := range certs {
		if _, err := x509.ParseCertificate(der); err != nil {
			return false
		}
	}
	return true
}

func soundPanelKey(b []byte) bool {
	_, block, _ := scanPanelPEM(string(b))
	if block == nil {
		return false
	}
	_, err := parsePanelOwnKey(block)
	return err == nil
}

// restorePanelPair puts the second copy back over a pair that is damaged, at start.
func (s *Server) restorePanelPair() {
	cert, key, certMode := s.panelKeptPair()
	if cert == "" {
		return
	}
	now, good := readPanelPair(cert, key), readPanelPair(cert+panelGood, key+panelGood)
	if !good.usable || !now.damaged && !now.cutFrom(good) {
		return
	}
	if err := replacePanelPair(cert, good.cert, certMode, key, good.key); err != nil {
		log.Printf("panel HTTPS: the certificate is damaged and its copy could not be put back: %v", err)
		return
	}
	log.Printf("panel HTTPS: %s or its key was lost or damaged and is back from its copy", filepath.Base(cert))
}

// keepPanelPair brings the second copy in line with the pair the setting serves.
func (s *Server) keepPanelPair() {
	s.panelOwnMu.Lock()
	defer s.panelOwnMu.Unlock()
	s.keepPanelPairLocked()
}

// keepPanelPairLocked is keepPanelPair for a caller that holds panelOwnMu.
func (s *Server) keepPanelPairLocked() {
	cert, key, _ := s.panelKeptPair()
	if cert == "" {
		return
	}
	now, good := readPanelPair(cert, key), readPanelPair(cert+panelGood, key+panelGood)
	if !now.usable || good.usable && bytes.Equal(now.key, good.key) && (bytes.Equal(now.cert, good.cert) || now.cutFrom(good)) {
		return
	}
	err := error(nil)
	n, ok := panelFreeBytes(filepath.Dir(cert))
	room := !ok || n >= panelRoom // the pair itself matters more than its copy
	if room {
		err = replacePanelPair(cert+panelGood, now.cert, 0o600, key+panelGood, now.key)
	}
	if room && err == nil {
		return
	}
	// The copy there is of a pair that was replaced, perhaps because its key leaked: it must not come back.
	for _, p := range []string{key + panelGood, cert + panelGood} {
		if e := os.Remove(p); e != nil && !errors.Is(e, fs.ErrNotExist) {
			err = errors.Join(err, e)
		}
	}
	if err != nil {
		log.Printf("panel HTTPS: no second copy of the certificate was kept: %v", err)
	}
}

// panelCopyWaits reports a damaged pair whose copy goes back at the next start: nothing to ask for.
func (s *Server) panelCopyWaits() bool {
	cert, key, _ := s.panelKeptPair()
	return cert != "" && readPanelPair(cert, key).damaged && readPanelPair(cert+panelGood, key+panelGood).usable
}

// tightenPanelFiles takes other users' access away from the secrets in tls/. Copied back by hand they came
// out readable by everyone, the programs WayHop runs as an unprivileged user among them. A key the operator
// named in config.json may be shared with another program on purpose.
func (s *Server) tightenPanelFiles(dir string) {
	byHand := ""
	if t := s.config().PanelTLS; t != nil && t.ACME == nil {
		byHand = t.Key
		if _, own := s.panelOwnPaths(); byHand == own {
			byHand = ""
		}
	}
	for _, name := range []string{panelACMEKeyFile, panelOwnKeyFile, "account.key", panelServiceFile, panelUnclearedFile, "panel-tls.json"} {
		for _, p := range []string{filepath.Join(dir, name), filepath.Join(dir, name) + panelGood} {
			if p == byHand || !ownerOnly(p) {
				continue
			}
			log.Printf("panel HTTPS: %s was readable by other users; now only by its owner", filepath.Base(p))
		}
	}
}

// dropPanelLeftCopy removes the copy of a certificate that was removed by a WayHop that knew no copies: a
// private key nothing would look at again.
func (s *Server) dropPanelLeftCopy() {
	cert, key := s.panelOwnPaths()
	if t := s.config().PanelTLS; cert == "" || panelIsOwn(t, cert, key) {
		return
	}
	for _, p := range []string{cert, key} {
		if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			return
		}
	}
	for _, p := range []string{key + panelGood, cert + panelGood} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("panel HTTPS: %v", err)
		}
	}
}
