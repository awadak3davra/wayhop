package server

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
)

// panelct.go watches the Certificate Transparency logs for the panel's name, once a week. Whoever
// controls the name's public DNS (the DuckDNS account, the name service's zone) can obtain a
// certificate for it, and with one point the name at a page of their own that the browser treats as
// the panel (the Host guard lets the name in over TLS). Every such certificate is logged, so WayHop
// compares the logged ones with those it obtained itself (tls/issued) and Settings shows any other.
// Certificates older than the first WayHop obtained for a DuckDNS name (an earlier acme.sh, say) are not
// counted. A name service's label has no such past, so there every one counts: the service chooses the
// label and could obtain a certificate for it before handing it out.

const (
	panelCTEvery   = 7 * 24 * time.Hour
	panelCTRetry   = 24 * time.Hour
	panelCTLag     = 3 * 24 * time.Hour // by then crt.sh lists a new certificate
	panelAdopted   = "0 adopted"        // tls/issued: WayHop obtained certificates before this record began
	panelIssued    = "issued"
	panelIssuedMax = 60
	panelCTShown   = 5
)

// panelCT is the last check that had an answer, and why the latest had none, as Settings shows it.
type panelCT struct {
	Checked time.Time           `json:"checked,omitzero"`
	Unknown []panelacme.CTEntry `json:"unknown,omitempty"`
	Error   string              `json:"error,omitempty"`
	domain  string
	next    time.Time
}

func realCTSearch(ctx context.Context, query string, since time.Time) ([]panelacme.CTEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return panelacme.CTCertificates(ctx, &http.Client{Timeout: 90 * time.Second}, query, since)
}

// recordIssued adds leaf to the certificates WayHop obtained (tls/issued: "<not before> <serial>").
func recordIssued(dir string, leaf *x509.Certificate) error {
	path := filepath.Join(dir, panelIssued)
	var lines []string
	if b, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
	}
	lines = append(lines, strconv.FormatInt(leaf.NotBefore.Unix(), 10)+" "+fmt.Sprintf("%x", leaf.SerialNumber))
	if len(lines) > panelIssuedMax {
		lines = lines[len(lines)-panelIssuedMax:]
	}
	return writeFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// readIssued is the serials WayHop obtained and the earliest one's start; zero: none. whole reports that
// the record holds every one of them, from the first.
func readIssued(dir string) (serials map[string]bool, first time.Time, whole bool) {
	f, err := os.Open(filepath.Join(dir, panelIssued))
	if err != nil {
		return nil, time.Time{}, false
	}
	defer f.Close()
	serials, whole = map[string]bool{}, true
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == panelAdopted {
			whole = false
			continue
		}
		ts, serial, ok := strings.Cut(line, " ")
		n, err := strconv.ParseInt(ts, 10, 64)
		if !ok || err != nil || panelacme.NormalSerial(serial) == "" {
			continue
		}
		serials[panelacme.NormalSerial(serial)] = true
		if t := time.Unix(n, 0); first.IsZero() || t.Before(first) {
			first = t
		}
	}
	return serials, first, whole && len(serials) < panelIssuedMax
}

// adoptIssued begins the record with leaf, which WayHop obtained before the record was kept (or on
// another router: a restored backup carries the certificate, not the record).
func adoptIssued(dir string, leaf *x509.Certificate) error {
	if err := writeFileAtomic(filepath.Join(dir, panelIssued), []byte(panelAdopted+"\n"), 0o600); err != nil {
		return err
	}
	return recordIssued(dir, leaf)
}

// panelCTQuery is the search for a's names: the DuckDNS name, or every name under the label.
func panelCTQuery(a config.PanelACME) string {
	if a.Provider == config.PanelACMEService {
		return "%." + a.Domain
	}
	return a.Domain
}

// panelCTCheck runs the weekly check when it is due.
func (s *Server) panelCTCheck(ctx context.Context, a config.PanelACME, dir string, now time.Time) {
	p := s.panelACMEState()
	if p.ctSearch == nil || dir == "" {
		return
	}
	p.mu.Lock()
	due := p.ct.domain != a.Domain || !now.Before(p.ct.next)
	p.mu.Unlock()
	if !due {
		return
	}
	issued, first, whole := readIssued(dir)
	leaf := s.currentPanelCert().Leaf()
	if first.IsZero() {
		// A certificate obtained before this record was kept: it counts as WayHop's.
		if leaf == nil || !slices.Contains(leaf.DNSNames, panelCertName(a)) || adoptIssued(dir, leaf) != nil {
			return // nothing obtained yet, so nothing to compare with
		}
		issued, first, whole = readIssued(dir)
	}
	// Let's Encrypt starts a certificate an hour before it is issued.
	since := first.Add(-2 * time.Hour)
	if whole && a.Provider == config.PanelACMEService {
		since = time.Time{}
	}
	entries, err := p.ctSearch(ctx, panelCTQuery(a), since)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ct.domain != a.Domain {
		p.ct = panelCT{domain: a.Domain}
	}
	// An answer that does not list the certificate in service says nothing about others either: crt.sh is
	// a day or so behind, and answers with an empty list when its database is.
	if err == nil && leaf != nil && slices.Contains(leaf.DNSNames, panelCertName(a)) &&
		!slices.ContainsFunc(entries, func(e panelacme.CTEntry) bool { return issued[e.Serial] }) {
		if now.Sub(leaf.NotBefore) < panelCTLag {
			p.ct.next = now.Add(panelCTRetry)
			return
		}
		err = errors.New("CT search: the answer does not list the router's own certificate")
	}
	if err != nil {
		p.ct.Error, p.ct.next = err.Error(), now.Add(panelCTRetry)
		return
	}
	var unknown []panelacme.CTEntry
	for _, e := range entries {
		if !issued[e.Serial] && !e.NotBefore.Before(since) {
			unknown = append(unknown, e)
		}
	}
	if len(unknown) > 0 && len(unknown) != len(p.ct.Unknown) {
		log.Printf("panel HTTPS: %d certificate(s) for %s that WayHop did not obtain are in the CT logs (crt.sh)", len(unknown), a.Domain)
	}
	if len(unknown) > panelCTShown {
		unknown = unknown[:panelCTShown]
	}
	p.ct.Unknown, p.ct.Error, p.ct.Checked, p.ct.next = unknown, "", now, now.Add(panelCTEvery)
}

// panelCTStatus is the last check for Settings.
func (s *Server) panelCTStatus() panelCT {
	p := s.panelACMEState()
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ct
}
