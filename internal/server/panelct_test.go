package server

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/panelacme"
)

// The weekly CT check reports a certificate for the name that WayHop did not obtain, not its own
// ones nor any older than the first it obtained, and asks again only a week later.
func TestPanelCTCheckReportsForeignCertificates(t *testing.T) {
	s, _ := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	p.now = func() time.Time { return now }
	calls := 0
	p.obtain = fakeObtain(t, p.now, 90*24*time.Hour, &calls)
	var queries []string
	var logged []panelacme.CTEntry
	p.ctSearch = func(_ context.Context, q string, _ time.Time) ([]panelacme.CTEntry, error) {
		queries = append(queries, q)
		return logged, nil
	}
	ctx := context.Background()
	s.panelACMETick(ctx, false) // obtains and records it; nothing to compare with before that
	s.panelACMETick(ctx, false) // checks: the log does not have it yet, which is no check
	if calls != 1 || len(queries) != 1 || queries[0] != "myhome.duckdns.org" {
		t.Fatalf("first tick: calls=%d queries=%v", calls, queries)
	}
	if ct := s.panelCTStatus(); !ct.Checked.IsZero() || ct.Error != "" {
		t.Fatalf("an empty answer for a new certificate: %+v", ct)
	}
	own := fmt.Sprintf("%x", s.currentPanelCert().Leaf().SerialNumber)
	logged = []panelacme.CTEntry{
		{Serial: own, NotBefore: now.Add(-time.Hour), Issuer: "C=US, O=Let's Encrypt, CN=R11"},
		{Serial: "abc123", NotBefore: now.Add(-30 * 24 * time.Hour), Issuer: "older, an earlier acme.sh"},
		{Serial: "def456", NotBefore: now.Add(2 * time.Hour), Issuer: "C=US, O=Let's Encrypt, CN=E6"},
	}
	// The next day the log has it; then nothing is asked for a week.
	now = now.Add(24 * time.Hour)
	s.panelACMETick(ctx, false)
	checked := now
	now = now.Add(6 * 24 * time.Hour)
	s.panelACMETick(ctx, false)
	ct := s.panelCTStatus()
	if len(queries) != 2 || !ct.Checked.Equal(checked) || len(ct.Unknown) != 1 || ct.Unknown[0].Serial != "def456" {
		t.Fatalf("queries=%v unknown=%+v", queries, ct.Unknown)
	}
	// Settings shows it.
	w := httptest.NewRecorder()
	s.handleGetPanelTLS(w, httptest.NewRequest(http.MethodGet, "/api/panel/tls", nil))
	var v panelTLSView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.CT == nil || len(v.CT.Unknown) != 1 {
		t.Fatalf("view %s (%v)", w.Body, err)
	}
}

// A certificate obtained before the record existed counts as WayHop's: an upgrade raises no alarm.
func TestPanelCTCheckAdoptsTheCertificateInService(t *testing.T) {
	s, dir := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	p.now = func() time.Time { return now }
	calls := 0
	p.obtain = fakeObtain(t, p.now, 90*24*time.Hour, &calls)
	p.ctSearch = func(context.Context, string, time.Time) ([]panelacme.CTEntry, error) { return nil, nil }
	s.panelACMETick(context.Background(), false)
	tls := filepath.Join(dir, "tls")
	// As an older build left it: no record of what WayHop obtained.
	if err := os.Remove(filepath.Join(tls, panelIssued)); err != nil {
		t.Fatal(err)
	}
	own := fmt.Sprintf("%x", s.currentPanelCert().Leaf().SerialNumber)
	p.ctSearch = func(context.Context, string, time.Time) ([]panelacme.CTEntry, error) {
		return []panelacme.CTEntry{{Serial: own, NotBefore: now.Add(-time.Hour)}}, nil
	}
	p.ct = panelCT{}
	s.panelACMETick(context.Background(), false)
	if ct := s.panelCTStatus(); len(ct.Unknown) != 0 || ct.Checked.IsZero() {
		t.Fatalf("the certificate in service was reported: %+v", ct)
	}
	if serials, _, whole := readIssued(tls); !serials[own] || whole {
		t.Fatalf("not adopted: %v (whole %v)", serials, whole)
	}
}

// A search that fails, or answers without the certificate in service days after it was issued, is not a
// clean check: Settings keeps the time of the last real one and says why there is none since.
func TestPanelCTCheckWithoutAnswerIsNoCheck(t *testing.T) {
	s, _ := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	p.now = func() time.Time { return now }
	calls := 0
	p.obtain = fakeObtain(t, p.now, 90*24*time.Hour, &calls)
	var logged []panelacme.CTEntry
	var fail error
	p.ctSearch = func(context.Context, string, time.Time) ([]panelacme.CTEntry, error) { return logged, fail }
	ctx := context.Background()
	s.panelACMETick(ctx, false)
	logged = []panelacme.CTEntry{{Serial: fmt.Sprintf("%x", s.currentPanelCert().Leaf().SerialNumber), NotBefore: now}}
	s.panelACMETick(ctx, false)
	checked := now
	if ct := s.panelCTStatus(); !ct.Checked.Equal(checked) || ct.Error != "" {
		t.Fatalf("a good check: %+v", ct)
	}
	for _, c := range []struct {
		logged []panelacme.CTEntry
		err    error
	}{{nil, nil}, {nil, errors.New("CT search: HTTP 502")}, {[]panelacme.CTEntry{{Serial: "abc", NotBefore: now.Add(-9999 * time.Hour)}}, nil}} {
		logged, fail = c.logged, c.err
		now = now.Add(8 * 24 * time.Hour)
		s.panelACMETick(ctx, false)
		if ct := s.panelCTStatus(); !ct.Checked.Equal(checked) || ct.Error == "" {
			t.Fatalf("%+v counted as a check: %+v", c, ct)
		}
	}
	w := httptest.NewRecorder()
	s.handleGetPanelTLS(w, httptest.NewRequest(http.MethodGet, "/api/panel/tls", nil))
	var v panelTLSView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.CT == nil || v.CT.Error == "" {
		t.Fatalf("view %s (%v)", w.Body, err)
	}
}

// The name service chooses the label, so it could obtain a certificate for it before handing it out:
// for a label every certificate counts, unless WayHop's own record of it does not go back to the start.
func TestPanelCTCheckCountsCertificatesFromBeforeTheLabel(t *testing.T) {
	s, dir := acmeTestServer(t)
	now := time.Now()
	p := s.panelACMEState()
	tls := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tls, 0o700); err != nil {
		t.Fatal(err)
	}
	early := panelacme.CTEntry{Serial: "bad1", NotBefore: now.Add(-60 * 24 * time.Hour)}
	var since time.Time
	p.ctSearch = func(_ context.Context, _ string, from time.Time) ([]panelacme.CTEntry, error) {
		since = from
		return []panelacme.CTEntry{{Serial: "a1", NotBefore: now}, early}, nil
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(0xa1), NotBefore: now}
	a := config.PanelACME{Provider: config.PanelACMEService, Domain: "abcdefgh2345.names.example"}
	for _, c := range []struct {
		name   string
		record func(string, *x509.Certificate) error
		want   int
	}{{"obtained", recordIssued, 1}, {"adopted", adoptIssued, 0}} {
		_ = os.Remove(filepath.Join(tls, panelIssued))
		if err := c.record(tls, leaf); err != nil {
			t.Fatal(err)
		}
		p.ct = panelCT{}
		s.panelCTCheck(context.Background(), a, tls, now)
		if ct := s.panelCTStatus(); len(ct.Unknown) != c.want || ct.Checked.IsZero() || since.IsZero() != (c.want == 1) {
			t.Errorf("%s: %+v (asked since %v)", c.name, ct, since)
		}
	}
}
