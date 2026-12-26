package panelacme

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// RFC 9773's own example (section 4.1): the authority key identifier and serial below, and the
// identifier the RFC derives from them.
func TestCertIDMatchesTheRFCExample(t *testing.T) {
	leaf := &x509.Certificate{
		AuthorityKeyId: []byte{0x69, 0x88, 0x5B, 0x6B, 0x87, 0x46, 0x40, 0x41, 0xE1, 0xB3, 0x7B, 0x84, 0x7B, 0xA0, 0xAE, 0x2C, 0xDE, 0x01, 0xC8, 0xD4},
		SerialNumber:   big.NewInt(0x87654321),
	}
	id, err := CertID(leaf)
	if err != nil || id != "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" {
		t.Fatalf("CertID = %q, %v", id, err)
	}
	if _, err := CertID(&x509.Certificate{SerialNumber: big.NewInt(1)}); err == nil {
		t.Fatal("a certificate without an authority key identifier got an ID")
	}
}

func TestRenewalInfoReadsTheWindow(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	start, end := now.Add(48*time.Hour), now.Add(72*time.Hour)
	var asked string
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/directory", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"renewalInfo": srv.URL + "/ri/"})
	})
	mux.HandleFunc("/ri/", func(w http.ResponseWriter, r *http.Request) {
		asked = strings.TrimPrefix(r.URL.Path, "/ri/")
		w.Header().Set("Retry-After", "21600")
		_ = json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]time.Time{"start": start, "end": end}})
	})
	srv = httptest.NewTLSServer(mux)
	defer srv.Close()
	leaf := &x509.Certificate{AuthorityKeyId: []byte{1, 2, 3}, SerialNumber: big.NewInt(0x80)}
	w, err := RenewalInfo(context.Background(), srv.Client(), srv.URL+"/directory", leaf, now)
	if err != nil {
		t.Fatal(err)
	}
	if !w.Start.Equal(start) || !w.End.Equal(end) || w.RetryAfter != 6*time.Hour {
		t.Fatalf("window %+v", w)
	}
	if asked != "AQID.AIA" {
		t.Fatalf("asked about %q", asked)
	}
}

func TestRenewalInfoRefusesWhatItCannotUse(t *testing.T) {
	now := time.Now()
	leaf := &x509.Certificate{AuthorityKeyId: []byte{1}, SerialNumber: big.NewInt(1)}
	for name, h := range map[string]http.HandlerFunc{
		"no renewalInfo": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"newOrder":"https://x/new"}`)) },
		"plain http":     func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"renewalInfo":"http://x/ri"}`)) },
	} {
		srv := httptest.NewTLSServer(h)
		_, err := RenewalInfo(context.Background(), srv.Client(), srv.URL, leaf, now)
		srv.Close()
		if !errors.Is(err, ErrNoARI) {
			t.Errorf("%s: err %v", name, err)
		}
	}
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`{"renewalInfo":"` + srv.URL + `/ri"}`))
			return
		}
		_, _ = w.Write([]byte(`{"suggestedWindow":{"start":"2027-03-02T00:00:00Z","end":"2027-03-01T00:00:00Z"}}`))
	}))
	defer srv.Close()
	if _, err := RenewalInfo(context.Background(), srv.Client(), srv.URL, leaf, now); err == nil {
		t.Fatal("a window that ends before it starts was taken")
	}
}

func TestRetryAfterIsKeptInBounds(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              ariDefaultRetry,
		"junk":                          ariDefaultRetry,
		"5":                             ariMinRetry,
		"7200":                          2 * time.Hour,
		"999999":                        ariMaxRetry,
		"Mon, 01 Mar 2027 15:00:00 GMT": 3 * time.Hour,
	} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("retryAfter(%q) = %s, want %s", v, got, want)
		}
	}
}
