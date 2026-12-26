package panelacme

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCTCertificatesReadsCrtSh(t *testing.T) {
	var q string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.RawQuery
		_, _ = w.Write([]byte(`[
 {"issuer_name":"C=US, O=Let's Encrypt, CN=R11","name_value":"*.abcdefgh2345.names.example","serial_number":"03a1b2c3d4","not_before":"2027-01-02T03:04:05","not_after":"2027-04-02T03:04:04"},
 {"issuer_name":"old","name_value":"y","serial_number":"0f","not_before":"2026-12-31T23:59:59","not_after":"2027-01-06T00:00:00"},
 {"issuer_name":"x","name_value":"y","serial_number":"not hex","not_before":"2027-01-02T03:04:05","not_after":"2027-04-02T03:04:04"}
]`))
	}))
	defer srv.Close()
	old := CTSearchURL
	CTSearchURL = srv.URL + "/"
	t.Cleanup(func() { CTSearchURL = old })
	got, err := CTCertificates(context.Background(), srv.Client(), "%.abcdefgh2345.names.example", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if q != "deduplicate=Y&output=json&q=%25.abcdefgh2345.names.example" {
		t.Fatalf("query %q", q)
	}
	if len(got) != 1 || got[0].Serial != "3a1b2c3d4" || !got[0].NotBefore.Equal(time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)) {
		t.Fatalf("entries %+v", got)
	}
}

// crt.sh cannot send the router's request on, to an address in its own network say.
func TestCTCertificatesFollowsNoRedirect(t *testing.T) {
	asked := false
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked = true
		_, _ = w.Write([]byte("[]"))
	}))
	defer inner.Close()
	srv := httptest.NewServer(http.RedirectHandler(inner.URL, http.StatusFound))
	defer srv.Close()
	old := CTSearchURL
	CTSearchURL = srv.URL + "/"
	t.Cleanup(func() { CTSearchURL = old })
	if _, err := CTCertificates(t.Context(), srv.Client(), "n", time.Time{}); err == nil || asked {
		t.Fatalf("followed: %v, %v", asked, err)
	}
}

// crt.sh is somebody else's server: an endless answer is cut, a short lie is an error, and neither
// takes more than what is kept.
func TestCTCertificatesBoundsTheAnswer(t *testing.T) {
	entry := `{"issuer_name":"` + strings.Repeat("i", 3000) + `","name_value":"n","serial_number":"ab%x","not_before":"2027-01-02T03:04:05","not_after":"2027-01-08T03:04:05"},`
	body := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if body != "" {
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte("["))
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, entry, i); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	old := CTSearchURL
	CTSearchURL = srv.URL + "/"
	t.Cleanup(func() { CTSearchURL = old })
	got, err := CTCertificates(t.Context(), srv.Client(), "n", time.Time{})
	if err != nil || len(got) == 0 || len(got) > ctMaxEntries || len(got[0].Issuer) != 200 {
		t.Fatalf("an endless answer: %d entries, %v", len(got), err)
	}
	for _, body = range []string{"<html>busy</html>", "{}", `[{"serial_number":"ab"`} {
		if got, err := CTCertificates(t.Context(), srv.Client(), "n", time.Time{}); err == nil {
			t.Errorf("%q read as %v", body, got)
		}
	}
}

func TestNormalSerial(t *testing.T) {
	for in, want := range map[string]string{"03:A1:b2": "3a1b2", "0000": "0", "": "", "xyz": "", "00ff": "ff"} {
		if got := NormalSerial(in); got != want {
			t.Errorf("NormalSerial(%q) = %q, want %q", in, got, want)
		}
	}
}
