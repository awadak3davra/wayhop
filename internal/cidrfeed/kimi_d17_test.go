package cidrfeed

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestKimiD17FeedsRejectHTMLErrorPages(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html>\n<html><body>\n192.0.2.1\nstatus.example.com\n</body></html>\n"))
	}))
	defer ts.Close()

	if got, _, err := Fetch(context.Background(), ts.Client(), ts.URL); err == nil {
		t.Errorf("CIDR fetch accepted an HTML error page as %v", got)
	}
	if got, _, err := FetchDomains(context.Background(), ts.Client(), ts.URL); err == nil {
		t.Errorf("domain fetch accepted an HTML error page as %v", got)
	}
}
