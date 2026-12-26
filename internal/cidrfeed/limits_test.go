package cidrfeed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An address feed past MaxCIDRs is refused whole, as a names feed past MaxDomains is: every entry is
// saved with the profile, and 8 MiB of short addresses are a million of them.
func TestFetchRefusesTooManyAddresses(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= MaxCIDRs; i++ {
		fmt.Fprintf(&b, "%d.%d.%d.%d\n", 1+i>>24, i>>16&255, i>>8&255, i&255)
	}
	body := b.String()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fits" {
			body := body[:strings.LastIndexByte(body[:len(body)-1], '\n')]
			_, _ = w.Write([]byte(body))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	if got, _, err := Fetch(context.Background(), srv.Client(), srv.URL+"/over"); err == nil || got != nil {
		t.Errorf("%d addresses accepted, err %v", len(got), err)
	}
	if got, _, err := Fetch(context.Background(), srv.Client(), srv.URL+"/fits"); err != nil || len(got) != MaxCIDRs {
		t.Errorf("a feed at the limit: %d addresses, err %v", len(got), err)
	}
}
