package panelacme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// TestNameServiceInterop runs this client against the Worker's own code (nameservice/), served by
// nameservice/test/interop.mjs, so the two sides of protocol v1 are checked against each other and not
// only against each one's idea of it. Skipped unless that server is running:
//
//	node nameservice/test/interop.mjs   # prints {"url": ..., "ca": ...}
//	WAYHOP_NAMES_INTEROP=<url> WAYHOP_NAMES_INTEROP_CA=<ca> go test -run Interop ./internal/panelacme/
func TestNameServiceInterop(t *testing.T) {
	url, caPath := os.Getenv("WAYHOP_NAMES_INTEROP"), os.Getenv("WAYHOP_NAMES_INTEROP_CA")
	if url == "" || caPath == "" {
		t.Skip("set WAYHOP_NAMES_INTEROP and WAYHOP_NAMES_INTEROP_CA (node nameservice/test/interop.mjs prints both)")
	}
	ca, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("no certificate in the CA file")
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	ctx := context.Background()

	seed, err := NewServiceSeed()
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ServiceKey(seed)
	domain, err := Register(ctx, client, url, key, time.Now())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if again, err := Register(ctx, client, url, key, time.Now()); err != nil || again != domain {
		t.Fatalf("register again: %q %v (first %q)", again, err, domain)
	}
	n := &NameService{URL: url, Domain: domain, Key: key, Client: client}
	ips := []net.IP{net.ParseIP("10.77.0.1"), net.ParseIP("10.77.8.1")}
	names, err := n.SetAddresses(ctx, ips)
	if err != nil {
		t.Fatalf("addresses: %v", err)
	}
	for _, ip := range ips {
		if !strings.Contains(strings.Join(names, " "), DashedName(ip, domain)) {
			t.Fatalf("names %v lack %s", names, DashedName(ip, domain))
		}
	}
	// Several requests inside one second: the timestamps still grow, so none is taken for a replay.
	value := strings.Repeat("Ab-_", 10) + "xyz"
	for range 3 {
		if err := n.SetTXT(ctx, "_acme-challenge."+domain, value); err != nil {
			t.Fatalf("challenge: %v", err)
		}
	}
	if st := interopState(t, client, url); !strings.Contains(strings.Join(st, "\n"), "TXT _acme-challenge."+domain+" "+value) {
		t.Fatalf("challenge record missing: %v", st)
	}
	if err := n.ClearTXT(ctx, "_acme-challenge."+domain); err != nil {
		t.Fatalf("clear: %v", err)
	}
	if _, err := n.SetAddresses(ctx, ips[:1]); err != nil {
		t.Fatalf("addresses again: %v", err)
	}
	if st := interopState(t, client, url); len(st) != 1 || st[0] != "A "+DashedName(ips[0], domain)+" 10.77.0.1" {
		t.Fatalf("after clear and one address: %v", st)
	}
	if err := n.Delete(ctx); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if st := interopState(t, client, url); len(st) != 0 {
		t.Fatalf("records left after delete: %v", st)
	}
	_, err = n.SetAddresses(ctx, ips)
	var se *ServiceError
	if !errors.As(err, &se) || se.Status != http.StatusNotFound || !strings.Contains(err.Error(), "switch HTTPS off and on") {
		t.Fatalf("a retired label: %v", err)
	}
}

func interopState(t *testing.T, client *http.Client, url string) []string {
	t.Helper()
	resp, err := client.Get(url + "/_state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st struct {
		Cloudflare []string `json:"cloudflare"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	return st.Cloudflare
}
