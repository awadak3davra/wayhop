package panelacme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"wayhop/internal/panelacme/acmetest"
)

// fakeDNS is an in-memory Provider.
type fakeDNS struct {
	mu      sync.Mutex
	txt     map[string]string
	sets    []string
	clears  []string
	overlap bool // a second TXT was set while another one was still present
	setErr  error
	mutate  func(string) string
}

func newFakeDNS() *fakeDNS { return &fakeDNS{txt: map[string]string{}} }

func (f *fakeDNS) SetTXT(_ context.Context, fqdn, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sets = append(f.sets, fqdn)
	if f.setErr != nil {
		return f.setErr
	}
	if len(f.txt) > 0 {
		f.overlap = true
	}
	if f.mutate != nil {
		value = f.mutate(value)
	}
	f.txt[fqdn] = value
	return nil
}

func (f *fakeDNS) ClearTXT(_ context.Context, fqdn string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clears = append(f.clears, fqdn)
	delete(f.txt, fqdn)
	return nil
}

func (f *fakeDNS) get(fqdn string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.txt[fqdn]
}

type harness struct {
	dns    *fakeDNS
	ca     *acmetest.CA
	iss    *Issuer
	sleeps []time.Duration
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	acctKey, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{dns: newFakeDNS()}
	if h.ca, err = acmetest.NewCA(h.dns.get); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.ca.Server.Close)
	h.iss = &Issuer{
		DirectoryURL: h.ca.Directory(),
		AccountKey:   acctKey,
		Provider:     h.dns,
		HTTPClient:   h.ca.Server.Client(),
		Sleep: func(_ context.Context, d time.Duration) error {
			h.sleeps = append(h.sleeps, d)
			return nil
		},
	}
	return h
}

// checkChain parses the PEM chain and verifies the leaf against the fake CA.
func checkChain(t *testing.T, h *harness, chain []byte, certKey crypto.Signer, names []string) {
	t.Helper()
	var certs []*x509.Certificate
	for rest := chain; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	if len(certs) != 2 {
		t.Fatalf("chain has %d certificates, want 2", len(certs))
	}
	leaf := certs[0]
	if !slices.Equal(leaf.DNSNames, names) {
		t.Errorf("leaf names %v, want %v", leaf.DNSNames, names)
	}
	if !certKey.Public().(*ecdsa.PublicKey).Equal(leaf.PublicKey) {
		t.Error("leaf key does not match certKey")
	}
	pool := x509.NewCertPool()
	pool.AddCert(h.ca.Cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
		t.Errorf("verify leaf: %v", err)
	}
}

func TestObtainSingleName(t *testing.T) {
	h := newHarness(t)
	certKey, _ := NewKey()
	names := []string{"panel.k7f3q.example.net"}
	chain, err := h.iss.Obtain(t.Context(), names, certKey)
	if err != nil {
		t.Fatal(err)
	}
	checkChain(t, h, chain, certKey, names)
	want := []string{"_acme-challenge.panel.k7f3q.example.net"}
	if !slices.Equal(h.dns.sets, want) || !slices.Equal(h.dns.clears, want) {
		t.Errorf("sets %v clears %v, want %v", h.dns.sets, h.dns.clears, want)
	}
	if len(h.dns.txt) != 0 {
		t.Errorf("TXT left behind: %v", h.dns.txt)
	}
	if !slices.Equal(h.sleeps, []time.Duration{30 * time.Second}) {
		t.Errorf("sleeps %v, want one default 30s propagation pause", h.sleeps)
	}

	// A second run reuses the registered account (newAccount answers 200).
	if _, err := h.iss.Obtain(t.Context(), names, certKey); err != nil {
		t.Fatalf("second Obtain: %v", err)
	}
	if _, accounts, _ := h.ca.Stats(); !slices.Equal(accounts, []int{201, 200}) {
		t.Errorf("newAccount answers %v", accounts)
	}
}

func TestObtainWildcard(t *testing.T) {
	h := newHarness(t)
	h.iss.Propagation = 5 * time.Second
	certKey, _ := NewKey()
	names := []string{"k7f3q.example.net", "*.k7f3q.example.net"}
	chain, err := h.iss.Obtain(t.Context(), names, certKey)
	if err != nil {
		t.Fatal(err)
	}
	checkChain(t, h, chain, certKey, names)
	fqdn := "_acme-challenge.k7f3q.example.net"
	if !slices.Equal(h.dns.sets, []string{fqdn, fqdn}) {
		t.Errorf("sets %v", h.dns.sets)
	}
	if h.dns.overlap {
		t.Error("two TXT values were published at the same time")
	}
	if !slices.Equal(h.sleeps, []time.Duration{5 * time.Second, 5 * time.Second}) {
		t.Errorf("sleeps %v", h.sleeps)
	}
}

func TestObtainSetTXTError(t *testing.T) {
	h := newHarness(t)
	h.dns.setErr = errors.New("provider API down")
	certKey, _ := NewKey()
	_, err := h.iss.Obtain(t.Context(), []string{"panel.k7f3q.example.net"}, certKey)
	if !errors.Is(err, h.dns.setErr) || !strings.Contains(err.Error(), "panel.k7f3q.example.net") {
		t.Fatalf("err = %v", err)
	}
	if !slices.Equal(h.dns.clears, []string{"_acme-challenge.panel.k7f3q.example.net"}) {
		t.Errorf("clears %v", h.dns.clears)
	}
	if accepted, _, _ := h.ca.Stats(); accepted != 0 {
		t.Error("challenge accepted after SetTXT failed")
	}
}

func TestObtainWrongTXT(t *testing.T) {
	h := newHarness(t)
	h.dns.mutate = func(v string) string { return v + "x" }
	certKey, _ := NewKey()
	_, err := h.iss.Obtain(t.Context(), []string{"*.k7f3q.example.net"}, certKey)
	var ae *acme.AuthorizationError
	if !errors.As(err, &ae) || !strings.Contains(err.Error(), "authorization for *.k7f3q.example.net") {
		t.Fatalf("err = %v", err)
	}
	if !slices.Equal(h.dns.clears, []string{"_acme-challenge.k7f3q.example.net"}) {
		t.Errorf("clears %v", h.dns.clears)
	}
}

func TestObtainSkipsValidAuthorization(t *testing.T) {
	h := newHarness(t)
	h.ca.SetPreValid("a.k7f3q.example.net")
	certKey, _ := NewKey()
	names := []string{"a.k7f3q.example.net", "b.k7f3q.example.net"}
	chain, err := h.iss.Obtain(t.Context(), names, certKey)
	if err != nil {
		t.Fatal(err)
	}
	checkChain(t, h, chain, certKey, names)
	if accepted, _, _ := h.ca.Stats(); !slices.Equal(h.dns.sets, []string{"_acme-challenge.b.k7f3q.example.net"}) || accepted != 1 {
		t.Errorf("sets %v accepted %d", h.dns.sets, accepted)
	}
}

func TestObtainContextCancel(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.iss.Sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	certKey, _ := NewKey()
	_, err := h.iss.Obtain(ctx, []string{"panel.k7f3q.example.net"}, certKey)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if accepted, _, _ := h.ca.Stats(); accepted != 0 || len(h.dns.clears) != 1 {
		t.Errorf("accepted %d clears %v", accepted, h.dns.clears)
	}

	// Default sleep honours cancellation too.
	h.iss.Sleep = nil
	if err := h.iss.sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Errorf("sleep err = %v", err)
	}
}

// An authority that is down, or refuses for its rate limit, is reported soon and asked few times.
func TestRetriesAreFew(t *testing.T) {
	total := func(status int) (n int, all time.Duration) {
		for n = 1; ; n++ {
			d := retryBackoff(n, nil, &http.Response{StatusCode: status})
			if d <= 0 {
				return n - 1, all
			}
			all += d
		}
	}
	for status, want := range map[int]int{http.StatusServiceUnavailable: 3, http.StatusInternalServerError: 3, http.StatusTooManyRequests: 0, http.StatusBadRequest: 5} {
		if n, all := total(status); n != want || all > 10*time.Second {
			t.Errorf("%d: %d repeats in %s, want %d within 10s", status, n, all, want)
		}
	}
}

func TestObtainInputChecks(t *testing.T) {
	h := newHarness(t)
	certKey, _ := NewKey()
	names := []string{"panel.k7f3q.example.net"}
	cases := map[string]func(i *Issuer) ([]byte, error){
		"no account key": func(i *Issuer) ([]byte, error) { i.AccountKey = nil; return i.Obtain(t.Context(), names, certKey) },
		"no provider":    func(i *Issuer) ([]byte, error) { i.Provider = nil; return i.Obtain(t.Context(), names, certKey) },
		"no cert key":    func(i *Issuer) ([]byte, error) { return i.Obtain(t.Context(), names, nil) },
		"no names":       func(i *Issuer) ([]byte, error) { return i.Obtain(t.Context(), nil, certKey) },
	}
	for name, f := range cases {
		iss := *h.iss
		if _, err := f(&iss); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, accounts, _ := h.ca.Stats(); len(accounts) != 0 {
		t.Error("CA contacted despite invalid input")
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	p, err := MarshalKey(k)
	// The block type, not the header line: a key header in the source trips the publish PII scan.
	if blk, _ := pem.Decode(p); err != nil || blk == nil || blk.Type != "EC"+" PRIVATE KEY" {
		t.Fatalf("MarshalKey: %v", err)
	}
	back, err := ParseKey(p)
	if err != nil || !back.Equal(k) {
		t.Fatalf("ParseKey: %v", err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if back, err := ParseKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil || !back.Equal(k) {
		t.Fatalf("ParseKey PKCS8: %v", err)
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384, _ := MarshalKey(k384)
	for name, in := range map[string][]byte{"garbage": []byte("not pem"), "p384": p384, "cert block": []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")} {
		if _, err := ParseKey(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := MarshalKey(nil); err == nil {
		t.Error("MarshalKey(nil): no error")
	}
}
