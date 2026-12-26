// Package panelacme obtains a publicly trusted certificate for the router web
// panel through ACME DNS-01 (Let's Encrypt by default). The router keeps its
// ACME account key across runs; a Provider publishes the TXT records.
package panelacme

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// LetsEncryptURL is the production Let's Encrypt ACME directory.
const LetsEncryptURL = "https://acme-v02.api.letsencrypt.org/directory"

// TestDirectoryURL, set at build time (-ldflags -X), sends every order and renewal question to
// another ACME directory, such as Let's Encrypt's staging one, whose certificates no browser
// trusts and whose limits a test cannot use up. Empty in releases.
var TestDirectoryURL = ""

// directory is the ACME directory to use when the caller names none.
func directory(u string) string { return cmp.Or(u, TestDirectoryURL, LetsEncryptURL) }

const (
	defaultPropagation = 30 * time.Second
	defaultHTTPTimeout = 60 * time.Second
	cleanupTimeout     = 30 * time.Second
)

// Provider answers DNS-01 by publishing TXT records.
type Provider interface {
	// SetTXT publishes value at fqdn (for example "_acme-challenge.home.duckdns.org"),
	// replacing any earlier value there.
	SetTXT(ctx context.Context, fqdn, value string) error
	// ClearTXT removes the TXT record at fqdn.
	ClearTXT(ctx context.Context, fqdn string) error
}

// AddressPublisher is optionally implemented by a provider that can point the
// public name at an address.
type AddressPublisher interface {
	SetAddress(ctx context.Context, name string, ip net.IP) error
}

// Issuer obtains certificates from an ACME CA using DNS-01.
type Issuer struct {
	DirectoryURL string        // "" means LetsEncryptURL
	AccountKey   crypto.Signer // ECDSA P-256, kept by the caller across runs
	Provider     Provider
	HTTPClient   *http.Client  // nil means a client with a 60s timeout
	Propagation  time.Duration // pause after SetTXT before the CA is told to check; 0 means 30s
	// Sleep waits for d or until ctx is done. nil means a context-aware timer.
	Sleep func(ctx context.Context, d time.Duration) error
}

// retryBackoff is how the ACME client repeats a refused request. Its default repeats a server error every
// ten seconds for as long as the context lives: ten minutes in which the panel shows nothing, the
// certificate loop does nothing else and an authority in trouble is asked sixty times. Three repeats
// here; past them the reason is returned, and the caller tries again on its own schedule, an hour
// later. A rate limit is not repeated at all.
func retryBackoff(n int, _ *http.Request, resp *http.Response) time.Duration {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return 0
	case resp.StatusCode == http.StatusBadRequest && n <= 5: // a stale nonce: the answer brought a new one
		return 200 * time.Millisecond
	case n <= 3:
		return time.Second << (n - 1)
	}
	return 0
}

// Obtain registers the account if needed (terms accepted, no contact),
// orders a certificate for names (wildcards allowed), answers every pending
// authorization one at a time, finalizes the order with a CSR signed by
// certKey and returns the issued chain as PEM, leaf first.
//
// The TXT record of each authorization is cleared even when the
// authorization fails or ctx is cancelled. Clearing is best effort: a
// leftover challenge record is harmless and is replaced on the next run.
func (i *Issuer) Obtain(ctx context.Context, names []string, certKey crypto.Signer) ([]byte, error) {
	switch {
	case i.AccountKey == nil:
		return nil, errors.New("panelacme: account key is required")
	case i.Provider == nil:
		return nil, errors.New("panelacme: DNS provider is required")
	case certKey == nil:
		return nil, errors.New("panelacme: certificate key is required")
	case len(names) == 0:
		return nil, errors.New("panelacme: no names to certify")
	}
	cl := &acme.Client{
		Key:          i.AccountKey,
		DirectoryURL: directory(i.DirectoryURL),
		HTTPClient:   i.HTTPClient,
		UserAgent:    "wayhop-panelacme",
		RetryBackoff: retryBackoff,
	}
	if cl.HTTPClient == nil {
		cl.HTTPClient = &http.Client{Timeout: defaultHTTPTimeout}
	}

	_, err := cl.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, fmt.Errorf("panelacme: register account: %w", err)
	}
	order, err := cl.AuthorizeOrder(ctx, acme.DomainIDs(names...))
	if err != nil {
		return nil, fmt.Errorf("panelacme: create order: %w", err)
	}
	for _, u := range order.AuthzURLs {
		if err := i.authorize(ctx, cl, u); err != nil {
			return nil, err
		}
	}
	order, err = cl.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("panelacme: wait for order: %w", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: names}, certKey)
	if err != nil {
		return nil, fmt.Errorf("panelacme: build CSR: %w", err)
	}
	der, _, err := cl.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("panelacme: finalize order: %w", err)
	}
	return encodeChain(der, certKey)
}

// authorize answers one authorization. A valid authorization is skipped.
func (i *Issuer) authorize(ctx context.Context, cl *acme.Client, url string) (err error) {
	z, err := cl.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("panelacme: fetch authorization: %w", err)
	}
	base := strings.TrimPrefix(z.Identifier.Value, "*.")
	name := base
	if z.Wildcard {
		name = "*." + base
	}
	switch z.Status {
	case acme.StatusValid:
		return nil
	case acme.StatusPending:
	default:
		return fmt.Errorf("panelacme: authorization for %s is %s", name, z.Status)
	}
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == "dns-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("panelacme: authorization for %s offers no dns-01 challenge", name)
	}
	value, err := cl.DNS01ChallengeRecord(chal.Token)
	if err != nil {
		return fmt.Errorf("panelacme: authorization for %s: %w", name, err)
	}

	fqdn := "_acme-challenge." + base
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
		defer cancel()
		_ = i.Provider.ClearTXT(cctx, fqdn)
	}()
	if err = i.Provider.SetTXT(ctx, fqdn, value); err != nil {
		return fmt.Errorf("panelacme: publish TXT for %s: %w", name, err)
	}
	if err = i.sleep(ctx, cmp.Or(i.Propagation, defaultPropagation)); err != nil {
		return fmt.Errorf("panelacme: authorization for %s: %w", name, err)
	}
	if chal.Status == acme.StatusPending {
		if _, err = cl.Accept(ctx, chal); err != nil {
			return fmt.Errorf("panelacme: accept challenge for %s: %w", name, err)
		}
	}
	if _, err = cl.WaitAuthorization(ctx, url); err != nil {
		return fmt.Errorf("panelacme: authorization for %s: %w", name, err)
	}
	return nil
}

func (i *Issuer) sleep(ctx context.Context, d time.Duration) error {
	if i.Sleep != nil {
		return i.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// encodeChain checks that the leaf carries certKey and PEM-encodes the chain.
func encodeChain(der [][]byte, certKey crypto.Signer) ([]byte, error) {
	if len(der) == 0 {
		return nil, errors.New("panelacme: finalize order: empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return nil, fmt.Errorf("panelacme: finalize order: parse leaf: %w", err)
	}
	pub, ok := certKey.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return nil, errors.New("panelacme: finalize order: issued certificate does not match the key")
	}
	var buf bytes.Buffer
	for _, b := range der {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: b})
	}
	return buf.Bytes(), nil
}

// NewKey returns a new ECDSA P-256 key.
func NewKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalKey encodes k as a PEM "EC PRIVATE KEY" block.
func MarshalKey(k *ecdsa.PrivateKey) ([]byte, error) {
	if k == nil {
		return nil, errors.New("panelacme: nil key")
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("panelacme: marshal key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// ParseKey decodes a P-256 key from a PEM "EC PRIVATE KEY" or PKCS#8
// "PRIVATE KEY" block.
func ParseKey(pemBytes []byte) (*ecdsa.PrivateKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("panelacme: no PEM block in key data")
	}
	var k *ecdsa.PrivateKey
	switch blk.Type {
	case "EC PRIVATE KEY":
		var err error
		if k, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("panelacme: parse key: %w", err)
		}
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("panelacme: parse key: %w", err)
		}
		var ok bool
		if k, ok = parsed.(*ecdsa.PrivateKey); !ok {
			return nil, errors.New("panelacme: key is not ECDSA")
		}
	default:
		return nil, fmt.Errorf("panelacme: unexpected PEM block %q", blk.Type)
	}
	if k.Curve != elliptic.P256() {
		return nil, errors.New("panelacme: key is not P-256")
	}
	return k, nil
}
