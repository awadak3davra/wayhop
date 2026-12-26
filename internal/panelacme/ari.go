package panelacme

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ari.go is ACME Renewal Information (RFC 9773): the certificate authority's own word on when a
// certificate should be renewed. golang.org/x/crypto/acme does not speak it, and it needs no account
// or signature, only two GETs: the directory names the renewalInfo resource, and that resource,
// asked about one certificate, answers with a window. Let's Encrypt moves the window into the past
// for a certificate it is about to revoke (an incident on its side), which is the case a fixed
// schedule cannot see.

// ErrNoARI is a directory that does not offer renewal information.
var ErrNoARI = errors.New("the certificate authority offers no renewal information")

// RenewalWindow is the authority's suggested window for renewing one certificate.
type RenewalWindow struct {
	Start, End time.Time
	// RetryAfter is when to ask again (the answer's Retry-After, kept between an hour and a day).
	RetryAfter time.Duration
}

const (
	ariMinRetry     = time.Hour
	ariMaxRetry     = 24 * time.Hour
	ariDefaultRetry = 6 * time.Hour
	ariMaxBody      = 64 << 10
)

// CertID is the certificate's identifier for renewalInfo: the authority key identifier and the
// serial number's DER content octets, each base64url without padding, joined by a dot.
func CertID(leaf *x509.Certificate) (string, error) {
	if leaf == nil || len(leaf.AuthorityKeyId) == 0 || leaf.SerialNumber == nil || leaf.SerialNumber.Sign() < 0 {
		return "", errors.New("the certificate has no authority key identifier or serial number")
	}
	serial := leaf.SerialNumber.Bytes()
	if len(serial) == 0 || serial[0]&0x80 != 0 {
		serial = append([]byte{0}, serial...) // DER INTEGER: a positive number keeps its sign bit clear
	}
	enc := base64.RawURLEncoding
	return enc.EncodeToString(leaf.AuthorityKeyId) + "." + enc.EncodeToString(serial), nil
}

// RenewalInfo asks the authority at directoryURL ("" means LetsEncryptURL) for leaf's window.
func RenewalInfo(ctx context.Context, client *http.Client, directoryURL string, leaf *x509.Certificate, now time.Time) (RenewalWindow, error) {
	if client == nil {
		client = &http.Client{Timeout: defaultHTTPTimeout}
	}
	id, err := CertID(leaf)
	if err != nil {
		return RenewalWindow{}, err
	}
	var dir struct {
		RenewalInfo string `json:"renewalInfo"`
	}
	if _, err := ariGet(ctx, client, directory(directoryURL), &dir); err != nil {
		return RenewalWindow{}, fmt.Errorf("ACME directory: %w", err)
	}
	if !strings.HasPrefix(dir.RenewalInfo, "https://") {
		return RenewalWindow{}, ErrNoARI
	}
	var ri struct {
		SuggestedWindow struct {
			Start time.Time `json:"start"`
			End   time.Time `json:"end"`
		} `json:"suggestedWindow"`
	}
	hdr, err := ariGet(ctx, client, strings.TrimSuffix(dir.RenewalInfo, "/")+"/"+id, &ri)
	if err != nil {
		return RenewalWindow{}, fmt.Errorf("renewal information: %w", err)
	}
	w := RenewalWindow{Start: ri.SuggestedWindow.Start, End: ri.SuggestedWindow.End, RetryAfter: retryAfter(hdr.Get("Retry-After"), now)}
	if w.Start.IsZero() || !w.End.After(w.Start) {
		return RenewalWindow{}, errors.New("renewal information: no valid suggested window")
	}
	return w, nil
}

// ariGet fetches a small JSON document into v.
func ariGet(ctx context.Context, client *http.Client, url string, v any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, ariMaxBody)).Decode(v); err != nil {
		return nil, fmt.Errorf("unreadable answer: %w", err)
	}
	return resp.Header, nil
}

// retryAfter reads a Retry-After value (seconds or an HTTP date), kept between ariMinRetry and
// ariMaxRetry; absent or unreadable is ariDefaultRetry.
func retryAfter(v string, now time.Time) time.Duration {
	d := ariDefaultRetry
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	return min(max(d, ariMinRetry), ariMaxRetry)
}
