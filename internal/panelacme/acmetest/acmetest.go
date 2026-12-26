// Package acmetest is a certificate authority and a DuckDNS for tests: enough of RFC 8555 (DNS-01 only)
// and of the DuckDNS update API to run the panel's whole way from a name and a token to a certificate
// in service, with nothing outside this process. Only tests import it.
package acmetest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CA is a minimal ACME server. Signatures are not verified, but a challenge is answered only by the TXT
// value that belongs to the account key the order was made with.
type CA struct {
	Server *httptest.Server
	Cert   *x509.Certificate // the root every leaf is signed by
	// LeafLife is how long a certificate is valid from now; it starts an hour ago, as Let's Encrypt's do.
	LeafLife time.Duration
	// Now is the CA's clock, time.Now unless a test moves it.
	Now func() time.Time

	txt func(fqdn string) string
	key *ecdsa.PrivateKey

	mu       sync.Mutex
	down     bool
	preValid map[string]bool
	nonce    int
	serial   int64
	accounts []accountKey // in the order they registered
	statuses []int        // what newAccount answered
	accepted int
	issued   int
	authz    []*authz
	orders   []*order
}

type accountKey struct{ thumbprint string }

type authz struct {
	ident    string
	wildcard bool
	status   string
	token    string
	account  int
}

type order struct {
	authz  []int
	idents []string
	pem    []byte
}

// NewCA starts a CA that reads the answers to its challenges with txt. Close its Server when done.
func NewCA(txt func(fqdn string) string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	ca := &CA{Cert: cert, LeafLife: 24 * time.Hour, Now: time.Now, txt: txt, key: key, serial: 1, preValid: map[string]bool{}}
	ca.Server = httptest.NewServer(ca)
	return ca, nil
}

// Directory is the ACME directory's address.
func (ca *CA) Directory() string { return ca.Server.URL + "/dir" }

// SetDown makes every request fail with 503, as an authority under maintenance does.
func (ca *CA) SetDown(down bool) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.down = down
}

// SetPreValid answers name's authorization as already valid: an earlier order proved it.
func (ca *CA) SetPreValid(name string) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.preValid[name] = true
}

// Stats is how many challenges were accepted, what each account request was answered and how many
// certificates were issued.
func (ca *CA) Stats() (accepted int, accounts []int, issued int) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.accepted, slices.Clone(ca.statuses), ca.issued
}

func answer(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, code int, kind, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "urn:ietf:params:acme:error:" + kind, "detail": detail, "status": code})
}

// signed is the parts of a request's JWS the CA reads.
type signed struct {
	Protected string `json:"protected"`
	Payload   string `json:"payload"`
}

type protected struct {
	JWK *struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
		Y   string `json:"y"`
	} `json:"jwk"`
	KID string `json:"kid"`
}

// thumbprint is RFC 7638 for an EC key: its required members, in order, with no spaces.
func (p protected) thumbprint() string {
	if p.JWK == nil {
		return ""
	}
	sum := sha256.Sum256(fmt.Appendf(nil, `{"crv":%q,"kty":%q,"x":%q,"y":%q}`, p.JWK.Crv, p.JWK.Kty, p.JWK.X, p.JWK.Y))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (ca *CA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.down {
		problem(w, http.StatusServiceUnavailable, "serverInternal", "the service is down for maintenance")
		return
	}
	ca.nonce++
	w.Header().Set("Replay-Nonce", "nonce-"+strconv.Itoa(ca.nonce))
	base := ca.Server.URL
	switch r.URL.Path {
	case "/dir":
		answer(w, http.StatusOK, map[string]any{
			"newNonce": base + "/nonce", "newAccount": base + "/acct", "newOrder": base + "/new-order",
			"revokeCert": base + "/revoke", "keyChange": base + "/key",
			"meta": map[string]any{"termsOfService": base + "/tos"},
		})
		return
	case "/nonce":
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var jws signed
	_ = json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&jws)
	payload, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
	head, _ := base64.RawURLEncoding.DecodeString(jws.Protected)
	var prot protected
	_ = json.Unmarshal(head, &prot)
	account := -1
	if n, err := strconv.Atoi(strings.TrimPrefix(prot.KID, base+"/acct/")); err == nil && n > 0 && n <= len(ca.accounts) {
		account = n - 1
	}

	p := r.URL.Path
	if p == "/acct" {
		thumb := prot.thumbprint()
		code := http.StatusOK
		n := slices.IndexFunc(ca.accounts, func(a accountKey) bool { return a.thumbprint == thumb })
		if n < 0 {
			ca.accounts = append(ca.accounts, accountKey{thumb})
			n, code = len(ca.accounts)-1, http.StatusCreated
		}
		ca.statuses = append(ca.statuses, code)
		w.Header().Set("Location", base+"/acct/"+strconv.Itoa(n+1))
		answer(w, code, map[string]any{"status": "valid"})
		return
	}
	if account < 0 {
		problem(w, http.StatusBadRequest, "accountDoesNotExist", "no such account")
		return
	}
	kind, rest, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	n, err := strconv.Atoi(rest)
	if kind != "new-order" && (err != nil || n < 0) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch kind {
	case "new-order":
		var req struct {
			Identifiers []struct{ Type, Value string }
		}
		_ = json.Unmarshal(payload, &req)
		o := &order{}
		for _, id := range req.Identifiers {
			name := strings.TrimPrefix(id.Value, "*.")
			a := &authz{ident: name, wildcard: name != id.Value, status: "pending", token: fmt.Sprintf("tok-%d", len(ca.authz)), account: account}
			if ca.preValid[id.Value] {
				a.status = "valid"
			}
			o.authz = append(o.authz, len(ca.authz))
			o.idents = append(o.idents, id.Value)
			ca.authz = append(ca.authz, a)
		}
		ca.orders = append(ca.orders, o)
		n = len(ca.orders) - 1
		w.Header().Set("Location", base+"/order/"+strconv.Itoa(n))
		answer(w, http.StatusCreated, ca.orderJSON(n))
	case "order":
		if n >= len(ca.orders) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Location", base+"/order/"+rest)
		answer(w, http.StatusOK, ca.orderJSON(n))
	case "authz", "chall":
		if n >= len(ca.authz) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		a := ca.authz[n]
		if kind == "authz" {
			answer(w, http.StatusOK, ca.authzJSON(n))
			return
		}
		ca.accepted++
		sum := sha256.Sum256([]byte(a.token + "." + ca.accounts[a.account].thumbprint))
		a.status = "invalid"
		if ca.txt("_acme-challenge."+a.ident) == base64.RawURLEncoding.EncodeToString(sum[:]) {
			a.status = "valid"
		}
		answer(w, http.StatusOK, ca.challengeJSON(n))
	case "finalize":
		if n >= len(ca.orders) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		if err := ca.issue(ca.orders[n], req.CSR); err != nil {
			problem(w, http.StatusBadRequest, "badCSR", err.Error())
			return
		}
		w.Header().Set("Location", base+"/order/"+rest)
		answer(w, http.StatusOK, ca.orderJSON(n))
	case "cert":
		if n >= len(ca.orders) || ca.orders[n].pem == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(ca.orders[n].pem)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (ca *CA) issue(o *order, csrB64 string) error {
	if ca.status(o) != "ready" {
		return errors.New("the order is not ready")
	}
	der, err := base64.RawURLEncoding.DecodeString(csrB64)
	if err != nil {
		return err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return err
	}
	if err := csr.CheckSignature(); err != nil {
		return err
	}
	names, want := slices.Clone(csr.DNSNames), slices.Clone(o.idents)
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		return fmt.Errorf("the request names %v, the order %v", names, want)
	}
	leaf, err := ca.sign(csr.DNSNames, csr.PublicKey)
	if err != nil {
		return err
	}
	o.pem = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})...)
	ca.issued++
	return nil
}

func (ca *CA) sign(names []string, pub crypto.PublicKey) ([]byte, error) {
	ca.serial++
	return x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(ca.serial), DNSNames: names,
		NotBefore: ca.Now().Add(-time.Hour), NotAfter: ca.Now().Add(ca.LeafLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, ca.Cert, pub, ca.key)
}

func (ca *CA) status(o *order) string {
	status := "ready"
	for _, n := range o.authz {
		switch ca.authz[n].status {
		case "invalid":
			return "invalid"
		case "pending":
			status = "pending"
		}
	}
	return status
}

func (ca *CA) orderJSON(i int) map[string]any {
	o, n := ca.orders[i], strconv.Itoa(i)
	var urls []string
	var ids []map[string]string
	for k, a := range o.authz {
		urls = append(urls, ca.Server.URL+"/authz/"+strconv.Itoa(a))
		ids = append(ids, map[string]string{"type": "dns", "value": o.idents[k]})
	}
	m := map[string]any{"status": ca.status(o), "identifiers": ids, "authorizations": urls, "finalize": ca.Server.URL + "/finalize/" + n}
	if o.pem != nil {
		m["status"] = "valid"
		m["certificate"] = ca.Server.URL + "/cert/" + n
	}
	return m
}

func (ca *CA) challengeJSON(n int) map[string]any {
	a := ca.authz[n]
	c := map[string]any{"type": "dns-01", "url": ca.Server.URL + "/chall/" + strconv.Itoa(n), "token": a.token, "status": a.status}
	if a.status == "invalid" {
		c["error"] = map[string]any{"type": "urn:ietf:params:acme:error:unauthorized", "detail": "incorrect TXT record"}
	}
	return c
}

func (ca *CA) authzJSON(n int) map[string]any {
	a := ca.authz[n]
	chals := []any{ca.challengeJSON(n)}
	if !a.wildcard {
		chals = append([]any{map[string]any{"type": "http-01", "url": ca.Server.URL + "/unused", "token": "h", "status": "pending"}}, chals...)
	}
	return map[string]any{
		"identifier": map[string]string{"type": "dns", "value": a.ident},
		"status":     a.status, "wildcard": a.wildcard, "challenges": chals,
	}
}

// DuckDNS is one DuckDNS account with one name: it holds a single TXT value and answers it for every
// name under its own, as the real one does.
type DuckDNS struct {
	Server *httptest.Server

	label, token string
	mu           sync.Mutex
	slow         time.Duration
	txt          string
	ip           string
	sets         int
	refused      int
}

// NewDuckDNS starts a DuckDNS that knows label under token.
func NewDuckDNS(label, token string) *DuckDNS {
	d := &DuckDNS{label: label, token: token}
	d.Server = httptest.NewServer(d)
	return d
}

// SetSlow makes every answer from now on wait for delay, or for the caller to give up.
func (d *DuckDNS) SetSlow(delay time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.slow = delay
}

func (d *DuckDNS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	slow := d.slow
	d.mu.Unlock()
	if slow > 0 {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(slow):
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	q := r.URL.Query()
	if q.Get("domains") != d.label || q.Get("token") != d.token {
		d.refused++
		_, _ = io.WriteString(w, "KO")
		return
	}
	switch {
	case q.Has("txt") && q.Get("clear") == "true":
		d.txt = ""
	case q.Has("txt"):
		d.txt = q.Get("txt")
		d.sets++
	case q.Get("clear") == "true":
		d.ip = ""
	case q.Has("ip"):
		d.ip = q.Get("ip")
	}
	_, _ = io.WriteString(w, "OK\n")
}

// TXT is what a resolver would answer for fqdn.
func (d *DuckDNS) TXT(fqdn string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if name := d.label + ".duckdns.org"; fqdn == name || strings.HasSuffix(fqdn, "."+name) {
		return d.txt
	}
	return ""
}

// State is the address record, the TXT value, how many times a TXT was set and how many requests were
// refused.
func (d *DuckDNS) State() (ip, txt string, sets, refused int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ip, d.txt, d.sets, d.refused
}
