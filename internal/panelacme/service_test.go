package panelacme

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeNames checks requests the way the service does (protocol v1) and records them.
type fakeNames struct {
	t      *testing.T
	pub    ed25519.PublicKey
	lastTS int64
	got    []string // "METHOD path body"
	status int
}

func (f *fakeNames) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if f.status != 0 {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(`{"error":"rate_limited","message":"Too many requests."}`))
		return
	}
	if r.URL.Path == "/v1/register" {
		var reg struct {
			Pubkey string `json:"pubkey"`
			TS     int64  `json:"ts"`
			Sig    string `json:"sig"`
		}
		_ = json.Unmarshal(body, &reg)
		pub, _ := base64.RawURLEncoding.DecodeString(reg.Pubkey)
		sig, _ := base64.RawURLEncoding.DecodeString(reg.Sig)
		if !ed25519.Verify(pub, []byte("wayhop-names-v1\nregister\n"+reg.Pubkey+"\n"+strconv.FormatInt(reg.TS, 10)), sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.pub = pub
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"label":"abcdefgh2345","zone":"names.example"}`))
		return
	}
	a := strings.TrimPrefix(r.Header.Get("Authorization"), "WayHop-Ed25519 ")
	kv := map[string]string{}
	for _, p := range strings.Split(a, ",") {
		k, v, _ := strings.Cut(p, "=")
		kv[k] = v
	}
	ts, _ := strconv.ParseInt(kv["ts"], 10, 64)
	sum := sha256.Sum256(body)
	msg := "wayhop-names-v1\n" + r.Method + "\n" + r.URL.Path + "\n" + kv["ts"] + "\n" + hex.EncodeToString(sum[:])
	sig, _ := base64.RawURLEncoding.DecodeString(kv["sig"])
	if kv["label"] != "abcdefgh2345" || ts <= f.lastTS || !ed25519.Verify(f.pub, []byte(msg), sig) {
		f.t.Errorf("refused %s %s: %q", r.Method, r.URL.Path, a)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.lastTS = ts
	f.got = append(f.got, r.Method+" "+r.URL.Path+" "+string(body))
	if strings.HasSuffix(r.URL.Path, "/addresses") {
		_, _ = w.Write([]byte(`{"names":["10-77-0-1.abcdefgh2345.names.example"]}`))
		return
	}
	_, _ = w.Write([]byte(`{}`))
}

func TestNameServiceSpeaksProtocolV1(t *testing.T) {
	seed, err := NewServiceSeed()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ServiceKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeNames{t: t}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	ctx := context.Background()
	domain, err := Register(ctx, srv.Client(), srv.URL, key, time.Now())
	if err != nil || domain != "abcdefgh2345.names.example" {
		t.Fatalf("Register = %q, %v", domain, err)
	}
	// One fixed second: every request still gets a ts above the one before.
	fixed := time.Unix(1_900_000_000, 0)
	n := &NameService{URL: srv.URL, Domain: domain, Key: key, Client: srv.Client(), Now: func() time.Time { return fixed }}
	names, err := n.SetAddresses(ctx, []net.IP{net.ParseIP("10.77.0.1"), net.ParseIP("203.0.113.9"), net.ParseIP("fd00::1")})
	if err != nil || len(names) != 1 {
		t.Fatalf("SetAddresses = %v, %v", names, err)
	}
	if err := n.SetTXT(ctx, "_acme-challenge."+domain, strings.Repeat("A", 43)); err != nil {
		t.Fatal(err)
	}
	if err := n.ClearTXT(ctx, "_acme-challenge."+domain+"."); err != nil {
		t.Fatal(err)
	}
	if err := n.SetTXT(ctx, "_acme-challenge.other.names.example", "x"); err == nil {
		t.Fatal("a challenge name of another label was sent")
	}
	if err := n.Delete(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`PUT /v1/names/abcdefgh2345/addresses {"addresses":["10.77.0.1"]}`,
		`PUT /v1/names/abcdefgh2345/challenge {"value":"` + strings.Repeat("A", 43) + `"}`,
		`DELETE /v1/names/abcdefgh2345/challenge `,
		`DELETE /v1/names/abcdefgh2345 `,
	}
	if strings.Join(f.got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sent:\n%s", strings.Join(f.got, "\n"))
	}

	f.status = http.StatusTooManyRequests
	err = n.ClearTXT(ctx, "_acme-challenge."+domain)
	var se *ServiceError
	if !errors.As(err, &se) || se.Status != 429 || se.Code != "rate_limited" || se.RetryAfter != 2*time.Minute {
		t.Fatalf("refusal: %#v", err)
	}
}

func TestNameServiceRefusesPlainHTTPAndRedirects(t *testing.T) {
	key, _ := ServiceKey(strings.Repeat("A", 43))
	if _, err := Register(context.Background(), nil, "http://names.example", key, time.Now()); err == nil {
		t.Fatal("registered over plain http")
	}
	hits := 0
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	n := &NameService{URL: redir.URL, Domain: "abcdefgh2345.names.example", Key: key, Client: redir.Client()}
	if err := n.Delete(context.Background()); err == nil || hits != 0 {
		t.Fatalf("redirect followed: err=%v hits=%d", err, hits)
	}
}

func TestServiceKeyAndDashedName(t *testing.T) {
	for _, bad := range []string{"", "short", strings.Repeat("A", 42), strings.Repeat("A", 42) + "="} {
		if _, err := ServiceKey(bad); err == nil {
			t.Errorf("ServiceKey(%q) accepted", bad)
		}
	}
	if got := DashedName(net.ParseIP("192.168.77.1"), "abcdefgh2345.names.example"); got != "192-168-77-1.abcdefgh2345.names.example" {
		t.Fatalf("DashedName = %q", got)
	}
	if DashedName(net.ParseIP("fd00::1"), "x.example") != "" {
		t.Fatal("an IPv6 address got a name")
	}
}
