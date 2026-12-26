package config

import (
	"strings"
	"testing"
)

func TestPanelTLSValidate(t *testing.T) {
	ok := func() *Config {
		c := Default()
		c.PanelTLS = &PanelTLS{Listen: ":8443", Cert: "/etc/wayhop/tls/fullchain.pem", Key: "/etc/wayhop/tls/key.pem"}
		return c
	}
	if err := ok().Validate(); err != nil {
		t.Fatalf("a good panel_tls refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"no port", func(c *Config) { c.PanelTLS.Listen = "8443" }, "host:port"},
		{"the panel's own port", func(c *Config) { c.PanelTLS.Listen = ":" + itoa(c.Ports.UI) }, "leave listen empty"},
		{"relative cert", func(c *Config) { c.PanelTLS.Cert = "fullchain.pem" }, "absolute"},
		{"empty key", func(c *Config) { c.PanelTLS.Key = "" }, "absolute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mod(c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
		})
	}
	// No listen: the panel's own port answers TLS, and no other port is asked for.
	same := ok()
	same.PanelTLS.Listen = ""
	if err := same.Validate(); err != nil {
		t.Fatalf("panel_tls without listen refused: %v", err)
	}
	c := Default()
	if err := c.Validate(); err != nil || c.PanelTLS != nil {
		t.Fatalf("the default has no panel_tls and is valid: %v", err)
	}
}

// testDuckToken has the shape of a DuckDNS token and is nobody's.
const testDuckToken = "00000000-0000-4000-8000-000000000000"

func TestPanelACMEValidateAndRedact(t *testing.T) {
	ok := func() *Config {
		c := Default()
		c.PanelTLS = &PanelTLS{ACME: &PanelACME{Provider: PanelACMEDuckDNS, Domain: "myhome.duckdns.org", Token: testDuckToken}}
		return c
	}
	if err := ok().Validate(); err != nil {
		t.Fatalf("a good acme block refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*PanelACME, *PanelTLS)
		want string
	}{
		{"provider", func(a *PanelACME, _ *PanelTLS) { a.Provider = "route53" }, "not supported"},
		{"domain elsewhere", func(a *PanelACME, _ *PanelTLS) { a.Domain = "panel.example.org" }, "duckdns.org"},
		{"bare duckdns.org", func(a *PanelACME, _ *PanelTLS) { a.Domain = "duckdns.org" }, "duckdns.org"},
		{"token shape", func(a *PanelACME, _ *PanelTLS) { a.Token = "not-a-token" }, "not a DuckDNS token"},
		{"files beside acme", func(_ *PanelACME, p *PanelTLS) { p.Cert = "/etc/wayhop/tls/fullchain.pem" }, "leave them empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mod(c.PanelTLS.ACME, c.PanelTLS)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), testDuckToken) {
				t.Fatal("the error echoes the token")
			}
		})
	}
	c := ok()
	r := c.Redacted()
	if r.PanelTLS.ACME.Token != RedactedMark || c.PanelTLS.ACME.Token != testDuckToken {
		t.Fatalf("redaction: copy %q, original %q", r.PanelTLS.ACME.Token, c.PanelTLS.ACME.Token)
	}
	// A redacted export still validates, so it can be imported back.
	if err := r.Validate(); err != nil {
		t.Fatalf("the redacted config does not validate: %v", err)
	}
}

func TestPanelACMEServiceValidate(t *testing.T) {
	const seed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	ok := func() *Config {
		c := Default()
		c.PanelTLS = &PanelTLS{ACME: &PanelACME{Provider: PanelACMEService, Domain: "abcdefgh2345.names.example",
			Token: seed, Service: "https://names.example"}}
		return c
	}
	if err := ok().Validate(); err != nil {
		t.Fatalf("a good service block refused: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*PanelACME)
		want string
	}{
		{"label shape", func(a *PanelACME) { a.Domain = "myhome.names.example" }, "name service issued"},
		{"bare zone", func(a *PanelACME) { a.Domain = "abcdefgh2345.example" }, "name service issued"},
		{"seed shape", func(a *PanelACME) { a.Token = "short" }, "not a name service key"},
		{"plain http", func(a *PanelACME) { a.Service = "http://names.example" }, "https address"},
		{"path", func(a *PanelACME) { a.Service = "https://names.example/v1" }, "https address"},
		{"no service", func(a *PanelACME) { a.Service = "" }, "https address"},
		{"service on duckdns", func(a *PanelACME) {
			a.Provider, a.Domain, a.Token = PanelACMEDuckDNS, "myhome.duckdns.org", testDuckToken
		}, "name service only"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mod(c.PanelTLS.ACME)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), seed) {
				t.Fatal("the error echoes the key")
			}
		})
	}
	r := ok().Redacted()
	if r.PanelTLS.ACME.Token != RedactedMark {
		t.Fatalf("the key is not redacted: %q", r.PanelTLS.ACME.Token)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("the redacted config does not validate: %v", err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}
