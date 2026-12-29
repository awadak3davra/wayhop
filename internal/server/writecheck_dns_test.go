package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// U-B7: a DNS rule took any text as query type and domain suffix, emitted verbatim for the core to
// refuse at start. New entries are refused at the write; stored ones stay editable.
func TestHandleSetDNS_RefusesBadRuleEntries(t *testing.T) {
	plane := func(r model.DNSRule) []byte {
		r.ID, r.Server = "r1", "secure"
		b, _ := json.Marshal(model.DNSSettings{Enabled: true, Final: "secure", Servers: []model.DNSServer{
			{Tag: "secure", Type: "https", Server: "1.1.1.1", Detour: "grp", Enabled: true},
		}, Rules: []model.DNSRule{r}})
		return b
	}
	put := func(s *Server, body []byte) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleSetDNS(w, dnsPut(body, s.store.Gen()))
		return w
	}
	for name, r := range map[string]model.DNSRule{
		"type XYZ":         {QueryType: []string{"A", "XYZ"}},
		"type 65536":       {QueryType: []string{"65536"}},
		"type -1":          {QueryType: []string{"-1"}},
		"suffix spaces":    {DomainSuffix: []string{"bad pattern!!"}},
		"suffix star":      {DomainSuffix: []string{"star.*"}},
		"suffix two words": {DomainSuffix: []string{"two words.example"}},
		"suffix empty lbl": {DomainSuffix: []string{"a..b"}},
		"domain dot":       {Domain: []string{".x.com"}},
		"domain bang":      {Domain: []string{"x!.com"}},
	} {
		s := dnsSeed(t)
		if w := put(s, plane(r)); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d (%s), want 400", name, w.Code, w.Body)
		}
		if s.store.Profile().DNS != nil {
			t.Errorf("%s: the refused plane was stored", name)
		}
	}

	s := dnsSeed(t)
	good := model.DNSRule{QueryType: []string{"a", "AAAA", "https", "65", "0", "65535"},
		DomainSuffix: []string{".ok.example", "ok.example.org", "пример.рф", "xn--p1ai"}, Domain: []string{"www.example.com"}}
	if w := put(s, plane(good)); w.Code != http.StatusOK {
		t.Fatalf("good rule = %d (%s), want 200", w.Code, w.Body)
	}
	if got := strings.Join(s.store.Profile().DNS.Rules[0].QueryType, ","); got != "A,AAAA,HTTPS,65,0,65535" {
		t.Errorf("stored query types %q, want names upper case", got)
	}

	// A plane stored with a bad entry before this check can still be saved with that entry kept.
	legacy := &model.DNSSettings{Enabled: true, Final: "secure", Servers: []model.DNSServer{
		{Tag: "secure", Type: "https", Server: "1.1.1.1", Detour: "grp", Enabled: true},
	}, Rules: []model.DNSRule{{ID: "r1", Server: "secure", QueryType: []string{"XYZ"}, DomainSuffix: []string{"bad pattern!!"}}}}
	if err := s.store.SetDNS(legacy); err != nil {
		t.Fatal(err)
	}
	if w := put(s, plane(model.DNSRule{QueryType: []string{"XYZ"}, DomainSuffix: []string{"bad pattern!!", "new.example"}})); w.Code != http.StatusOK {
		t.Errorf("an edit that keeps stored entries = %d (%s), want 200", w.Code, w.Body)
	}
}

// "1.1.1" is a slip of the finger, not a host name; a server stored with one stays editable.
func TestSetDNSReadsAServersAddress(t *testing.T) {
	put := func(s *Server, server string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(model.DNSSettings{Enabled: true, Final: "p", Servers: []model.DNSServer{{Tag: "p", Type: "https", Server: "192.0.2.53", Enabled: true},
			{Tag: "d", Type: "tls", Server: server, DomainResolver: "p", Enabled: true}}})
		w := httptest.NewRecorder()
		s.handleSetDNS(w, dnsPut(b, s.store.Gen()))
		return w
	}
	for in, want := range map[string]string{" 192.0.2.7 ": "192.0.2.7", "[2001:db8::7]": "2001:db8::7", "Пример.рф": "xn--e1afmkfd.xn--p1ai", "dns.example": "dns.example",
		"1.1.1": "", "999.1.1.1": "", "192.0.2.7:853": "", "tls://dns.example": ""} {
		s := dnsSeed(t)
		w := put(s, in)
		if want == "" {
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "is not an IP address or a host name") {
				t.Errorf("%q = %d %s, want it refused by name", in, w.Code, w.Body)
			}
			continue
		}
		if d := s.store.Profile().DNS; w.Code != http.StatusOK || d.Servers[1].Server != want {
			t.Errorf("%q = %d %s, stored %+v", in, w.Code, w.Body, d)
		}
	}
	for sni, ok := range map[string]bool{"dns.example": true, "192.0.2.7": true, "https://dns.example/q": false, "192.0.2.7:853": false} {
		s := dnsSeed(t)
		b, _ := json.Marshal(model.DNSSettings{Enabled: true, Final: "p", Servers: []model.DNSServer{{Tag: "p", Type: "tls", Server: "192.0.2.53", SNI: sni, Enabled: true}}})
		w := httptest.NewRecorder()
		if s.handleSetDNS(w, dnsPut(b, s.store.Gen())); (w.Code == http.StatusOK) != ok || !ok && !strings.Contains(w.Body.String(), "certificate name") {
			t.Errorf("sni %q = %d %s", sni, w.Code, w.Body)
		}
	}
	s := dnsSeed(t)
	p := s.store.Profile()
	p.DNS = &model.DNSSettings{Enabled: true, Final: "p", Servers: []model.DNSServer{{Tag: "p", Type: "https", Server: "192.0.2.53", Enabled: true}, {Tag: "d", Type: "tls", Server: "1.1.1", DomainResolver: "p", Enabled: true}}}
	if err := s.store.Replace(p); err != nil {
		t.Fatal(err)
	}
	if w := put(s, "1.1.1"); w.Code != http.StatusOK {
		t.Errorf("a stored address blocks an unrelated edit: %d %s", w.Code, w.Body)
	}
}
