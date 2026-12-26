package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"wayhop/web"
)

// A person who opens the panel by a name it refuses is told where to go; everything else that comes with
// such a name gets the fixed words, and the name is never repeated.
func TestHostRefusedSendsAPersonOn(t *testing.T) {
	s, _ := routing_newServer(t)
	s.SetPanelCert(panelCertFor(t, "myhome.duckdns.org", "wayhop.lan"))
	s.ui = fstest.MapFS{"i18n/ru.js": {Data: []byte(`x({"` + hostRefusedTitle + `": "Панель по этому имени не открывается"})`)}}
	h := s.Handler()
	page := http.Header{"Accept": {"text/html,application/xhtml+xml"}, "Accept-Language": {"ru-RU,ru;q=0.9,en;q=0.8"}}
	ask := func(method, host, path, peer string, head http.Header) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.RemoteAddr, r.Header = peer, head.Clone()
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, net.Addr(&net.TCPAddr{IP: net.ParseIP("192.168.77.1"), Port: 8088})))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const lan = "192.168.77.20:50000"
	with := func(k, v string) http.Header { c := page.Clone(); c.Set(k, v); return c }

	// The panel's own HTTPS name, typed without https://.
	w := ask("GET", "MyHome.duckdns.org:8088", "/", lan, page)
	if got := w.Header().Get("Location"); w.Code != http.StatusFound || got != "https://myhome.duckdns.org:8088/" {
		t.Errorf("the certificate's name over http = %d %q, want a move to https", w.Code, got)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("the move to https may be cached: it would outlive the certificate")
	}

	// A name of the operator's own.
	w = ask("GET", "attic-router.example:8088", "/", lan, page)
	body := w.Body.String()
	if w.Code != http.StatusForbidden || !strings.Contains(body, `href="http://192.168.77.1:8088/"`) || !strings.Contains(body, "Панель по этому имени не открывается") ||
		!strings.Contains(body, `lang="ru"`) || strings.Contains(body, "attic-router") {
		t.Errorf("an unknown name = %d %s", w.Code, body)
	}

	// Not a person opening a page in the router's own network.
	for name, w := range map[string]*httptest.ResponseRecorder{
		"from the internet":           ask("GET", "attic-router.example", "/", "203.0.113.9:50000", page),
		"through a proxy":             ask("GET", "attic-router.example", "/", "127.0.0.1:50000", with("X-Forwarded-For", "203.0.113.9")),
		"through a proxy by its name": ask("GET", "myhome.duckdns.org", "/", "127.0.0.1:50000", with("X-Forwarded-For", "203.0.113.9")),
		"api":                         ask("GET", "myhome.duckdns.org:8088", "/api/auth/status", lan, page),
		"another path":                ask("GET", "myhome.duckdns.org:8088", "/app.js", lan, page),
		"a script":                    ask("GET", "myhome.duckdns.org:8088", "/", lan, with("Accept", "*/*")),
		"a page's call":               ask("GET", "myhome.duckdns.org:8088", "/", lan, with("Sec-Fetch-Dest", "empty")),
		"a frame":                     ask("GET", "attic-router.example", "/", lan, with("Sec-Fetch-Dest", "iframe")),
		"a change":                    ask("POST", "myhome.duckdns.org:8088", "/", lan, page),
		"any name made":               ask("GET", "x.myhome.duckdns.org:8088", "/api/profile", lan, page),
	} {
		if w.Code != http.StatusForbidden || w.Body.String() != "host not allowed\n" {
			t.Errorf("%s = %d %q, want the fixed refusal", name, w.Code, w.Body)
		}
	}

	// A certificate that ran out is no place to send anyone.
	s.cfgMu.Lock()
	s.panelCert.Leaf().NotAfter = time.Now().Add(-time.Hour)
	s.cfgMu.Unlock()
	if w := ask("GET", "myhome.duckdns.org:8088", "/", lan, page); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "http://192.168.77.1:8088/") {
		t.Errorf("with a certificate that ran out = %d %s", w.Code, w.Body)
	}
}

// Every sentence of the page is in the dictionary the daemon reads, in every language it offers.
func TestHostRefusedSpeaksEveryLanguage(t *testing.T) {
	ui := web.FS()
	for _, lang := range []string{"ru", "uk", "be", "de", "es", "fr", "pt", "tr", "fa", "zh-CN"} {
		for _, sentence := range []string{hostRefusedTitle, hostRefusedWhy, hostRefusedOpen, hostRefusedAdd, hostRefusedField} {
			if panelWords(ui, lang, sentence) == sentence {
				t.Errorf("%s: %q has no translation", lang, sentence)
			}
		}
	}
}

func TestPageLanguage(t *testing.T) {
	for accept, want := range map[string]string{
		"": "en", "ru-RU,ru;q=0.9,en;q=0.8": "ru", "en-US,ru;q=0.5": "en", "zh-TW,zh;q=0.9": "zh-CN", "it-IT,de;q=0.5": "de",
		"../../x,\"><b>": "en", "PT-br": "pt",
	} {
		if got := pageLanguage(accept); got != want {
			t.Errorf("pageLanguage(%q) = %q, want %q", accept, got, want)
		}
	}
}
