package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A connection whose server cannot be dialled (a space, a URL) is refused at save when the server is
// new or changed; one already stored with it can still be saved, so it stays editable.
func TestUpsertEndpointRefusesAServerNoDiallerCanUse(t *testing.T) {
	post := func(s *Server, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleUpsertEndpoint(w, httptest.NewRequest(http.MethodPost, "/api/endpoints", strings.NewReader(body)))
		return w
	}
	ep := func(id, server string) string {
		return `{"id":"` + id + `","name":"N","engine":"singbox","protocol":"vless","server":"` + server +
			`","port":443,"enabled":true,"params":{"uuid":"11111111-2222-3333-4444-555555555555"}}`
	}
	for _, bad := range []string{"exa mple.com", "https://example.com/", "example.com/path", "user@example.com"} {
		s, _ := sharehandlers_server(t)
		if w := post(s, ep("v", bad)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "enter a valid host or IP address") {
			t.Errorf("%q = %d %s, want 400", bad, w.Code, w.Body)
		}
	}
	for _, good := range []string{"example.com", "203.0.113.9", "2001:db8::1", "пример.рф"} {
		s, _ := sharehandlers_server(t)
		if w := post(s, ep("v", good)); w.Code != http.StatusOK {
			t.Errorf("%q = %d %s, want 200", good, w.Code, w.Body)
		}
	}
	s, _ := sharehandlers_server(t)
	if err := s.store.Replace(model.Profile{Endpoints: []model.Endpoint{{ID: "old", Name: "Old", Engine: model.EngineSingBox,
		Protocol: model.ProtoVLESS, Server: "exa mple.com", Port: 443, Enabled: true,
		Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}}}}); err != nil {
		t.Fatal(err)
	}
	if w := post(s, ep("old", "exa mple.com")); w.Code != http.StatusOK {
		t.Fatalf("a stored server, unchanged = %d %s, want 200", w.Code, w.Body)
	}
}

func TestAServerInCyrillicIsStoredAsDNSCarriesIt(t *testing.T) {
	s, _ := sharehandlers_server(t)
	w := profilehandlers_post(s.handleUpsertEndpoint, `{"id":"zz","name":"zz","engine":"singbox","protocol":"vless","server":"Пример.рф","port":443,"enabled":true,"params":{"uuid":"11111111-2222-3333-4444-555555555555"},"tls":{"enabled":true,"sni":"Кино.рф"}}`)
	p := s.store.Profile()
	i := slices.IndexFunc(p.Endpoints, func(e model.Endpoint) bool { return e.ID == "zz" })
	if w.Code != http.StatusOK || i < 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if e := p.Endpoints[i]; e.Server != "xn--e1afmkfd.xn--p1ai" || e.TLS.SNI != "xn--h1adke.xn--p1ai" {
		t.Errorf("stored %q, %q", e.Server, e.TLS.SNI)
	}
}
