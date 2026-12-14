package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/model"
)

// U-A4: the manual WireGuard form saved a private key "short", a local address "10.9.9.2/33, garbage"
// and an MTU of 99999; Check config then refused what the save had taken.
func TestUpsertEndpointRefusesBadWireGuardFields(t *testing.T) {
	// Built, not written down: a key-shaped literal reads as a real key to the secret scan.
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 32))
	wg := func(mod func(e *model.Endpoint)) model.Endpoint {
		e := model.Endpoint{ID: "wg1", Name: "WG", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard,
			Server: "203.0.113.101", Port: 51820,
			Params: map[string]any{"private_key": key, "peer_public_key": key, "local_address": []any{"10.9.9.2/32"}}}
		mod(&e)
		return e
	}
	post := func(s *Server, e model.Endpoint) *httptest.ResponseRecorder {
		b, _ := json.Marshal(e)
		w := httptest.NewRecorder()
		s.handleUpsertEndpoint(w, httptest.NewRequest(http.MethodPost, "/api/endpoints", bytes.NewReader(b)))
		return w
	}
	for name, mod := range map[string]func(e *model.Endpoint){
		"short private key":      func(e *model.Endpoint) { e.Params["private_key"] = "short" },
		"not base64 peer key":    func(e *model.Endpoint) { e.Params["peer_public_key"] = "!!!notbase64" },
		"bad psk":                func(e *model.Endpoint) { e.Params["pre_shared_key"] = "x" },
		"prefix /33 and garbage": func(e *model.Endpoint) { e.Params["local_address"] = []any{"10.9.9.2/33", "garbage"} },
		"string garbage":         func(e *model.Endpoint) { e.Params["local_address"] = "10.9.9.2/32, garbage" },
		"mtu 99999":              func(e *model.Endpoint) { e.MTU = 99999 },
		"mtu 100":                func(e *model.Endpoint) { e.MTU = 100 },
		"disabled draft too":     func(e *model.Endpoint) { e.Enabled = false; e.Params["private_key"] = "short" },
		"amneziawg":              func(e *model.Endpoint) { e.Protocol = model.ProtoAmneziaWG; e.Params["private_key"] = "short" },
	} {
		s, _ := sharehandlers_server(t)
		if w := post(s, wg(mod)); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d (%s), want 400", name, w.Code, w.Body)
		}
		if p := s.store.Profile(); p.EndpointByID("wg1") != nil {
			t.Errorf("%s: the refused connection was stored", name)
		}
	}
	s, _ := sharehandlers_server(t)
	if w := post(s, wg(func(e *model.Endpoint) {
		e.MTU = 1280
		e.Params["local_address"] = "10.9.9.2/32, fd00::2/128, 10.9.9.3"
	})); w.Code != http.StatusOK {
		t.Fatalf("a good connection = %d (%s), want 200", w.Code, w.Body)
	}
	// Stored before the check with a bad address: renaming it keeps it saveable.
	old := wg(func(e *model.Endpoint) { e.ID = "old"; e.Enabled = false; e.Params["local_address"] = []any{"garbage"} })
	if err := s.store.UpsertEndpoint(old); err != nil {
		t.Fatal(err)
	}
	old.Name = "Renamed"
	if w := post(s, old); w.Code != http.StatusOK {
		t.Errorf("an edit that keeps the stored address = %d (%s), want 200", w.Code, w.Body)
	}
}
