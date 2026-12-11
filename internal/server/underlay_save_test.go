package server

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

// Regression (router run on 957475ff): saving an adopted tunnel with a carrier, in exactly the shape
// the panel posts, must store the carrier.
func TestSaveAdoptedTunnelKeepsCarrier(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, ndm, ip string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm, "endpoint_ip": ip, "source": "ndm"}, Enabled: true}
	}
	for _, e := range []model.Endpoint{adopt("external-nwg0-2", "Wireguard0", "198.51.100.5"), adopt("external-nwg1", "Wireguard1", "198.51.100.9"),
		adopt("external-awg1", "Wireguard20", "203.0.113.10")} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{cfg: &config.Config{}, store: st}
	body := `{"id":"external-awg1","name":"CA-house-AWG3.1","engine":"external","protocol":"amneziawg","owner":"external","server":"","port":0,"enabled":true,` +
		`"params":{"discovered":true,"endpoint_ip":"203.0.113.10","interface":"nwg20","native_label":"CA-house-AWG3.1","ndm_name":"Wireguard20","public_key":"cHVi","source":"ndm"},` +
		`"carrier":{"paths":["external-nwg0-2","external-nwg1"],"direct":true}}`
	r := httptest.NewRequest(http.MethodPost, "/api/endpoints", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.handleUpsertEndpoint(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"carrier":{"paths":["external-nwg0-2","external-nwg1"],"direct":true}`) {
		t.Fatalf("answer lacks the carrier: %s", w.Body)
	}
	p := st.Profile()
	if c := p.EndpointByID("external-awg1").Carrier; c == nil || len(c.Paths) != 2 || !c.Direct {
		t.Fatalf("stored carrier: %+v", c)
	}
	// And it survives a reload from disk.
	st2, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	p2 := st2.Profile()
	if c := p2.EndpointByID("external-awg1").Carrier; c == nil || len(c.Paths) != 2 {
		t.Fatalf("carrier lost on reload: %+v", c)
	}
}

// The cause of the router bug: rediscovery rebuilt every adopted endpoint from the router's listing
// and dropped the carrier with everything discovery does not know.
func TestRefreshAdoptedEndpointKeepsCarrier(t *testing.T) {
	existing := model.Endpoint{ID: "external-awg1", Name: "CA", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
		Owner: model.OwnerExternal, Enabled: true, Params: map[string]any{"interface": "nwg20", "ndm_name": "Wireguard20", "endpoint_ip": "203.0.113.10"},
		Carrier: &model.Carrier{Paths: []string{"external-nwg0-2"}, Direct: true}}
	discovered := model.Endpoint{ID: "external-nwg20", Name: "CA-house-AWG3.1 (native)", Engine: model.EngineExternal,
		Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal, Params: map[string]any{"interface": "nwg20", "ndm_name": "Wireguard20"}}
	fresh := refreshAdoptedEndpoint(existing, discovered)
	if fresh.Carrier == nil || fresh.Carrier.Paths[0] != "external-nwg0-2" || !fresh.Carrier.Direct {
		t.Fatalf("carrier dropped: %+v", fresh.Carrier)
	}
	if fresh.Params["endpoint_ip"] != "203.0.113.10" {
		t.Fatalf("endpoint_ip dropped: %v", fresh.Params)
	}
}

// On KeeneticOS a carrier path WayHop runs on its own AmneziaWG engine (no WireguardN) is refused at
// save with a clear message; an adopted path is accepted.
func TestSaveRefusesCarrierWithoutNDMInterface(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.json")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	owned := model.Endpoint{ID: "amneziawg-sw-examplenet", Name: "SW", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG,
		Server: "203.0.113.9", Port: 51820}
	adopted := model.Endpoint{ID: "external-nwg1", Name: "NL", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG,
		Owner: model.OwnerExternal, Enabled: true, Params: map[string]any{"interface": "nwg1", "ndm_name": "Wireguard1"}}
	for _, e := range []model.Endpoint{owned, adopted} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{cfg: &config.Config{}, store: st, platformOf: func() platform.Platform { return platform.Keenetic }}
	ca := model.Endpoint{ID: "ca", Name: "CA", Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
		Params: map[string]any{"interface": "nwg20", "ndm_name": "Wireguard20"}, Carrier: &model.Carrier{Paths: []string{"external-nwg1", "amneziawg-sw-examplenet"}}}
	if msg := s.underlayCarrierProblem(ca); !strings.Contains(msg, "WayHop's own AmneziaWG engine") || !strings.Contains(msg, `"SW"`) {
		t.Fatalf("owned path: %q", msg)
	}
	ca.Carrier.Paths = []string{"external-nwg1"}
	if msg := s.underlayCarrierProblem(ca); msg != "" {
		t.Fatalf("adopted path refused: %q", msg)
	}
}
