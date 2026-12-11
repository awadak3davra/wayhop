package server

import (
	"context"
	"encoding/json"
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

func TestUnderlayObserveDemo(t *testing.T) {
	s := underlayDemoServer()
	r := httptest.NewRequest(http.MethodGet, "/api/underlay/observe?endpoint=ep_ax_cascade", nil)
	w := httptest.NewRecorder()
	s.handleUnderlayObserve(w, r)
	var o map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &o)
	for _, k := range []string{"endpoint", "ndm", "via", "via_endpoint", "via_name", "route_dev", "agree", "probe", "probe_source"} {
		if _, ok := o[k]; !ok {
			t.Fatalf("observe lacks %q: %s", k, w.Body)
		}
	}
	if w.Code != 200 || o["agree"] != false || o["via_name"] != "NL-AWG" {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	r = httptest.NewRequest(http.MethodGet, "/api/underlay/observe?endpoint=ghost", nil)
	w = httptest.NewRecorder()
	s.handleUnderlayObserve(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown endpoint: %d", w.Code)
	}
}

func TestUnderlayDiagDemoVerdictsAndBusy(t *testing.T) {
	s := underlayDemoServer()
	for id, want := range map[string]string{"ep_ca_house": "ok", "ep_ax_cascade": "mtu", "ep_branch_wg": "loss", "ep_ru1": "down"} {
		w, out := underlayCall(t, s.handleUnderlayDiag, http.MethodPost, id, `{"count":30}`)
		if w.Code != 200 || out["verdict"] != want {
			t.Fatalf("%s: %d %s", id, w.Code, w.Body)
		}
		for _, k := range []string{"carrier", "mtu", "steps", "loss", "counters", "verdict", "max_ok_size", "note"} {
			if _, ok := out[k]; !ok {
				t.Fatalf("%s: diag lacks %q", id, k)
			}
		}
		if len(out["steps"].([]any)) != 5 {
			t.Fatalf("%s: steps %v", id, out["steps"])
		}
	}
	if w, _ := underlayCall(t, s.handleUnderlayDiag, http.MethodPost, "ep_ca_house", `{"count":500}`); w.Code != http.StatusBadRequest {
		t.Fatalf("count bound: %d", w.Code)
	}
	if w, _ := underlayCall(t, s.handleUnderlayDiag, http.MethodPost, "ghost", `{}`); w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", w.Code)
	}
	s.underlay.diagBusy.Store(true)
	if w, out := underlayCall(t, s.handleUnderlayDiag, http.MethodPost, "ep_ca_house", `{}`); w.Code != http.StatusConflict || out["error"] == nil {
		t.Fatalf("busy: %d", w.Code)
	}
}

// The battery carries one cascade row per carried tunnel, with the structured facts and a verdict.
func TestCascadeRowsDemo(t *testing.T) {
	s := underlayDemoServer()
	rows := s.cascadeRows(context.Background())
	if len(rows) != 3 {
		t.Fatalf("rows %+v", rows)
	}
	want := map[string]string{"cascade:ep_ca_house": "pass", "cascade:ep_ax_cascade": "warn", "cascade:ep_branch_wg": "warn"}
	for _, r := range rows {
		if r.Status != want[r.ID] || r.Cascade == nil || r.Cascade.Diag == nil || r.Summary == "" {
			t.Fatalf("row %+v", r)
		}
	}
	b, _ := json.Marshal(rows[1])
	for _, k := range []string{`"cascade":{`, `"observe":{`, `"probe_ok":true`, `"diag":{`, `"verdict":"mtu"`, `"agree":false`} {
		if !strings.Contains(string(b), k) {
			t.Fatalf("row JSON lacks %s: %s", k, b)
		}
	}
}

// On a router: the carrier from show interface, the route from the running config, and where the
// probe came from; a tunnel without a carrier can be observed too.
func TestUnderlayObserveLive(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.json"))
	if err != nil {
		t.Fatal(err)
	}
	adopt := func(id, name, ndm string) model.Endpoint {
		return model.Endpoint{ID: id, Name: name, Engine: model.EngineExternal, Protocol: model.ProtoAmneziaWG, Owner: model.OwnerExternal,
			Params: map[string]any{"interface": "nwg" + strings.TrimPrefix(ndm, "Wireguard"), "ndm_name": ndm}, Enabled: true}
	}
	for _, e := range []model.Endpoint{adopt("ru1", "AWG3.1_RU (native)", "Wireguard0"), adopt("ca", "CA-house-AWG3.1", "Wireguard20")} {
		if err := st.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	running := "interface Wireguard20\n    ip address 10.0.1.2 255.255.255.255\n    ip mtu 1160\n" +
		"    wireguard peer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n        endpoint 203.0.113.10:8443\n" +
		"        allow-ips 10.0.0.1 255.255.255.255\n!\nip route 203.0.113.10 Wireguard0 auto\n"
	s := &Server{cfg: &config.Config{}, store: st, platformOf: func() platform.Platform { return platform.Keenetic },
		keeneticConfigReader: func(context.Context) (string, error) { return running, nil }}
	s.underlay.show = func(_ context.Context, name string) (string, error) {
		return "interface-name: " + name + "\n    via: Wireguard0\n", nil
	}
	o, f, err := s.underlayObserve(context.Background(), "ca")
	if err != nil {
		t.Fatal(err)
	}
	want := underlayObservation{Endpoint: "ca", NDM: "Wireguard20", Via: "Wireguard0", ViaEndpoint: "ru1", ViaName: "AWG3.1_RU (native)",
		RouteDev: "Wireguard0", Agree: true, Probe: "10.0.0.1", ProbeSource: "allow-ips"}
	if o != want || f.mtu != 1160 {
		t.Fatalf("got %+v (mtu %d)\nwant %+v", o, f.mtu, want)
	}
	s.underlay.show = func(_ context.Context, name string) (string, error) { return "interface-name: " + name + "\n", nil }
	if o, _, _ := s.underlayObserve(context.Background(), "ca"); o.Via != "" || o.Agree {
		t.Fatalf("direct with a route left: %+v", o)
	}
	if _, _, err := s.underlayObserve(context.Background(), "nope"); err != errUnderlayNotWG {
		t.Fatalf("unknown: %v", err)
	}
}
