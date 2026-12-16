package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/plugin"
)

func TestAWGCheckHandler(t *testing.T) {
	s, _ := sharehandlers_server(t)
	post := func(body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		s.handleAWGCheck(w, httptest.NewRequest(http.MethodPost, "/api/awg/check", strings.NewReader(body)))
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	code, out := post(`{"params":{"jc":4,"jmin":80,"jmax":40,"s3":20,"i1":"<x 1>"}}`)
	if code != http.StatusOK || out["need"] != "2" {
		t.Fatalf("%d %v", code, out)
	}
	params := map[string]bool{}
	for _, f := range out["findings"].([]any) {
		m := f.(map[string]any)
		if m["level"] == "error" {
			params[m["param"].(string)] = true
		}
	}
	if !params["Jmin"] || !params["I1"] {
		t.Fatalf("findings = %v", out["findings"])
	}
	// Plain WireGuard: no generation, nothing to say, and the findings are a list, not null.
	if _, out := post(`{"params":{}}`); out["need"] != "" || len(out["findings"].([]any)) != 0 {
		t.Fatalf("empty: %v", out)
	}
	if code, _ := post(`not json`); code != http.StatusBadRequest {
		t.Fatalf("bad body = %d", code)
	}
}

// The import preview (/api/import) hands the panel an AmneziaWG .conf's settings typed as the importer
// stores them (H as text, J and S as numbers); the check the panel then runs on them reads that typing,
// after a JSON round trip as the browser sends it back.
func TestAWGCheckReadsAnImportedConf(t *testing.T) {
	s, _ := sharehandlers_server(t)
	conf := "[Interface]\nPrivateKey = " + strings.Repeat("A", 43) + "=\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 80\nJmax = 40\n" +
		"S1 = 20\nS2 = 76\nH1 = 3000000000\nH2 = 3000000000\n" +
		"[Peer]\nPublicKey = " + strings.Repeat("B", 43) + "=\nEndpoint = 198.51.100.20:51820\nAllowedIPs = 0.0.0.0/0\n"
	body, _ := json.Marshal(map[string]string{"link": conf})
	w := httptest.NewRecorder()
	s.handleImport(w, httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(string(body))))
	var ep struct {
		Params map[string]any `json:"params"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &ep); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	got := map[string]string{}
	for _, f := range awgCheckAnswer(ep.Params)["findings"].([]plugin.AWGFinding) {
		got[f.Param] = f.Level
	}
	if got["Jmin"] != "error" || got["H2"] != "error" || got["S2"] != "warn" {
		t.Fatalf("findings by setting: %v", got)
	}
}

func TestAWGIPacketHandler(t *testing.T) {
	s, _ := sharehandlers_server(t)
	post := func(body string) (int, string) {
		w := httptest.NewRecorder()
		s.handleAWGIPacket(w, httptest.NewRequest(http.MethodPost, "/api/awg/ipacket", strings.NewReader(body)))
		var out struct {
			Value string `json:"value"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out.Value
	}
	if code, body := post(`{"kind":"quic"}`); code != http.StatusOK || !strings.Contains(body, `<r 1182>`) {
		t.Fatalf("quic: %d %s", code, body)
	}
	if code, body := post(`{"kind":"dns","name":"www.example.com"}`); code != http.StatusOK || !strings.Contains(body, "076578616d706c65") {
		t.Fatalf("dns: %d %s", code, body)
	}
	if code, _ := post(`{"kind":"dns","name":"bad_name"}`); code != http.StatusBadRequest {
		t.Fatalf("bad name = %d", code)
	}
}
