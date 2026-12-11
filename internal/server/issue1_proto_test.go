package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A timed refresh used to drop an XHTTP line without a word. It is stored now, disabled, and the
// refresh status says why.
func TestSubrefresh_XHTTPStoredDisabled(t *testing.T) {
	xhttp := "vless://11111111-2222-3333-4444-555555555555@198.51.100.8:443?type=xhttp&security=tls&sni=example.com#new"
	body := subrefresh_sub(subrefresh_link2, xhttp)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)
	added, err := s.refreshSubscriptionOnce(context.Background())
	if err != nil || added != 2 {
		t.Fatalf("refresh: added %d, error %v, want both lines kept", added, err)
	}
	var x *model.Endpoint
	p := s.store.Profile()
	for i := range p.Endpoints {
		if p.Endpoints[i].UsesXHTTP() {
			x = &p.Endpoints[i]
		}
	}
	if x == nil || x.Enabled {
		t.Fatalf("XHTTP endpoint stored: %+v", x)
	}
	if _, why := s.subStatus.skippedSnapshot(); !strings.Contains(why, "sing-box-extended") {
		t.Errorf("refresh status gives no reason: %q", why)
	}
}

// Public issue #1, point 5: an XHTTP connection on a core without XHTTP is kept, disabled, with the
// reason, rather than refused at import or dropped by a refresh. The save, the bulk import and the
// refresh all ask gateEndpoint, which refuses it enabled; sing-box-extended takes it.
func TestXHTTPHeldUntilSingBoxExtended(t *testing.T) {
	s, _ := sharehandlers_server(t)
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	answer := "sing-box version 1.14.5\n"
	s.coreVersionOf = func(context.Context, string) (string, error) { return answer, nil }
	link := "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?type=xhttp&mode=auto&security=tls&sni=example.com&path=%2Fx#x"

	body, _ := json.Marshal(map[string]string{"link": link})
	w := httptest.NewRecorder()
	s.handleImport(w, httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(string(body))))
	var e model.Endpoint
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusOK {
		t.Fatalf("import %d %s", w.Code, w.Body)
	}
	if e.Enabled || !e.UsesXHTTP() {
		t.Fatalf("preview on 1.14.5: enabled=%v transport=%+v", e.Enabled, e.Transport)
	}
	e.Enabled = true
	code, msg := s.gateEndpoint(context.Background(), e)
	if code != http.StatusUnprocessableEntity || !strings.Contains(msg, "sing-box-extended") || !strings.Contains(msg, "1.14.5") {
		t.Errorf("gate on 1.14.5: %d %q", code, msg)
	}
	findings := s.endpointFindings(model.Profile{Endpoints: []model.Endpoint{e}}, s.capabilitySet(context.Background(), false))
	found := false
	for _, f := range findings {
		found = found || f.ID == "endpoint.xhttp.core"
	}
	if !found {
		t.Errorf("review names no XHTTP finding: %+v", findings)
	}

	if err := os.WriteFile(bin, []byte("v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	answer = "sing-box version 1.14.6-extended-2.7.4\n"
	if code, msg := s.gateEndpoint(context.Background(), e); strings.Contains(msg, "sing-box-extended") {
		t.Errorf("gate on the fork: %d %q", code, msg)
	}
}
