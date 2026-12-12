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
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	answer := "sing-box version 1.14.5\n"
	s.coreVersionOf = func(context.Context, string) (string, error) { return answer, nil }
	added, err := s.refreshSubscriptionOnce(context.Background())
	if err != nil || added != 2 {
		t.Fatalf("refresh: added %d, error %v, want both lines kept", added, err)
	}
	xhttpOf := func() *model.Endpoint {
		p := s.store.Profile()
		for i := range p.Endpoints {
			if p.Endpoints[i].UsesXHTTP() {
				return &p.Endpoints[i]
			}
		}
		return nil
	}
	if x := xhttpOf(); x == nil || x.Enabled || !x.XHTTPHeld {
		t.Fatalf("XHTTP endpoint stored: %+v", x)
	}
	if _, why := s.subStatus.skippedSnapshot(); !strings.Contains(why, "sing-box-extended") {
		t.Errorf("refresh status gives no reason: %q", why)
	}
	// Said again by the next refresh, which adds nothing.
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := s.subStatus.resultSnapshot(); r.XHTTPHeld != 1 || !strings.Contains(r.XHTTPHeldWhy, "1.14.5") {
		t.Errorf("second refresh: held %d, reason %q", r.XHTTPHeld, r.XHTTPHeldWhy)
	}
	// sing-box-extended installed: the next refresh switches the held endpoint on.
	if err := os.WriteFile(bin, []byte("v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	answer = "sing-box version 1.14.3-extended-2.7.3\n\nEnvironment: go1.25.4 linux/arm64\n"
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if x := xhttpOf(); x == nil || !x.Enabled || x.XHTTPHeld {
		t.Fatalf("on the fork the held endpoint stays: %+v", x)
	}
	if r := s.subStatus.resultSnapshot(); r.XHTTPReleased != 1 || r.XHTTPHeld != 0 {
		t.Errorf("release: %+v", r)
	}
}

// One the operator switched off carries no hold, so the fork's refresh leaves it off and names it.
func TestSubrefresh_XHTTPOperatorOffStaysOff(t *testing.T) {
	xhttp := "vless://11111111-2222-3333-4444-555555555555@198.51.100.8:443?type=xhttp&security=tls&sni=example.com#new"
	body := subrefresh_sub(subrefresh_link2, xhttp)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer ts.Close()
	s := subrefresh_server(t, ts.URL)
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	s.coreVersionOf = func(context.Context, string) (string, error) { return "sing-box version 1.14.3-extended-2.7.3\n", nil }
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	p := s.store.Profile()
	var id string
	for _, e := range p.Endpoints {
		if e.UsesXHTTP() {
			if !e.Enabled {
				t.Fatalf("XHTTP on the fork stored off: %+v", e)
			}
			id = e.ID
		}
	}
	if err := s.store.Reconcile(func(p *model.Profile) bool {
		p.EndpointByID(id).Enabled = false
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e := func() *model.Endpoint { p := s.store.Profile(); return p.EndpointByID(id) }(); e == nil || e.Enabled {
		t.Fatalf("operator's off switched on: %+v", e)
	}
	if r := s.subStatus.resultSnapshot(); r.XHTTPOff != 1 || r.XHTTPReleased != 0 {
		t.Errorf("result %+v", r)
	}
}

// A `sing-box version` that fails (a cold start past the probe's budget) is not a stock core: an
// XHTTP endpoint is not held for it, and a binary that answered before keeps its last answer, also
// across a restart (coreVersionFile).
func TestCoreVersionUnknownIsNotStock(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.cfg.DataDir = t.TempDir()
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	s.coreVersionOf = func(context.Context, string) (string, error) { return "", context.DeadlineExceeded }
	link := "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?type=xhttp&mode=auto&security=tls&sni=example.com&path=%2Fx#x"
	body, _ := json.Marshal(map[string]string{"link": link})
	w := httptest.NewRecorder()
	s.handleImport(w, httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(string(body))))
	var e model.Endpoint
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != http.StatusOK {
		t.Fatalf("import %d %s", w.Code, w.Body)
	}
	if !e.Enabled || e.XHTTPHeld {
		t.Fatalf("unknown core held the XHTTP preview: %+v", e)
	}
	if code, msg := s.gateEndpoint(context.Background(), e); strings.Contains(msg, "sing-box-extended") {
		t.Errorf("gate on an unknown core: %d %q", code, msg)
	}

	// The same binary answers once, then a restarted daemon's first probe fails.
	fork := "sing-box version 1.14.3-extended-2.7.3"
	s.coreVer = coreVersionCache{}
	s.coreVersionOf = func(context.Context, string) (string, error) { return fork + "\n", nil }
	if got := s.coreVersion(s.config()); got != fork {
		t.Fatalf("probe: %q", got)
	}
	s.coreVer = coreVersionCache{} // a restart
	s.coreVersionOf = func(context.Context, string) (string, error) { return "", context.DeadlineExceeded }
	if got := s.coreVersion(s.config()); got != fork {
		t.Errorf("after a restart a failed probe of the same binary gave %q, want the last answer", got)
	}
	// Another binary is not the same core.
	if err := os.WriteFile(bin, []byte("v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := s.coreVersion(s.config()); got != "" {
		t.Errorf("a replaced binary kept the old answer %q", got)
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
