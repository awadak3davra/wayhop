package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"wayhop/internal/importer"
	"wayhop/internal/platform"
)

// A gate on one handler is worth nothing if the bulk path walks around it — and bulk is where a
// subscription import lands, which is the largest source of protocols a given host may not have.

func gateBulkServer(t *testing.T, state platform.CapState) *Server {
	t.Helper()
	s := dnsSeed(t)
	s.caps.mu.Lock()
	s.caps.set = platform.CapabilitySet{
		Items: map[string]platform.Capability{
			platform.CapEngineSingbox: {
				ID: platform.CapEngineSingbox, State: platform.CapSupported,
			},
			platform.CapProtocolPrefix + "vless": {
				ID: platform.CapProtocolPrefix + "vless", State: state,
				Detail: "no path on this platform",
			},
			platform.CapProtocolPrefix + "trojan": {
				ID: platform.CapProtocolPrefix + "trojan", State: platform.CapSupported,
			},
		},
		ProbedAt: time.Now(),
	}
	s.caps.mu.Unlock()
	return s
}

const gateBulkBody = `{"endpoints":[
  {"id":"a","name":"a","engine":"singbox","protocol":"vless","server":"198.51.100.10","port":443,"enabled":true},
  {"id":"b","name":"b","engine":"singbox","protocol":"trojan","server":"198.51.100.11","port":443,"enabled":true}
]}`

// The import survives, the unsupported member arrives disabled, and the response says so. Refusing
// the whole batch would make importing a fifty-exit subscription an all-or-nothing bet on its
// weakest member; flipping enabled without saying so would be a silent edit of what was sent.
func TestGateBulk_UnsupportedArrivesDisabledAndIsReported(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)

	w := profilehandlers_post(s.handleBulkEndpoints, gateBulkBody)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200 — the supported member must still import (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Saved          int      `json:"saved"`
		StoredDisabled []string `json:"stored_disabled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response: %v", err)
	}
	if resp.Saved != 2 {
		t.Errorf("saved = %d, want 2: both are stored, one of them disabled", resp.Saved)
	}
	if len(resp.StoredDisabled) != 1 {
		t.Fatalf("stored_disabled = %v, want exactly the vless entry — an unreported flip is a silent edit", resp.StoredDisabled)
	}

	prof := s.store.Profile()
	var seenA, seenB bool
	for _, e := range prof.Endpoints {
		switch e.ID {
		case "a":
			seenA = true
			if e.Enabled {
				t.Error("the unsupported endpoint was stored ENABLED; the bulk path walked around the gate")
			}
		case "b":
			seenB = true
			if !e.Enabled {
				t.Error("the supported endpoint was disabled; the gate punished the wrong member")
			}
		}
	}
	if !seenA || !seenB {
		t.Errorf("both endpoints should be stored; got %+v", prof.Endpoints)
	}
}

// Unknown is not a verdict. Disabling would guess in one direction and enabling in the other, so the
// batch is refused and the caller is told to come back.
func TestGateBulk_UnknownRefusesTheBatch(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnknown)
	// Against the profile as it stands, not against zero: the seeded server already holds endpoints,
	// and asserting an empty store would test the fixture rather than the refusal.
	before := len(s.store.Profile().Endpoints)

	w := profilehandlers_post(s.handleBulkEndpoints, gateBulkBody)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want 503 (%s)", w.Code, w.Body.String())
	}
	if n := len(s.store.Profile().Endpoints); n != before {
		t.Errorf("the store went from %d to %d endpoint(s) on a refused batch; a refusal that persists part of the input is not a refusal", before, n)
	}
}

// An entry the core cannot load (an OpenVPN client with no certificate, as a pasted sing-box
// config can carry) arrives disabled and named, instead of enabled and failing every later Apply.
func TestGateBulk_UnloadableArrivesDisabled(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	s.caps.mu.Lock()
	s.caps.set.Items[platform.CapProtocolPrefix+"openvpn"] = platform.Capability{
		ID: platform.CapProtocolPrefix + "openvpn", State: platform.CapSupported}
	s.caps.mu.Unlock()
	body := `{"endpoints":[
  {"id":"noca","name":"noca","engine":"singbox","protocol":"openvpn","server":"198.51.100.12","port":1194,"enabled":true,"params":{"ca":"","mode":"tls"}},
  {"id":"b","name":"b","engine":"singbox","protocol":"trojan","server":"198.51.100.11","port":443,"enabled":true}
]}`
	w := profilehandlers_post(s.handleBulkEndpoints, body)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200 (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		StoredDisabled []string `json:"stored_disabled"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response: %v", err)
	}
	if len(resp.StoredDisabled) != 1 || !strings.Contains(resp.StoredDisabled[0], "missing required ca") {
		t.Errorf("stored_disabled = %v, want the CA-less OpenVPN named with its reason", resp.StoredDisabled)
	}
	for _, e := range s.store.Profile().Endpoints {
		if e.ID == "noca" && e.Enabled {
			t.Error("the OpenVPN client with no certificate was stored enabled")
		}
		if e.ID == "b" && !e.Enabled {
			t.Error("the loadable endpoint was disabled")
		}
	}
	if p := s.store.Profile(); p.Validate() != nil {
		err := p.Validate()
		t.Errorf("the profile no longer validates after the import: %v", err)
	}
}

// An entry no router could ever run is the sender's mistake, not a failure to save: 400 with its name and
// the reason, and nothing of the batch is stored. No importer hands one out (fuzz_test.go of importer).
func TestGateBulk_ImpossibleEntryIsNamed(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	before := len(s.store.Profile().Endpoints)
	w := profilehandlers_post(s.handleBulkEndpoints, strings.Replace(gateBulkBody, `"server":"198.51.100.11","port":443`, `"server":"198.51.100.11","port":70000`, 1))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "nothing was imported") || !strings.Contains(w.Body.String(), "port 70000 out of range") {
		t.Errorf("got %d %s", w.Code, w.Body.String())
	}
	if n := len(s.store.Profile().Endpoints); n != before {
		t.Errorf("%d connections, want the %d there were", n, before)
	}
}

// On the single save: enabled, the same entry is refused with the reason and the way to keep
// it; disabled, it saves as a draft.
func TestUpsertEndpoint_UnloadableEnabledIsRefused(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	s.caps.mu.Lock()
	s.caps.set.Items[platform.CapProtocolPrefix+"openvpn"] = platform.Capability{
		ID: platform.CapProtocolPrefix + "openvpn", State: platform.CapSupported}
	s.caps.mu.Unlock()
	const ep = `{"id":"noca","name":"noca","engine":"singbox","protocol":"openvpn","server":"198.51.100.12","port":1194,"enabled":%v,"params":{"ca":"","mode":"tls"}}`

	w := profilehandlers_post(s.handleUpsertEndpoint, fmt.Sprintf(ep, true))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "missing required ca") ||
		!strings.Contains(w.Body.String(), "Save it disabled") {
		t.Errorf("enabled: got %d %s, want 422 naming the missing ca and the draft way out", w.Code, w.Body.String())
	}
	w = profilehandlers_post(s.handleUpsertEndpoint, fmt.Sprintf(ep, false))
	if w.Code != http.StatusOK {
		t.Errorf("disabled draft: got %d %s, want 200", w.Code, w.Body.String())
	}
}

// A host that can run everything in the batch changes nothing about it.
func TestGateBulk_SupportedBatchIsUntouched(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)

	w := profilehandlers_post(s.handleBulkEndpoints, gateBulkBody)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200 (%s)", w.Code, w.Body.String())
	}
	for _, e := range s.store.Profile().Endpoints {
		if !e.Enabled {
			t.Errorf("endpoint %s came back disabled on a host that supports it", e.ID)
		}
	}
}

// One entry sing-box cannot load, in a subscription of its own format: stored switched on, it held back
// every Apply of the router, and the good one beside it with them.
func TestAnEntryTheCoreCannotLoadIsStoredOff(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	eps, _, _, err := importer.ParseFile(`{"outbounds":[
		{"type":"trojan","tag":"Good","server":"good.example","server_port":443,"password":"x","tls":{"enabled":true,"server_name":"good.example"}},
		{"type":"vless","tag":"Odd","server":"odd.example","server_port":443,"uuid":"11111111-2222-4333-8444-555555555555","transport":{"type":"kcp"}}]}`)
	if err != nil || len(eps) != 2 {
		t.Fatalf("%d connections, %v", len(eps), err)
	}
	body, _ := json.Marshal(map[string]any{"endpoints": eps})
	w := profilehandlers_post(s.handleBulkEndpoints, string(body))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `sing-box cannot run the transport \"kcp\"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	p := s.store.Profile()
	on := map[string]bool{}
	for _, e := range p.Endpoints {
		on[e.Name] = e.Enabled
	}
	if !on["Good"] || on["Odd"] {
		t.Errorf("switched on: %v", on)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("the profile: %v", err)
	}
}

// A WireGuard entry with a cut-off key, or an address that is none, was stored switched on, and the next
// Apply was refused over it. One with a bare address, as Clash writes them, is an ordinary one.
func TestAClashWireGuardEntryIsCheckedBeforeItIsSwitchedOn(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	s.caps.mu.Lock()
	for _, id := range []string{platform.CapProtocolPrefix + "wireguard", "native.operation.wireguard.create", "native.operation.wireguard.update", "native.operation.wireguard.remove", "native.operation.wireguard.read"} {
		s.caps.set.Items[id] = platform.Capability{ID: id, State: platform.CapSupported}
	}
	s.caps.mu.Unlock()
	key := strings.Repeat("A", 43) + "="
	row := func(name, ip, k string) string {
		return fmt.Sprintf("  - {name: %s, type: wireguard, server: %s.example, port: 51820, ip: %q, private-key: %q, public-key: %q}\n", name, name, ip, k, key)
	}
	eps, errs := importer.ParseClash("proxies:\n" + row("good", "10.77.0.2", key) + row("cut", "10.77.0.2", key[:20]) + row("odd", "nowhere", key))
	if len(eps) != 3 {
		t.Fatalf("%d connections, %v", len(eps), errs)
	}
	body, _ := json.Marshal(map[string]any{"endpoints": eps})
	w := profilehandlers_post(s.handleBulkEndpoints, string(body))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Private key is not a WireGuard key") || !strings.Contains(w.Body.String(), "is not an IP address or prefix") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for _, e := range s.store.Profile().Endpoints {
		if e.Name != "" && e.Enabled != (e.Name == "good") {
			t.Errorf("%s: switched on %v", e.Name, e.Enabled)
		}
	}
}
