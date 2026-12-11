package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

// A backup is most often carried BETWEEN routers, which is where a mode this host cannot run
// arrives: hybrid from a box with a kernel plane, restored onto one without. The restore used to
// adopt whatever the bundle named.

func gateRestoreServer(t *testing.T, hybrid platform.CapState) (*Server, *httptest.Server) {
	t.Helper()
	srv, h := backup_newServer(t)
	// The bundled fixture is a demo instance, where the gate deliberately stands aside. This case is
	// about a real one, so say so — otherwise the test would pass without the gate ever running.
	srv.cfgMu.Lock()
	srv.cfg.Demo = false
	srv.cfgMu.Unlock()
	srv.caps.mu.Lock()
	srv.caps.set = platform.CapabilitySet{
		Items: map[string]platform.Capability{
			platform.CapRoutingModeMixed: {ID: platform.CapRoutingModeMixed, State: platform.CapSupported},
			platform.CapRoutingModeHybrid: {ID: platform.CapRoutingModeHybrid, State: hybrid,
				Detail: "this firmware has no nftables"},
		},
		ProbedAt: time.Now(),
	}
	srv.caps.mu.Unlock()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return srv, ts
}

func gateRestoreBundle(mode string) []byte {
	b, _ := json.Marshal(backupBundle{
		Schema:      backupSchemaVersion,
		RoutingMode: mode,
		Profile: model.Profile{Endpoints: []model.Endpoint{{
			ID: "ep-restored", Name: "restored", Engine: model.EngineSingBox,
			Protocol: model.ProtoTrojan, Server: "198.51.100.70", Port: 443,
			Enabled: true, Params: map[string]any{"password": "x"},
		}}},
	})
	return b
}

func TestGateRestoreMode_AModeThisHostCannotRunIsDeclinedWithoutLosingTheRestore(t *testing.T) {
	srv, ts := gateRestoreServer(t, platform.CapUnsupportedFirmware)
	before := srv.config().RoutingMode

	code, out := backup_post(t, ts, "/api/backup/restore", gateRestoreBundle("hybrid"))
	if code != http.StatusOK {
		t.Fatalf("got %d, want 200 — refusing the whole restore would take the operator's exits with it (%s)", code, out)
	}
	var resp struct {
		Endpoints int    `json:"endpoints"`
		Declined  string `json:"routing_mode_declined"`
		Note      string `json:"routing_mode_note"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("response: %v", err)
	}
	if resp.Endpoints != 1 {
		t.Errorf("endpoints = %d, want the bundle restored", resp.Endpoints)
	}
	if now := srv.config().RoutingMode; now != before {
		t.Errorf("the mode was adopted anyway: %q -> %q", before, now)
	}
	if resp.Declined != "hybrid" || resp.Note == "" {
		t.Errorf("the answer does not say which mode was declined or why: %+v", resp)
	}
	// The panel shows the note as it is, beside a message that says the restore worked, so the
	// note itself has to say that the mode was not restored, which one, and what stays.
	if !strings.Contains(resp.Note, "routing mode (hybrid) was not restored") || !strings.Contains(resp.Note, "stays in") {
		t.Errorf("the note does not say on its own that the mode was not restored: %q", resp.Note)
	}
	var restored bool
	for _, e := range srv.store.Profile().Endpoints {
		if e.ID == "ep-restored" {
			restored = true
		}
	}
	if !restored {
		t.Error("the profile was not restored")
	}
}

// A mode this host CAN run is carried over exactly as before.
func TestGateRestoreMode_ARunnableModeIsStillAdopted(t *testing.T) {
	srv, ts := gateRestoreServer(t, platform.CapSupported)

	code, out := backup_post(t, ts, "/api/backup/restore", gateRestoreBundle("hybrid"))
	if code != http.StatusOK {
		t.Fatalf("got %d, want 200 (%s)", code, out)
	}
	if now := srv.config().RoutingMode; now != "hybrid" {
		t.Errorf("RoutingMode = %q, want hybrid — the gate declined a mode this host runs", now)
	}
	if got := string(out); len(got) > 0 && jsonHasKey(got, "routing_mode_declined") {
		t.Errorf("the answer reports a decline that did not happen: %s", got)
	}
}

func jsonHasKey(body, key string) bool {
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return false
	}
	_, ok := m[key]
	return ok
}

// With no routing mode chosen the gateway switch is the mode. A backup from a router with the switch
// on, restored onto a mixed-mode one that cannot run tun, was declined by the gate and then had its
// switch written all the same: the router was in tun, under a note saying it stays in mixed.
func TestGateRestoreMode_ADeclinedModeDoesNotArriveThroughTheGatewaySwitch(t *testing.T) {
	srv, ts := gateRestoreServer(t, platform.CapSupported)
	srv.caps.mu.Lock()
	srv.caps.set.Items[platform.CapRoutingModeTun] = platform.Capability{ID: platform.CapRoutingModeTun,
		State: platform.CapUnsupportedFirmware, Detail: "this firmware has no TUN device"}
	srv.caps.mu.Unlock()
	srv.cfgMu.Lock()
	srv.cfg.RoutingMode, srv.cfg.Gateway = "", false
	srv.cfgMu.Unlock()
	if got := srv.routingMode(srv.config()); got != "mixed" {
		t.Fatalf("the test's router starts in %q, want mixed", got)
	}
	// A list deleted a moment before the restore: its undo belongs to the profile being replaced.
	tok := srv.routingUndo.put(store.RemovedRoutingList{List: model.RoutingList{ID: "old", Name: "old", Outbound: "direct"}}, time.Now())

	for _, mode := range []string{"", "tun"} { // the switch alone, and the mode spelled out with it
		var bundle backupBundle
		if err := json.Unmarshal(gateRestoreBundle(mode), &bundle); err != nil {
			t.Fatal(err)
		}
		bundle.Gateway = true
		body, _ := json.Marshal(bundle)
		code, out := backup_post(t, ts, "/api/backup/restore", body)
		if code != http.StatusOK {
			t.Fatalf("mode %q: got %d (%s)", mode, code, out)
		}
		var resp struct {
			Mode     string `json:"routing_mode"`
			Declined string `json:"routing_mode_declined"`
			Note     string `json:"routing_mode_note"`
		}
		if err := json.Unmarshal(out, &resp); err != nil {
			t.Fatal(err)
		}
		c := srv.config()
		if c.Gateway || srv.routingMode(c) != "mixed" {
			t.Errorf("backup mode %q: gateway %v, the router is now in %q; the gate declined tun", mode, c.Gateway, srv.routingMode(c))
		}
		if resp.Mode != "mixed" || resp.Declined != "tun" || !strings.Contains(resp.Note, "routing mode (tun) was not restored") {
			t.Errorf("backup mode %q: the answer is %+v, want mixed kept and tun named as declined", mode, resp)
		}
	}
	if _, ok := srv.routingUndo.take([]string{tok}, time.Now()); ok {
		t.Error("the undo of a list deleted before the restore is still offered against the restored profile")
	}
}

// A restore that fails after the profile was replaced puts the previous profile back. Through Replace
// that was refused when the previous profile held an unfinished draft (a group with no members yet,
// which every write accepts): the backup's profile stayed and the previous one was nowhere.
func TestBackupRestore_AFailedRestorePutsBackAProfileWithADraftInIt(t *testing.T) {
	s := applyhealth_server(t) // its configuration has no file behind it: saving the settings fails
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "mine", Name: "mine", Engine: model.EngineSingBox,
		Protocol: model.ProtoTrojan, Server: "198.51.100.71", Port: 443, Enabled: true, Params: map[string]any{"password": "x"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "draft", Name: "being built", Type: model.GroupURLTest}); err != nil {
		t.Fatal(err)
	}
	// A list deleted a moment before: its undo belongs to the profile that comes back.
	tok := s.routingUndo.put(store.RemovedRoutingList{List: model.RoutingList{ID: "old", Name: "old", Outbound: "direct"}}, time.Now())
	w := httptest.NewRecorder()
	s.handleBackupRestore(w, httptest.NewRequest(http.MethodPost, "/api/backup/restore", strings.NewReader(string(gateRestoreBundle("")))))
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "restore config failed") {
		t.Fatalf("got %d (%s); this test needs the settings step to fail", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "the profile was put back as it was") {
		t.Errorf("the answer: %s", w.Body.String())
	}
	p := s.store.Profile()
	if p.EndpointByID("mine") == nil || p.GroupByID("draft") == nil || p.EndpointByID("ep-restored") != nil {
		t.Fatalf("after the failed restore the store holds endpoints %d, groups %d; want the previous profile, draft included", len(p.Endpoints), len(p.Groups))
	}
	if _, ok := s.routingUndo.take([]string{tok}, time.Now()); !ok {
		t.Error("the profile was put back and the undo of its deleted list was not")
	}
}

// While a restore runs, the kept deletes are out of reach: an Undo landing between its steps would
// put a list of the old profile into the bundle's.
func TestRoutingUndoBox_AStashTakesTheKeptDeletesAwayAndHandsThemBack(t *testing.T) {
	var b routingUndoBox
	now := time.Now()
	tok := b.put(store.RemovedRoutingList{List: model.RoutingList{ID: "old", Name: "old", Outbound: "direct"}}, now)
	kept := b.stash()
	if _, ok := b.take([]string{tok}, now); ok {
		t.Fatal("a stashed delete can still be undone")
	}
	later := b.put(store.RemovedRoutingList{List: model.RoutingList{ID: "new", Name: "new", Outbound: "direct"}}, now)
	b.unstash(kept)
	for _, k := range []string{tok, later} {
		if items, ok := b.take([]string{k}, now); !ok || len(items) != 1 {
			t.Errorf("token %q is gone after the stash was handed back", k)
		}
	}
	b.unstash(nil) // a restore with nothing kept
}
