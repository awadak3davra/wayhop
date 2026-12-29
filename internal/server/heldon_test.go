package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

func heldEndpoint(id string, proto model.Protocol) model.Endpoint {
	return model.Endpoint{ID: id, Name: "Server " + id, Engine: model.EngineSingBox, Protocol: proto,
		Server: "198.51.100.10", Port: 443, Enabled: true, Params: map[string]any{"uuid": "11111111-2222-4333-8444-555555555555", "password": id}}
}

// routerCan sets whether the fake router carries VLESS now.
func routerCan(s *Server, state platform.CapState) {
	s.caps.mu.Lock()
	defer s.caps.mu.Unlock()
	c := s.caps.set.Items[platform.CapProtocolPrefix+"vless"]
	c.State = state
	s.caps.set.Items[platform.CapProtocolPrefix+"vless"] = c
}

// A provider's list imported before sing-box was there stayed off for good: each connection had to be switched
// on by hand, and the group asked for with it was never made.
func TestHeldConnectionsGoOnWithTheirGroup(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	raw := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]any{"endpoints": []model.Endpoint{heldEndpoint("a", "vless"), heldEndpoint("c", "vless")},
		"group": model.Group{Name: " Europe ", Type: model.GroupFallback}})
	s.handleBulkEndpoints(raw, httptest.NewRequest(http.MethodPost, "/api/endpoints/bulk", bytes.NewReader(body)))
	if raw.Code != http.StatusOK || !strings.Contains(raw.Body.String(), `"group":""`) || !strings.Contains(raw.Body.String(), `"group_waits":true`) {
		t.Fatalf("%d %s", raw.Code, raw.Body.String())
	}
	if e := profEndpoint(s, "a"); e.Enabled || e.Held == nil || *e.Held != (model.Hold{Group: "Europe", Type: model.GroupFallback}) {
		t.Fatalf("stored as %+v, held %+v", e, e.Held)
	}
	if on := s.switchOnHeld(context.Background(), false); on != nil {
		t.Fatalf("switched on while the router cannot run them: %v", on)
	}

	routerCan(s, platform.CapSupported)
	if on := s.switchOnHeld(context.Background(), false); !reflect.DeepEqual(on, []string{"Server a", "Server c"}) {
		t.Fatalf("switched on: %v", on)
	}
	p := s.store.Profile()
	var g *model.Group
	for i := range p.Groups {
		if p.Groups[i].Name == "Europe" {
			g = &p.Groups[i]
		}
	}
	if g == nil || g.Type != model.GroupFallback || !g.InterruptOnSwitch || g.Test == nil || g.Test.URL == "" || !reflect.DeepEqual(g.Members, []string{"a", "c"}) {
		t.Fatalf("group %+v", g)
	}
	if e := profEndpoint(s, "a"); !e.Enabled || e.Held != nil {
		t.Errorf("a is %+v, held %+v", e, e.Held)
	}
	if err := p.Validate(); err != nil {
		t.Errorf("an Apply would refuse it: %v", err)
	}
	if on := s.switchOnHeld(context.Background(), false); on != nil {
		t.Errorf("a second time: %v", on)
	}
}

// One that could not run at the import joins the group its companions are in already.
func TestAHeldConnectionJoinsTheGroupThatIsThere(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	code, got := bulkAdd(t, s, []model.Endpoint{heldEndpoint("a", "vless"), heldEndpoint("b", "trojan")}, &model.Group{Name: "Both", Type: model.GroupURLTest})
	if code != http.StatusOK || got.Group == "" {
		t.Fatalf("%d %+v", code, got)
	}
	routerCan(s, platform.CapSupported)
	groups := len(s.store.Profile().Groups)
	s.switchOnHeld(context.Background(), false)
	p := s.store.Profile()
	if g := p.GroupByID(got.Group); len(p.Groups) != groups || !reflect.DeepEqual(g.Members, []string{"b", "a"}) {
		t.Errorf("%d groups, was %d; %+v", len(p.Groups), groups, g)
	}
}

// What the user decided about a connection stands: switched off by hand it stays off, renamed it still goes on.
func TestTheUsersOwnOffIsNotAHold(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	bulkAdd(t, s, []model.Endpoint{heldEndpoint("a", "vless"), heldEndpoint("c", "vless"), heldEndpoint("d", "vless")}, nil)
	off := httptest.NewRequest(http.MethodPatch, "/api/endpoints/a", strings.NewReader(`{"enabled":false}`))
	off.SetPathValue("id", "a")
	w := httptest.NewRecorder()
	s.handlePatchEndpoint(w, off)
	if w.Code != http.StatusOK || profEndpoint(s, "a").Held != nil {
		t.Fatalf("%d %s, held %+v", w.Code, w.Body.String(), profEndpoint(s, "a").Held)
	}
	renamed := *profEndpoint(s, "c")
	renamed.Name, renamed.Held = "Mine", nil // the form does not send the mark
	if w := postEndpoint(t, s, renamed); w.Code != http.StatusOK || profEndpoint(s, "c").Held == nil {
		t.Fatalf("%d %s, held %+v", w.Code, w.Body.String(), profEndpoint(s, "c").Held)
	}
	routerCan(s, platform.CapSupported)
	if on := s.switchOnHeld(context.Background(), false); !reflect.DeepEqual(on, []string{"Mine", "Server d"}) {
		t.Errorf("switched on: %v", on)
	}
	if profEndpoint(s, "a").Enabled {
		t.Error("the one switched off by hand went on")
	}
}

func postEndpoint(t *testing.T, s *Server, e model.Endpoint) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(e)
	return profilehandlers_post(s.handleUpsertEndpoint, string(body))
}

// One connection added by its link: the page asks for the hold, and it goes on with the save when the router
// has got what it lacked since the page looked.
func TestOneConnectionIsHeldOrGoesOn(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	e := heldEndpoint("a", "vless")
	e.Enabled, e.Held = false, &model.Hold{}
	if w := postEndpoint(t, s, e); w.Code != http.StatusOK || profEndpoint(s, "a").Enabled || profEndpoint(s, "a").Held == nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	routerCan(s, platform.CapSupported)
	e.ID = "z"
	if w := postEndpoint(t, s, e); w.Code != http.StatusOK || !profEndpoint(s, "z").Enabled || profEndpoint(s, "z").Held != nil {
		t.Fatalf("%d %s: %+v", w.Code, w.Body.String(), profEndpoint(s, "z"))
	}
	e.ID, e.Held = "y", nil // saved switched off by the user
	if w := postEndpoint(t, s, e); w.Code != http.StatusOK || profEndpoint(s, "y").Enabled {
		t.Fatalf("%d %s: %+v", w.Code, w.Body.String(), profEndpoint(s, "y"))
	}
}

// A connection that cannot load for what is wrong with itself waits for nothing.
func TestABrokenConnectionIsNotHeld(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	e := heldEndpoint("a", "vless")
	e.TLS = &model.TLS{Type: "reality", PublicKey: "abc"}
	if code, got := bulkAdd(t, s, []model.Endpoint{e}, nil); code != http.StatusOK || len(got.StoredDisabled) != 1 || profEndpoint(s, "a").Held != nil {
		t.Errorf("%d %+v, held %+v", code, got, profEndpoint(s, "a").Held)
	}
}

// The mark is not part of what an Apply does: with it alone nothing waits for Review & Apply.
func TestAHoldIsNotAChangeToApply(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	bulkAdd(t, s, []model.Endpoint{heldEndpoint("a", "vless")}, nil)
	p := s.store.Profile()
	bare := s.store.Profile()
	bare.Endpoints = append([]model.Endpoint(nil), bare.Endpoints...)
	for i := range bare.Endpoints {
		bare.Endpoints[i].Held = nil
	}
	if a, b := desiredProfileInputsV1(p), desiredProfileInputsV1(bare); !reflect.DeepEqual(a, b) || p.EndpointByID("a").Held == nil {
		t.Errorf("the revision tells them apart, or the store's own copy lost the mark")
	}
}

// What the panel installs or sets is asked about at once, with a fresh look at the router.
func TestHeldConnectionsGoOnWithTheInstall(t *testing.T) {
	held := func(t *testing.T, s *Server) {
		t.Helper()
		e := heldEndpoint("w", "vless")
		e.Engine, e.Params = model.EngineExternal, map[string]any{"interface": "tun9"}
		e.Enabled, e.Held = false, &model.Hold{}
		if err := s.store.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("package manager", func(t *testing.T) {
		s, sc := pmServer(t)
		s.pmCoreHook = &pmCoreState{running: func() bool { return true }, stop: func() error { return nil },
			stopPlugin: func(string) int { return 0 }, reload: func() (bool, error) { return true, nil }}
		sc.answers["apk upgrade --force-missing-repositories sing-box"] = "OK: 1 package upgraded"
		q := gateSeed(t)
		s.store, s.cfg = q.store, q.cfg
		held(t, s)
		r := httptest.NewRequest(http.MethodPost, "/api/updater/sing-box/pm/apply",
			strings.NewReader(`{"action":"upgrade","argv":["apk","upgrade","--force-missing-repositories","sing-box"],"steps":[["apk","upgrade","--force-missing-repositories","sing-box"]]}`))
		r.SetPathValue("id", "sing-box")
		w := httptest.NewRecorder()
		s.handleUpdaterPMApply(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"switched_on":["Server w"]`) || !profEndpoint(s, "w").Enabled {
			t.Errorf("%d %s", w.Code, w.Body.String())
		}
	})
	t.Run("who runs the tunnels", func(t *testing.T) {
		s := gateSeed(t)
		c, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
		if err != nil {
			t.Fatal(err)
		}
		s.cfg = c
		held(t, s)
		cfg := s.config()
		put := func(c config.Config) {
			t.Helper()
			body, _ := json.Marshal(c)
			w := httptest.NewRecorder()
			s.handlePutConfig(w, httptest.NewRequest(http.MethodPut, "/api/config", bytes.NewReader(body)))
			if w.Code != http.StatusOK {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		}
		cfg.Watchdog.NotifyURL = "https://hook.example.com/x"
		put(cfg)
		if profEndpoint(s, "w").Enabled {
			t.Error("another setting switched it on")
		}
		cfg.NativeFirewallZone = "wan"
		put(cfg)
		if !profEndpoint(s, "w").Enabled {
			t.Error("it stayed off")
		}
	})
}

// A server a refresh brought while the router could not run it goes into the subscription's group with it.
func TestAHeldServerJoinsItsSubscriptionsGroup(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	cfg := s.config()
	cfg.Subscription.URL, cfg.Subscription.TargetGroup = "https://provider.example/sub", "grp-t"
	s.cfg = &cfg
	b := heldEndpoint("b", "trojan")
	e := heldEndpoint("a", "vless")
	e.Enabled, e.Held, e.Origin = false, &model.Hold{}, subscriptionOrigin(cfg.Subscription.URL)
	if _, err := s.store.UpsertEndpoints([]model.Endpoint{b, e}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "grp-t", Name: "T", Type: model.GroupURLTest, Members: []string{"b"}}); err != nil {
		t.Fatal(err)
	}
	s.switchOnHeld(context.Background(), false)
	p := s.store.Profile()
	if g := p.GroupByID("grp-t"); !reflect.DeepEqual(g.Members, []string{"b", "a"}) {
		t.Errorf("group %+v", g)
	}
}

// Right after an install the look at the router from before it says nothing any more.
func TestHeldConnectionsAreAskedAboutAfresh(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	s.caps.set.ProbedAt = time.Now()
	bulkAdd(t, s, []model.Endpoint{heldEndpoint("a", "vless")}, nil)
	if on := s.switchOnHeld(context.Background(), false); on != nil {
		t.Fatalf("by the old look: %v", on)
	}
	if on := s.switchOnHeld(context.Background(), true); len(on) != 1 { // the demo router carries VLESS
		t.Errorf("after the install: %v", on)
	}
}

// A list moved from another router brings its marks: here they go through the gate, one switched off by its
// user does not go on.
func TestAHeldOneArrivingInAnImportIsAskedAgain(t *testing.T) {
	s := gateBulkServer(t, platform.CapSupported)
	a, c := heldEndpoint("a", "vless"), heldEndpoint("c", "vless")
	a.Enabled, a.Held, c.Enabled = false, &model.Hold{}, false
	if code, got := bulkAdd(t, s, []model.Endpoint{a, c}, nil); code != http.StatusOK {
		t.Fatalf("%d %+v", code, got)
	}
	if e := profEndpoint(s, "a"); !e.Enabled || e.Held != nil {
		t.Errorf("a is %+v, held %+v", e, e.Held)
	}
	if e := profEndpoint(s, "c"); e.Enabled || e.Held != nil {
		t.Errorf("c is %+v, held %+v", e, e.Held)
	}
}
