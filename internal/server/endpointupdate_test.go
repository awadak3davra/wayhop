package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/model"
)

func updateTestConf(server, key string) string {
	return "[Interface]\nPrivateKey = " + strings.Repeat(key, 43) + "=\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n" +
		"[Peer]\nPublicKey = " + strings.Repeat("B", 43) + "=\nEndpoint = " + server + "\nAllowedIPs = 0.0.0.0/0\n"
}

// updateFrom posts text to the update of connection id, at rev when it is not "".
func updateFrom(t *testing.T, s *Server, id, text string, dry bool, rev string) (int, map[string]any, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"link": text, "dry_run": dry})
	r := httptest.NewRequest(http.MethodPost, "/api/endpoints/"+id+"/update-from", strings.NewReader(string(body)))
	r.SetPathValue("id", id)
	if rev != "" {
		r.Header.Set("If-Match", rev)
	}
	w := httptest.NewRecorder()
	s.handleUpdateFromFile(w, r)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

// updateTestServer is a daemon whose connection "home" is in a group, a list, a rule and a DNS detour.
func updateTestServer(t *testing.T) *Server {
	t.Helper()
	s, _ := sharehandlers_server(t)
	add := func(id, name, text string) {
		e, err := importer.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		e.ID, e.Name = id, name
		if err := s.store.UpsertEndpoint(*e); err != nil {
			t.Fatal(err)
		}
	}
	add("first", "First", "trojan://one@192.0.2.1:443?sni=example.com")
	add("home", "Home tunnel", updateTestConf("192.0.2.10:51820", "A"))
	add("last", "Last", "trojan://two@192.0.2.2:443?sni=example.com")
	if err := s.store.UpsertGroup(model.Group{ID: "g", Name: "G", Type: model.GroupFallback, Members: []string{"home", "first"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "l", Name: "L", Enabled: true, Outbound: "home", Manual: []string{"example.org"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRule(model.Rule{ID: "r", Domain: []string{"example.net"}, Outbound: "home"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestUpdateFromFileMovesTheConnectionOnly(t *testing.T) {
	s := updateTestServer(t)
	before := s.store.Profile()
	file := updateTestConf("198.51.100.7:443", "C")

	code, pre, raw := updateFrom(t, s, "home", file, true, "")
	if code != http.StatusOK || pre["new_keys"] != true || pre["unchanged"] != false || pre["problem"] != nil {
		t.Fatalf("preview: %d %s", code, raw)
	}
	if was, now := pre["was"].(map[string]any), pre["now"].(map[string]any); was["server"] != "192.0.2.10" || now["server"] != "198.51.100.7" || now["port"] != 443.0 {
		t.Errorf("addresses: %v -> %v", was, now)
	}
	if n := len(pre["changed"].([]any)); n != 0 {
		t.Errorf("only the address and the key differ, the preview also names %v", pre["changed"])
	}
	for _, k := range []string{"A", "B", "C"} {
		if strings.Contains(raw, strings.Repeat(k, 20)) {
			t.Fatalf("the preview shows a key: %s", raw)
		}
	}
	if !reflect.DeepEqual(s.store.Profile(), before) {
		t.Fatal("the preview saved something")
	}

	if code, _, raw := updateFrom(t, s, "home", file, false, pre["rev"].(string)); code != http.StatusOK {
		t.Fatalf("save: %d %s", code, raw)
	}
	after := s.store.Profile()
	if len(after.Endpoints) != 3 || after.Endpoints[1].ID != "home" {
		t.Fatalf("the connection moved or was added beside: %+v", after.Endpoints)
	}
	e := after.Endpoints[1]
	if e.Name != "Home tunnel" || !e.Enabled || e.Server != "198.51.100.7" || e.Port != 443 || e.Import != "" ||
		e.Params["private_key"] != strings.Repeat("C", 43)+"=" {
		t.Errorf("stored: %+v", e)
	}
	if !reflect.DeepEqual(after.Groups, before.Groups) || !reflect.DeepEqual(after.RoutingLists, before.RoutingLists) ||
		!reflect.DeepEqual(after.Rules, before.Rules) {
		t.Error("a group, list or rule changed")
	}
	// The pending state and the native plan both read the saved profile's connection: a new revision is
	// what an Apply sees as a change.
	if model.EndpointRev(e) == model.EndpointRev(before.Endpoints[1]) {
		t.Error("the revision did not move, so no Apply would be asked for")
	}

	// The same file again has nothing to change, also after a rename moved the MTU and keepalive up.
	if _, pre, raw = updateFrom(t, s, "home", file, true, ""); pre["unchanged"] != true {
		t.Errorf("the same file: %s", raw)
	}
}

func TestUpdateFromFileRefuses(t *testing.T) {
	s := updateTestServer(t)
	good := updateTestConf("198.51.100.7:443", "C")
	stale := model.EndpointRev(*storedEndpoint(s, "home"))
	renamed := *storedEndpoint(s, "home")
	renamed.Name = "Renamed in another tab"
	if err := s.store.UpsertEndpoint(renamed); err != nil {
		t.Fatal(err)
	}
	// The one that already has the very account is the problem named, not one "with other keys".
	if _, pre, _ := updateFrom(t, s, "first", "trojan://two@192.0.2.2:443?sni=example.com", true, ""); pre["problem"] == nil || len(pre["same_server"].([]any)) != 0 {
		t.Errorf("the same account: problem %v, others at the address %v", pre["problem"], pre["same_server"])
	}
	before := s.store.Profile()
	for name, c := range map[string]struct {
		id, text, rev string
		code          int
		says          string
	}{
		"another tab saved first": {"home", good, stale, http.StatusPreconditionFailed, "changed after"},
		"no such connection":      {"gone", good, "", http.StatusNotFound, "does not exist"},
		"not a file":              {"home", "hello", "", http.StatusBadRequest, ""},
		"another protocol":        {"home", "trojan://x@198.51.100.7:443", "", http.StatusConflict, "import the file as a new connection"},
		"several connections":     {"first", "trojan://x@198.51.100.7:443\ntrojan://y@198.51.100.8:443", "", http.StatusUnprocessableEntity, "2 connections"},
		"another's account":       {"first", "trojan://two@192.0.2.2:443?sni=example.com", "", http.StatusConflict, `"Last" already has`},
		"too large":               {"home", strings.Repeat("a", importFileMax+1), "", http.StatusUnprocessableEntity, "larger than"},
		"no private key":          {"home", strings.Replace(good, "PrivateKey", "Private", 1), "", 0, ""},
	} {
		code, _, raw := updateFrom(t, s, c.id, c.text, false, c.rev)
		if code == http.StatusOK || c.code != 0 && code != c.code || !strings.Contains(raw, strings.ReplaceAll(c.says, `"`, `\"`)) {
			t.Errorf("%s: %d %s", name, code, raw)
		}
		if strings.Contains(raw, strings.Repeat("C", 20)) {
			t.Errorf("%s: the refusal shows a key: %s", name, raw)
		}
	}
	if !reflect.DeepEqual(s.store.Profile(), before) {
		t.Error("a refused update changed the profile")
	}

	// Another account on another connection's address is that provider's business, but it is said.
	_, pre, raw := updateFrom(t, s, "first", "trojan://three@192.0.2.2:443?sni=example.com", true, "")
	if !reflect.DeepEqual(pre["same_server"], []any{"Last"}) || pre["problem"] != nil {
		t.Errorf("same address, another account: %s", raw)
	}
}

func TestUpdateFromFileAndSubscriptions(t *testing.T) {
	s := updateTestServer(t)
	const url = "https://example.com/sub/token"
	e := *storedEndpoint(s, "first")
	e.Origin = subscriptionOrigin(url)
	if err := s.store.UpsertEndpoint(e); err != nil {
		t.Fatal(err)
	}
	s.cfg.Subscription = config.Subscription{Name: "Provider", URL: url}
	text := "trojan://new@198.51.100.7:443?sni=example.com"
	if code, _, raw := updateFrom(t, s, "first", text, true, ""); code != http.StatusConflict || !strings.Contains(raw, "Provider") || strings.Contains(raw, "token") {
		t.Fatalf("a subscription's connection: %d %s", code, raw)
	}
	// The subscription was removed: its connections are the operator's now.
	s.cfg.Subscription = config.Subscription{}
	if code, _, raw := updateFrom(t, s, "first", text, false, ""); code != http.StatusOK {
		t.Fatalf("with no subscription left: %d %s", code, raw)
	}
	if e := storedEndpoint(s, "first"); e.Origin != "" || e.Server != "198.51.100.7" {
		t.Errorf("stored: %+v", e)
	}
}

// A tunnel that rides over this one needs it to have a public address: saved anyway, every later Apply
// would have been refused.
func TestUpdateFromFileKeepsWhatUsesItValid(t *testing.T) {
	s := updateTestServer(t)
	carried, _ := importer.Parse(updateTestConf("203.0.113.9:51820", "D"))
	carried.ID, carried.Name, carried.Carrier = "over", "Over", &model.Carrier{Paths: []string{"home"}}
	if err := s.store.UpsertEndpoint(*carried); err != nil {
		t.Fatal(err)
	}
	if p := s.store.Profile(); p.Validate() != nil {
		t.Fatalf("the fixture is not valid: %v", p.Validate())
	}
	code, pre, raw := updateFrom(t, s, "home", updateTestConf("10.77.0.1:51820", "C"), true, "")
	if code != http.StatusOK || pre["problem"] == nil {
		t.Fatalf("preview: %d %s", code, raw)
	}
	if code, _, raw := updateFrom(t, s, "home", updateTestConf("10.77.0.1:51820", "C"), false, ""); code != http.StatusConflict {
		t.Errorf("save: %d %s", code, raw)
	}
}

func storedEndpoint(s *Server, id string) *model.Endpoint {
	p := s.store.Profile()
	return p.EndpointByID(id)
}
