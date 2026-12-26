package server

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

type importedFile struct {
	Endpoints []model.Endpoint `json:"endpoints"`
	Have      []string         `json:"have"`
	Errors    []string         `json:"errors"`
	Error     string           `json:"error"`
}

func importFile(t *testing.T, s *Server, name, text string) (int, importedFile) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"name": name, "text": text})
	w := profilehandlers_post(s.handleImportFile, string(body))
	var out importedFile
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return w.Code, out
}

type bulkAnswer struct {
	IDs            []string `json:"ids"`
	Group          string   `json:"group"`
	Added          int      `json:"added"`
	Duplicates     int      `json:"duplicates"`
	StoredDisabled []string `json:"stored_disabled"`
	Error          string   `json:"error"`
}

func bulkAdd(t *testing.T, s *Server, eps []model.Endpoint, group *model.Group) (int, bulkAnswer) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"endpoints": eps, "group": group})
	w := profilehandlers_post(s.handleBulkEndpoints, string(body))
	var out bulkAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return w.Code, out
}

// Two files of one provider often have the same server and port and differ in the keys: both are kept, each
// under its own id, the connection already at that address is not written over, and the group holds the new
// ones. One write does all of it.
func TestImportSeveralFilesInOneSave(t *testing.T) {
	s := updateTestServer(t)
	before := s.store.Profile()
	home := storedEndpoint(s, "home")
	first, err := importer.Parse(updateTestConf("192.0.2.10:51820", "A"))
	if err != nil {
		t.Fatal(err)
	}
	first.Name = "Stored first"
	if err := s.store.UpsertEndpoint(*first); err != nil { // under the id a file of this server gets
		t.Fatal(err)
	}

	var chosen []model.Endpoint
	for i, key := range []string{"C", "D", "E"} {
		code, got := importFile(t, s, "Provider "+key+".conf", updateTestConf("192.0.2.10:51820", key))
		if code != http.StatusOK || len(got.Endpoints) != 1 || got.Have[0] != "" {
			t.Fatalf("file %d: %d %+v", i, code, got)
		}
		if got.Endpoints[0].Name != "Provider "+key {
			t.Errorf("name = %q, want the file's", got.Endpoints[0].Name)
		}
		chosen = append(chosen, got.Endpoints[0])
	}
	chosen = append(chosen, chosen[0]) // the same file twice

	_, gen := s.store.Snapshot()
	code, got := bulkAdd(t, s, chosen, &model.Group{Name: " Provider ", Type: model.GroupURLTest})
	if code != http.StatusOK || got.Added != 3 || got.Duplicates != 1 || got.Group != "grp-provider" {
		t.Fatalf("%d %+v", code, got)
	}
	if _, now := s.store.Snapshot(); now != gen+1 {
		t.Errorf("the import took %d writes, want one", now-gen)
	}
	if got.IDs[3] != got.IDs[0] || got.IDs[0] == first.ID || got.IDs[0] == got.IDs[1] || got.IDs[1] == got.IDs[2] {
		t.Errorf("ids = %v (the stored one is %s)", got.IDs, first.ID)
	}
	p := s.store.Profile()
	if len(p.Endpoints) != len(before.Endpoints)+4 {
		t.Errorf("%d connections, want %d", len(p.Endpoints), len(before.Endpoints)+4)
	}
	for i, key := range []string{"C", "D", "E"} {
		if e := storedEndpoint(s, got.IDs[i]); e.Params["private_key"] != strings.Repeat(key, 43)+"=" || e.Name != "Provider "+key {
			t.Errorf("entry %d is stored as %q", i, e.Name)
		}
	}
	if e := storedEndpoint(s, first.ID); e.Name != "Stored first" || e.Params["private_key"] != first.Params["private_key"] {
		t.Error("the connection that had the address was written over")
	}
	if !reflect.DeepEqual(storedEndpoint(s, "home"), home) {
		t.Error("another connection changed")
	}
	g := p.GroupByID(got.Group)
	if g == nil || g.Name != "Provider" || g.Type != model.GroupURLTest || !reflect.DeepEqual(g.Members, got.IDs[:3]) {
		t.Errorf("group = %+v, want the members %v", g, got.IDs[:3])
	}
	if err := p.Validate(); err != nil {
		t.Errorf("the profile cannot be applied: %v", err)
	}

	if _, again := importFile(t, s, "x.conf", updateTestConf("192.0.2.10:51820", "D")); again.Have[0] != "Provider D" {
		t.Errorf("have = %v, want the connection it already is", again.Have)
	}
}

func TestImportFileUnreadableAndHostile(t *testing.T) {
	s := updateTestServer(t)
	secret := strings.Repeat("Q", 43) + "="
	for name, text := range map[string]string{"empty": "", "not a connection": "hello", "no peer": "[Interface]\nPrivateKey = " + secret + "\n",
		"too large": strings.Repeat("#", importFileMax+1)} {
		code, got := importFile(t, s, "x.conf", text)
		if code < 400 || code >= 500 || got.Error == "" || strings.Contains(got.Error, secret) {
			t.Errorf("%s: %d %q", name, code, got.Error)
		}
	}
	const rlo = "\u202e"
	for file, want := range map[string]string{
		"C:\\files\\" + rlo + "gnp.\nwg0.CONF": "gnp. wg0",
		"<img src=x onerror=alert(1)>.conf":    "<img src=x onerror=alert(1)>", // text: every page shows names as text
		"../../etc/passwd":                     "passwd",
		".conf":                                "AmneziaWG 192.0.2.77",
		strings.Repeat("w", 5000) + ".conf":    strings.Repeat("w", 200),
	} {
		_, got := importFile(t, s, file, updateTestConf("192.0.2.77:51820", "C"))
		if len(got.Endpoints) != 1 || got.Endpoints[0].Name != want {
			t.Errorf("%.40q: %+.80v, want the name %.40q", file, got.Endpoints, want)
		}
	}
	// A file's own names win, and one bad line does not stop the rest.
	code, got := importFile(t, s, "list.txt", "trojan://one@198.51.100.1:443#Own%20name\nnonsense://x\ntrojan://two@198.51.100.2:443#Second")
	if code != http.StatusOK || len(got.Endpoints) != 2 || got.Endpoints[0].Name != "Own name" || len(got.Errors) != 1 || len(got.Have) != 2 {
		t.Errorf("a list: %d %+v", code, got)
	}
	if _, got = importFile(t, s, "one.txt", "trojan://one@198.51.100.1:443#Own%20name"); got.Endpoints[0].Name != "Own name" {
		t.Errorf("a link's own name became %q", got.Endpoints[0].Name)
	}
}

func TestImportGroupAllOrNothing(t *testing.T) {
	s := updateTestServer(t)
	eps := func(server string) []model.Endpoint {
		_, got := importFile(t, s, "n.conf", updateTestConf(server, "C"))
		return got.Endpoints
	}
	_, gen := s.store.Snapshot()
	for name, g := range map[string]model.Group{
		"a taken name":     {Name: "g", Type: model.GroupURLTest},
		"no name":          {Name: "  ", Type: model.GroupURLTest},
		"an unknown type":  {Name: "N", Type: "relay"},
		"a probe too fast": {Name: "N", Type: model.GroupURLTest, Test: &model.Health{Interval: 1}},
	} {
		if code, got := bulkAdd(t, s, eps("198.51.100.9:443"), &g); code != http.StatusBadRequest || got.Error == "" {
			t.Errorf("%s: %d %+v", name, code, got)
		}
	}
	if _, now := s.store.Snapshot(); now != gen {
		t.Error("a refused group left something saved")
	}

	// A group's id never replaces another object's.
	if err := s.store.UpsertGroup(model.Group{ID: "grp-n", Name: "Other", Type: model.GroupFallback, Members: []string{"first"}}); err != nil {
		t.Fatal(err)
	}
	code, got := bulkAdd(t, s, eps("198.51.100.9:443"), &model.Group{ID: "g", Name: "N", Type: model.GroupFallback, Members: []string{"last"}})
	if code != http.StatusOK || got.Group != "grp-n-2" {
		t.Fatalf("%d %+v", code, got)
	}
	if p := s.store.Profile(); !reflect.DeepEqual(p.GroupByID(got.Group).Members, got.IDs) || p.GroupByID("grp-n").Name != "Other" || p.GroupByID("g").Name != "G" {
		t.Error("the new group took another's place, or members nobody imported")
	}
}

// A connection this router cannot run arrives switched off, and a group with such a member stops every Apply.
func TestImportGroupLeavesOutWhatIsOff(t *testing.T) {
	s := gateBulkServer(t, platform.CapUnsupportedPlatform)
	eps := []model.Endpoint{
		{ID: "a", Name: "a", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "198.51.100.10", Port: 443, Enabled: true},
		{ID: "b", Name: "b", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan, Server: "198.51.100.11", Port: 443, Enabled: true},
	}
	groups := len(s.store.Profile().Groups)
	code, got := bulkAdd(t, s, eps[:1], &model.Group{Name: "Off", Type: model.GroupURLTest})
	if code != http.StatusOK || got.Group != "" || len(got.StoredDisabled) != 1 || len(s.store.Profile().Groups) != groups {
		t.Errorf("nothing is on: %d %+v", code, got)
	}
	code, got = bulkAdd(t, s, eps, &model.Group{Name: "Both", Type: model.GroupURLTest})
	p := s.store.Profile()
	if g := p.GroupByID(got.Group); code != http.StatusOK || g == nil || !reflect.DeepEqual(g.Members, []string{"b"}) {
		t.Errorf("%d %+v, group %+v", code, got, g)
	}
}
