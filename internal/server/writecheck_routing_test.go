package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func postRoutingList(s *Server, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handleUpsertRoutingList(w, httptest.NewRequest(http.MethodPost, "/api/routing", strings.NewReader(body)))
	return w
}

// U-B4: a feed source that cannot be fetched was saved (and the list's cache emptied), then refused
// only by generate, blocking every Apply. A new or changed one is refused where it is typed; a list
// that already holds one can still be edited.
func TestUpsertRoutingListRefusesABadFeedSource(t *testing.T) {
	for _, tc := range []struct{ field, value string }{
		{"cidr_source", "ftp://bad host/x"},
		{"cidr_source", "just words"},
		{"cidr_source", "https://bad host/x"},
		{"cidr_source", "https://"},
		{"cidr_source", "asn:12x"},
		{"domain_source", "asn:13335"},
		{"domain_source", "ftp://x.y/list"},
		{"domain_source", "http:///path"},
		// The list's own rule-set URL: the core fetches a remote rule-set over HTTP(S) only.
		{"source", "ftp://example.com/x.srs"},
		{"source", "example.com/rules.srs"},
		{"source", "https://exa mple.com/x.srs"},
	} {
		s, _ := sharehandlers_server(t)
		w := postRoutingList(s, `{"id":"l","name":"L","manual":["a.a"],"`+tc.field+`":"`+tc.value+`","outbound":"direct","enabled":true}`)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %q = %d (%s), want 400", tc.field, tc.value, w.Code, w.Body)
		}
		if n := len(s.store.Profile().RoutingLists); n != 0 {
			t.Errorf("%s %q: the refused list was stored", tc.field, tc.value)
		}
	}
	s, _ := sharehandlers_server(t)
	if w := postRoutingList(s, `{"id":"l","name":"L","source":"https://example.com/geosite-x.srs","cidr_source":"asn:AS13335, 15169","domain_source":"https://example.com/d.txt","outbound":"direct","enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("good sources = %d (%s), want 200", w.Code, w.Body)
	}
	old := model.RoutingList{ID: "old", Name: "Old", Enabled: true, Outbound: "direct", CIDRSource: "https://bad host/x", Manual: []string{"a.a"}}
	if err := s.store.UpsertRoutingList(old); err != nil {
		t.Fatal(err)
	}
	if w := postRoutingList(s, `{"id":"old","name":"Renamed","manual":["a.a"],"cidr_source":"https://bad host/x","outbound":"direct","enabled":true}`); w.Code != http.StatusOK {
		t.Errorf("an edit that keeps the stored source = %d (%s), want 200", w.Code, w.Body)
	}
}

// U-B1: garbage manual entries were stored and emitted as domain suffixes, duplicates kept.
func TestUpsertRoutingListRefusesGarbageEntriesAndDropsDuplicates(t *testing.T) {
	for _, bad := range []string{"foo bar", "999.999.999.999", "300.1.1.1", "wild.*", "a..b", "-bad-.com", "not a domain!!", "2001:db8::zz"} {
		s, _ := sharehandlers_server(t)
		w := postRoutingList(s, `{"id":"l","name":"L","manual":["a.a","`+bad+`"],"outbound":"direct","enabled":true}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), bad) {
			t.Errorf("%q = %d (%s), want 400 naming the entry", bad, w.Code, w.Body)
		}
	}
	s, _ := sharehandlers_server(t)
	w := postRoutingList(s, `{"id":"l","name":"L","manual":["example.com","пример.рф",".sub.example.org","intranet","192.0.2.1","2001:db8::1","192.0.2.0/24","# note","example.com"," EXAMPLE.COM","xn--e1afmkfd.xn--p1ai","*.wild.example"],"outbound":"direct","enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("good entries = %d (%s), want 200", w.Code, w.Body)
	}
	got := s.store.Profile().RoutingLists[0].Manual
	want := []string{"example.com", "пример.рф", ".sub.example.org", "intranet", "192.0.2.1", "2001:db8::1", "192.0.2.0/24", "# note", "xn--e1afmkfd.xn--p1ai", "wild.example"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("stored %q, want %q", got, want)
	}
	// A stored garbage entry does not block an edit that keeps it.
	old := model.RoutingList{ID: "old", Name: "Old", Enabled: true, Outbound: "direct", Manual: []string{"a.a", "foo bar"}}
	if err := s.store.UpsertRoutingList(old); err != nil {
		t.Fatal(err)
	}
	if w := postRoutingList(s, `{"id":"old","name":"Renamed","manual":["a.a","foo bar"],"outbound":"direct","enabled":true}`); w.Code != http.StatusOK {
		t.Errorf("an edit that keeps a stored entry = %d (%s), want 200", w.Code, w.Body)
	}
}

// U-B5: a group could take another group's name, and every selector then showed two identical entries.
func TestUpsertGroupRefusesADuplicateName(t *testing.T) {
	s, _ := sharehandlers_server(t)
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleUpsertGroup(w, httptest.NewRequest(http.MethodPost, "/api/groups", strings.NewReader(body)))
		return w
	}
	if err := s.store.UpsertGroup(model.Group{ID: "auto", Name: "Auto (fastest)", Type: model.GroupURLTest, Members: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertGroup(model.Group{ID: "other", Name: "Other", Type: model.GroupURLTest, Members: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Auto (fastest)", "  auto (FASTEST) "} {
		if w := post(`{"id":"grp-new","name":"` + name + `","type":"urltest","members":["direct"]}`); w.Code != http.StatusBadRequest {
			t.Errorf("create %q = %d (%s), want 400", name, w.Code, w.Body)
		}
	}
	if w := post(`{"id":"other","name":"Auto (fastest)","type":"urltest","members":["direct"]}`); w.Code != http.StatusBadRequest {
		t.Errorf("rename onto an existing name = %d (%s), want 400", w.Code, w.Body)
	}
	if w := post(`{"id":"auto","name":"auto (fastest)","type":"urltest","members":["direct"]}`); w.Code != http.StatusOK {
		t.Errorf("re-saving a group under its own name = %d (%s), want 200", w.Code, w.Body)
	}
	// Two groups stored with one name before the check: the duplicate saves unchanged.
	if err := s.store.UpsertGroup(model.Group{ID: "dup", Name: "Other", Type: model.GroupURLTest, Members: []string{"direct"}}); err != nil {
		t.Fatal(err)
	}
	if w := post(`{"id":"dup","name":"Other","type":"urltest","members":["direct"],"interval":0}`); w.Code != http.StatusOK {
		t.Errorf("an unchanged stored duplicate = %d (%s), want 200", w.Code, w.Body)
	}
}

func TestUpsertRuleTakesNoValueThatMatchesNothing(t *testing.T) {
	s := dnsSeed(t)
	if w := profilehandlers_post(s.handleUpsertRule, `{"id":"r","outbound":"nl","port":[443,0]}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "port 0 ") {
		t.Errorf("port 0 = %d %s", w.Code, w.Body)
	}
	if w := profilehandlers_post(s.handleUpsertRule, `{"id":"r","outbound":"nl","source_port":[null]}`); w.Code != http.StatusBadRequest {
		t.Errorf("source_port null = %d %s", w.Code, w.Body)
	}
	w := profilehandlers_post(s.handleUpsertRule, `{"id":"r","outbound":"nl","source_iface":[" br-lan "],"port":[443]}`)
	p := s.store.Profile()
	if w.Code != http.StatusOK || len(p.Rules) != 1 || p.Rules[0].SourceIface[0] != "br-lan" {
		t.Errorf("%d %s, stored %+v", w.Code, w.Body, p.Rules)
	}
}
