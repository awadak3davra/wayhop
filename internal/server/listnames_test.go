package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/generator"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// sing-box 1.12 is given the names of a list that starts with addresses: read when a Review opens, and taken
// from the running config after a restart of the daemon. A later core gets none.
func TestListNamesForOldCores(t *testing.T) {
	const split = `{"version":3,"rules":[{"ip_cidr":["203.0.113.0/24"]},{"domain_suffix":["in.example"],"domain":["one.example"]}]}`
	bodies := map[string]string{"/split.json": split, "/names.json": `{"version":3,"rules":[{"domain_suffix":["in.example"]}]}`,
		"/word.json": `{"version":3,"rules":[{"ip_cidr":["203.0.113.0/24"]},{"domain_keyword":["in"]}]}`}
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(bodies[r.URL.Path]))
	}))
	defer srv.Close()
	s, _ := dnsReviewServer(t, "127.0.0.1", "")
	dir := t.TempDir()
	s.cfg.RuleSetDetour, s.cfg.SingBox.Config = "", filepath.Join(dir, "singbox.json")
	core := func(ver string) {
		s.cfg.SingBox.Bin = filepath.Join(dir, "core-"+ver)
		if err := os.WriteFile(s.cfg.SingBox.Bin, []byte("#!/bin/sh\necho sing-box version "+ver+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	core("1.12.17")
	if err := s.store.UpsertEndpoint(model.Endpoint{ID: "nl", Name: "nl", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true,
		Server: "198.51.100.7", Port: 443, Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"split", "names", "word"} {
		if err := s.store.UpsertRoutingList(model.RoutingList{ID: n, Name: n, Source: srv.URL + "/" + n + ".json", Outbound: "nl", Enabled: true, OwnDNS: true}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.store.SetDNS(&model.DNSSettings{Enabled: true, ServeClients: true, Final: reviewDoH.Tag, Servers: []model.DNSServer{reviewDoH}}); err != nil {
		t.Fatal(err)
	}
	prof := s.store.Profile()
	if got := s.listNames(s.config(), &prof); len(got) != 0 || hits.Load() != 0 {
		t.Fatalf("before a Review: %v, %d downloads", got, hits.Load())
	}
	s.learnDNSLists(t.Context())
	got := s.listNames(s.config(), &prof)
	names := slices.Sorted(slices.Values(got["split"]))
	if len(got) != 1 || !slices.Equal(names, []string{"in.example", "one.example"}) {
		t.Fatalf("names = %v", got)
	}
	was := hits.Load()
	if s.learnDNSLists(t.Context()); hits.Load() != was {
		t.Fatalf("read again: %d, then %d downloads", was, hits.Load())
	}
	res, err := generator.Generate(&prof, s.genOptions(&prof))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res.Config)
	tag := generator.HeldNamesTag(prof.RoutingListByID("split"))
	if strings.Count(string(raw), `"`+tag+`"`) != 2 { // the set and the rule
		t.Fatalf("the config does not name %s: %s", tag, raw)
	}
	if err := os.WriteFile(s.cfg.SingBox.Config, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	s.dnsLists.m = nil // the daemon starts anew
	if got := s.listNames(s.config(), &prof); !slices.Equal(slices.Sorted(slices.Values(got["split"])), names) {
		t.Fatalf("after a restart: %v", got)
	}
	moved := prof
	moved.RoutingLists = slices.Clone(prof.RoutingLists)
	moved.RoutingLists[slices.IndexFunc(moved.RoutingLists, func(rl model.RoutingList) bool { return rl.ID == "split" })].Source += "?other"
	if got := s.listNames(s.config(), &moved); len(got) != 0 {
		t.Fatalf("another source got the names of the last one: %v", got)
	}
	// The fast plane's copy goes first; one an earlier version kept does not say how the list is made.
	set := pbr.RemoteSet{Source: srv.URL + "/split.json", Domains: []string{"new.example"}, CIDRs: []string{"203.0.113.0/24"}}
	for rule, want := range map[bool]string{true: "new.example", false: names[0]} {
		set.AddressRule = rule
		s.fastDNS.remote = map[string]fastRemoteEntry{"split": {set: set, fetched: time.Now()}}
		if got := s.listNames(s.config(), &prof); !slices.Contains(got["split"], want) {
			t.Fatalf("with a copy that says %v: %v, want %s", rule, got, want)
		}
	}
	core("1.13.21")
	if got := s.listNames(s.config(), &prof); got != nil {
		t.Fatalf("1.13 reads the list itself, got %v", got)
	}
}
