package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// A refresh judged the operator's own local exits as placeholders: ByeDPI has no address and a SOCKS
// to a local Tor is loopback, so both left every fastest and in-order group on every refresh,
// although neither has anything to do with the subscription.
func TestSubRefresh_OperatorLocalExitsStayGrouped(t *testing.T) {
	for _, prune := range []bool{false, true} {
		s, p := subprune_setup(t, prune)
		bye := model.Endpoint{ID: "bye", Name: "ByeDPI", Engine: model.EngineByeDPI, Protocol: model.ProtoSOCKS, Enabled: true}
		tor := model.Endpoint{ID: "tor", Name: "Tor", Engine: model.EngineSingBox, Protocol: model.ProtoSOCKS,
			Server: "127.0.0.1", Port: 9050, Enabled: true}
		mine := model.Endpoint{ID: "mine", Name: "Mine", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: "192.0.2.7", Port: 443, Enabled: true, Params: map[string]any{"password": "pw-m"}}
		if err := s.store.Reconcile(func(pr *model.Profile) bool {
			pr.Endpoints = append(pr.Endpoints, mine, bye, tor)
			pr.Groups = append(pr.Groups, model.Group{ID: "fb", Name: "Fallback", Type: model.GroupFallback, Members: []string{"mine", "bye", "tor"}})
			return true
		}); err != nil {
			t.Fatal(err)
		}
		p.set(subprune_a, subprune_b)
		_, res := subprune_refresh(t, s)
		var got []string
		for _, g := range s.store.Profile().Groups {
			if g.ID == "fb" {
				got = g.Members
			}
		}
		if len(got) != 3 || res.Ungrouped != 0 {
			t.Errorf("prune=%v: Fallback = %v, ungrouped %d; the operator's local exits must stay", prune, got, res.Ungrouped)
		}
	}
}

// A pasted endpoint the filter leaves out is the operator's: it was adopted as the subscription's,
// taken out of its group and, with removal on, deleted.
func TestSubRefresh_PastedFilteredEndpointIsNeverRemoved(t *testing.T) {
	s, p := subprune_setup(t, true)
	s.cfg.Subscription.Exclude = "Amsterdam"
	mine, err := importer.Parse(subprune_b)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.store.Reconcile(func(pr *model.Profile) bool {
		pr.Endpoints = append(pr.Endpoints, *mine)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	p.set(subprune_a, subprune_b)
	subprune_refresh(t, s)
	subprune_refresh(t, s)
	e := profEndpoint(s, mine.ID)
	if e == nil {
		t.Fatal("the operator's pasted endpoint was removed")
	}
	if e.Origin != "" {
		t.Errorf("adopted for what the filter says: origin %q", e.Origin)
	}
}

// A name the operator gave a server the provider still lists decides nothing: renamed "Promo-free DE",
// it left the fastest group on every refresh.
func TestSubRefresh_RenamedListedServerStaysGrouped(t *testing.T) {
	s, p := subprune_setup(t, false)
	p.set(subprune_a, subprune_b, subprune_c)
	subprune_refresh(t, s)
	de := subprune_byName(s)["DE Frankfurt"]
	nl := subprune_byName(s)["NL Amsterdam"]
	if err := s.store.Reconcile(func(pr *model.Profile) bool {
		for i := range pr.Endpoints {
			if pr.Endpoints[i].ID == de.ID {
				pr.Endpoints[i].Name = "Promo-free DE"
			}
		}
		pr.Groups = append(pr.Groups, model.Group{ID: "fast", Name: "Fast", Type: model.GroupURLTest, Members: []string{de.ID, nl.ID}})
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !importer.InfoName("Promo-free DE") {
		t.Skip("the name no longer reads as a status message; the case it guards is gone")
	}
	subprune_refresh(t, s)
	for _, g := range s.store.Profile().Groups {
		if g.ID == "fast" && len(g.Members) != 2 {
			t.Errorf("Fast = %v; a listed server left it for the name the operator gave it", g.Members)
		}
	}
}

// Name detection followed the answer's mix: six servers named "X | t.me/c" were the provider's while
// they were most of the answer, then seven untagged servers made them "messages" and removal deleted
// them. Three or more such names are servers whatever else the answer holds.
func TestSubRefresh_ChannelTaggedServersSurviveUntaggedAdditions(t *testing.T) {
	tagged := func(i int) string {
		return fmt.Sprintf("trojan://pw-t%d@203.0.113.%d:443?security=tls&sni=t.example.com#%s", i, 30+i,
			url.PathEscape(fmt.Sprintf("Server%d | t.me/chan", i)))
	}
	untagged := func(i int) string {
		return fmt.Sprintf("trojan://pw-u%d@198.51.100.%d:443?security=tls&sni=u.example.com#Plain%d", i, 30+i, i)
	}
	s, p := subprune_setup(t, true)
	var first []string
	for i := 0; i < 6; i++ {
		first = append(first, tagged(i))
	}
	p.set(first...)
	if n, _ := subprune_refresh(t, s); n != 6 {
		t.Fatalf("first refresh added %d, want 6", n)
	}
	second := append([]string{}, first...)
	for i := 0; i < 7; i++ {
		second = append(second, untagged(i))
	}
	p.set(second...)
	_, res := subprune_refresh(t, s)
	if res.Removed != 0 || len(s.store.Profile().Endpoints) != 13 {
		t.Errorf("removed %d, stored %d; want 0 and 13", res.Removed, len(s.store.Profile().Endpoints))
	}
}

// Switching a held XHTTP endpoint off is the operator's answer: the refresh on sing-box-extended must
// not switch it back on.
func TestPatchOffDropsTheXHTTPHold(t *testing.T) {
	xhttp := "vless://11111111-2222-3333-4444-555555555555@198.51.100.8:443?type=xhttp&security=tls&sni=example.com#new"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(subrefresh_sub(subrefresh_link2, xhttp)))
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
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	var id string
	for _, e := range s.store.Profile().Endpoints {
		if e.UsesXHTTP() && e.XHTTPHeld {
			id = e.ID
		}
	}
	if id == "" {
		t.Fatal("no held XHTTP endpoint")
	}
	req := httptest.NewRequest(http.MethodPatch, "/api/endpoints/"+id, strings.NewReader(`{"enabled":false}`))
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.handlePatchEndpoint(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", rec.Code, rec.Body.String())
	}
	if e := profEndpoint(s, id); e == nil || e.XHTTPHeld {
		t.Fatalf("switched off by the operator, still held: %+v", e)
	}
	if err := os.WriteFile(bin, []byte("v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	answer = "sing-box version 1.14.3-extended-2.7.3\n"
	if _, err := s.refreshSubscriptionOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e := profEndpoint(s, id); e == nil || e.Enabled {
		t.Fatalf("the fork's refresh switched on what the operator switched off: %+v", e)
	}
}

func profEndpoint(s *Server, id string) *model.Endpoint {
	p := s.store.Profile()
	return p.EndpointByID(id)
}
