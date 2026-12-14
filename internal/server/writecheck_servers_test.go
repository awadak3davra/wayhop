package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"wayhop/internal/serverstore"
)

// U-A11: adding a server for a host:port already saved overwrote that record (name, user) with a
// "saved" toast. An add now answers 409 naming the record, and replaces it only when asked.
func TestServers_AddOfAnExistingHostPortAsksFirst(t *testing.T) {
	s := serverjobs_newServer(t)
	post := func(url string, sv serverstore.Server) (int, string) {
		w := serverjobs_do(t, s.handleServers, serverjobs_jsonReq(t, http.MethodPost, url, sv))
		return w.Code, w.Body.String()
	}
	if code, body := post("/api/servers", serverstore.Server{Name: "Fake TestNet", Host: "192.0.2.10", Port: 22}); code != http.StatusOK {
		t.Fatalf("first add = %d %s", code, body)
	}
	if err := s.servers.Upsert(func() serverstore.Server {
		sv := s.servers.List()[0]
		sv.Installed, sv.Hardened = []string{"vless"}, true
		return sv
	}()); err != nil {
		t.Fatal(err)
	}
	code, body := post("/api/servers", serverstore.Server{Name: "Dup host", Host: "192.0.2.10", Port: 22, User: "admin"})
	if code != http.StatusConflict || !strings.Contains(body, "Fake TestNet") || !strings.Contains(body, "SERVER_EXISTS") {
		t.Fatalf("add over an existing host:port = %d %s, want 409 naming the record", code, body)
	}
	if got := s.servers.List(); len(got) != 1 || got[0].Name != "Fake TestNet" || got[0].User != "root" {
		t.Fatalf("the refused add changed the record: %+v", got)
	}
	// The same host on another port is another server, with an id of its own.
	if code, body := post("/api/servers", serverstore.Server{Name: "Other port", Host: "192.0.2.10", Port: 2222}); code != http.StatusOK {
		t.Fatalf("same host, other port = %d %s", code, body)
	}
	if n := len(s.servers.List()); n != 2 {
		t.Fatalf("other port replaced the first record: %d records", n)
	}
	code, body = post("/api/servers?replace=1", serverstore.Server{Name: "Dup host", Host: "192.0.2.10", Port: 22, User: "admin"})
	if code != http.StatusOK {
		t.Fatalf("replace = %d %s", code, body)
	}
	var got serverstore.Server
	_ = json.Unmarshal([]byte(body), &got)
	if got.ID != "srv-192-0-2-10" || got.Name != "Dup host" || got.User != "admin" || !got.Hardened || len(got.Installed) != 1 {
		t.Errorf("replaced record = %+v, want the old id, the new name and user, the server's state kept", got)
	}
	// An edit (with the id) is not an add and saves as before.
	got.Name = "Edited"
	if code, body := post("/api/servers", got); code != http.StatusOK {
		t.Errorf("edit = %d %s", code, body)
	}
}
