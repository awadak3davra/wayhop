package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// An imported connection's id is its server's address with dashes for dots, and the bundle printed it: "no
// server address" was not true of any profile that came from a link or a .conf.
func TestSupportBundle_HidesServersInIDsAndNames(t *testing.T) {
	s, _ := backup_newServer(t)
	for _, e := range []model.Endpoint{
		{ID: "vless-198-51-100-44-443", Name: "198.51.100.44", Server: "198.51.100.44", Port: 443},
		{ID: "vless-203-0-113-9-443", Name: "Amsterdam", Server: "203.0.113.9", Port: 443},
		{ID: "amneziawg-my-home-example-test-51820", Name: "Home (My-Home.example.test)", Server: "my-home.example.test", Port: 51820},
		{ID: "trojan-vpn-443", Name: "vpnfan", Server: "vpn", Port: 443, TLS: &model.TLS{SNI: "front.example.test"}},
	} {
		e.Engine, e.Protocol = model.EngineSingBox, model.Protocol(e.ID[:strings.IndexByte(e.ID, '-')]) // switched off: they have no keys
		if err := s.store.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	b := s.buildSupportBundle(context.Background(), nil)
	js, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"198.51", "198-51", "203.0", "203-0", "home.example", "home-example", "front"} {
		if strings.Contains(strings.ToLower(string(js)), leak) {
			t.Errorf("the bundle holds %q:\n%s", leak, js)
		}
	}
	got := map[string]string{}
	for _, e := range b.Profile.Endpoints {
		got[e.ID] = e.Name
	}
	for id, name := range map[string]string{"vless-server1-443": "server1", "vless-server2-443": "Amsterdam",
		"amneziawg-server3-51820": "Home (server3)", "trojan-server4-443": "vpnfan"} {
		if got[id] != name {
			t.Errorf("no connection %q named %q in %v", id, name, got)
		}
	}
	mask := serverMask(s.store.Profile())
	if got := mask("dial tcp 198.51.100.44:443, not 198.51.100.4 or 1198.51.100.44"); got != "dial tcp server1:443, not 198.51.100.4 or 1198.51.100.44" {
		t.Errorf("masked as %q", got)
	}
}
