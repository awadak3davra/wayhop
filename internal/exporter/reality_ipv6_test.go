package exporter

import (
	"strings"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// A link that drops Reality's key opens as an ordinary VMess connection that never connects.
func TestVMessWithRealityIsNotShared(t *testing.T) {
	e := model.Endpoint{Name: "r", Engine: model.EngineSingBox, Protocol: model.ProtoVMess, Server: "a.example", Port: 443,
		Params: map[string]any{"uuid": "8c0f4a52-8d5c-4a3b-9b1e-0a2f5f1f2f11"},
		TLS:    &model.TLS{Enabled: true, Type: "reality", SNI: "b.example", PublicKey: "k", ShortID: "ab"}}
	if why := Refusal(e); !strings.Contains(why, "Reality") {
		link, _ := ShareLink(e)
		t.Errorf("shared as %s", link)
	}
	e.TLS.Type = "tls"
	if why := Refusal(e); why != "" {
		t.Errorf("with plain TLS: %s", why)
	}
}

// The file of an AmneziaWG connection is read back by the import, a server at an IPv6 address included.
func TestAmneziaWGFileWithIPv6Server(t *testing.T) {
	key, peer := strings.Repeat("A", 43)+"=", strings.Repeat("B", 42)+"A="
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.44.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n" +
		"[Peer]\nPublicKey = " + peer + "\nEndpoint = [2001:db8::9]:51820\nAllowedIPs = 0.0.0.0/0\n"
	eps, _, _, err := importer.ParseFile(conf)
	if err != nil || len(eps) != 1 || eps[0].Engine != model.EngineAmneziaWG {
		t.Fatalf("%+v %v", eps, err)
	}
	r, ok := Export(eps[0])
	if !ok || !strings.Contains(r.Text, "Endpoint = [2001:db8::9]:51820\n") {
		t.Fatalf("exported %q", r.Text)
	}
	back, _, _, err := importer.ParseFile(r.Text)
	if err != nil || len(back) != 1 || back[0].Server != "2001:db8::9" || back[0].Port != 51820 {
		t.Errorf("read back as %+v, %v", back, err)
	}
}
