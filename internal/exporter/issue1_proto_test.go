package exporter

import (
	"net/url"
	"reflect"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// A Hysteria2 link whose obfuscation came in fm= exports it as obfs=/obfs-password= (and gecko's
// sizes under v2rayN's names), which reads back to the same endpoint.
func TestHysteria2FinalMaskObfsRoundTrip(t *testing.T) {
	for _, fm := range []string{
		`{"udp":[{"type":"salamander","settings":{"password":"obfspw"}}]}`,
		`{"udp":[{"type":"salamander","settings":{"password":"obfspw","packetSize":"512-1200"}}]}`,
	} {
		e, err := importer.Parse("hysteria2://secret@198.51.100.13:8443/?sni=example.com&fm=" + url.QueryEscape(fm) + "#h")
		if err != nil {
			t.Fatal(err)
		}
		out, ok := ShareLink(*e)
		if !ok {
			t.Fatal("not exported")
		}
		q := linkQuery(t, out)
		if q.Get("obfs-password") != "obfspw" || q.Has("fm") {
			t.Errorf("export %s", out)
		}
		back, err := importer.Parse(out)
		if err != nil || !reflect.DeepEqual(back.Params, e.Params) {
			t.Errorf("round trip %s: %v\n got %v\nwant %v", out, err, back.Params, e.Params)
		}
	}
}

// An XHTTP endpoint exports type=xhttp with its path, host, mode and extra, VLESS and VMess alike, and
// reads back the same transport.
func TestXHTTPRoundTrip(t *testing.T) {
	tr := &model.Transport{Type: "xhttp", Path: "/x", Host: "example.com", Mode: "packet-up",
		Extra: `{"xPaddingBytes":"200-800","scMaxEachPostBytes":500000}`}
	for _, e := range []model.Endpoint{
		{Protocol: model.ProtoVLESS, Server: "198.51.100.10", Port: 443, Params: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
			Transport: tr, TLS: &model.TLS{Enabled: true, Type: "tls", SNI: "example.com"}},
		{Protocol: model.ProtoVMess, Server: "198.51.100.11", Port: 443, Params: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
			Transport: tr, TLS: &model.TLS{Enabled: true, Type: "tls", SNI: "example.com"}},
	} {
		out, ok := ShareLink(e)
		if !ok {
			t.Fatalf("%s not exported", e.Protocol)
		}
		back, err := importer.Parse(out)
		if err != nil {
			t.Fatalf("%s: %v", out, err)
		}
		if !reflect.DeepEqual(back.Transport, tr) {
			t.Errorf("%s: transport %+v, want %+v", e.Protocol, back.Transport, tr)
		}
	}
}
