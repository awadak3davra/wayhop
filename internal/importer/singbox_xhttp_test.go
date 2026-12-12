package importer

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/generator"
	"wayhop/internal/model"
)

const extendedCore = "1.14.6-extended-2.7.4"

// xhttpVLESS is a VLESS endpoint over XHTTP with transport tr.
func xhttpVLESS(tr *model.Transport) model.Endpoint {
	return model.Endpoint{ID: "x", Name: "x", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: "198.51.100.10", Port: 443, Params: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
		TLS:       &model.TLS{Enabled: true, Type: "tls", SNI: "example.com", ALPN: []string{"h2"}},
		Transport: tr}
}

// forkOutbound is the outbound the generator writes for e on sing-box-extended, as JSON.
func forkOutbound(t *testing.T, e model.Endpoint) string {
	t.Helper()
	ob, err := generator.OutboundForCore(&e, extendedCore)
	if err != nil {
		t.Fatal(err)
	}
	ob["tag"] = e.Name // what the import reads back as the name; the ID is its own
	b, err := json.Marshal(ob)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Import is the inverse of export for sing-box-extended's XHTTP transport: an endpoint written by the
// generator and read back is the same endpoint, and writes the same outbound again. It kept only the
// transport type before.
func TestSingboxXHTTPRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		tr   model.Transport
	}{
		{name: "bare", tr: model.Transport{Type: "xhttp"}},
		{name: "path host mode", tr: model.Transport{Type: "xhttp", Path: "/x", Host: "cdn.example.com", Mode: "packet-up"}},
		{name: "every setting", tr: model.Transport{Type: "xhttp", Path: "/x", Host: "cdn.example.com", Mode: "packet-up",
			Extra: `{"headers":{"X-A":"b"},"noGRPCHeader":true,"scMaxEachPostBytes":"500000-1000000","scMinPostsIntervalMs":30,` +
				`"seqKey":"sq","seqPlacement":"header","sessionIDKey":"sk","sessionIDLength":"8-12","sessionIDPlacement":"cookie",` +
				`"sessionIDTable":"Base62","uplinkChunkSize":"1000-2000","uplinkDataKey":"ud","uplinkDataPlacement":"header",` +
				`"uplinkHTTPMethod":"PUT","xPaddingBytes":"200-800","xPaddingHeader":"X-P","xPaddingKey":"pk",` +
				`"xPaddingMethod":"tokenish","xPaddingObfsMode":true,"xPaddingPlacement":"header",` +
				`"xmux":{"cMaxReuseTimes":"0-8","hKeepAlivePeriod":30,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","maxConcurrency":"16-32"}}`}},
		{name: "download tls", tr: model.Transport{Type: "xhttp", Path: "/up", Mode: "stream-up",
			Extra: `{"downloadSettings":{"address":"198.51.100.40","network":"xhttp","port":8443,"security":"tls",` +
				`"tlsSettings":{"allowInsecure":true,"alpn":["h2"],"fingerprint":"firefox","serverName":"dl.example.com"},` +
				`"xhttpSettings":{"headers":{"X-D":"e"},"host":"dl.example.com","path":"/down","xPaddingBytes":"300-600",` +
				`"xmux":{"maxConnections":"2-4"}}}}`}},
		{name: "download reality", tr: model.Transport{Type: "xhttp", Path: "/up", Mode: "auto",
			Extra: `{"downloadSettings":{"address":"dl.example.com","network":"xhttp","port":443,"realitySettings":` +
				`{"fingerprint":"chrome","publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","serverName":"example.com","shortId":"ab12"},` +
				`"security":"reality"}}`}},
		{name: "download plain", tr: model.Transport{Type: "xhttp", Mode: "packet-up",
			Extra: `{"downloadSettings":{"address":"198.51.100.41","network":"xhttp","port":80}}`}},
	}
	for _, c := range cases {
		tr := c.tr
		want := xhttpVLESS(&tr)
		out := forkOutbound(t, want)
		eps, errs, notes := parseSingbox(`{"outbounds":[` + out + `]}`)
		if len(errs) != 0 || len(eps) != 1 || len(notes) != 0 {
			t.Fatalf("%s: import %d endpoints, errs %v, notes %v", c.name, len(eps), errs, notes)
		}
		got := eps[0]
		if !got.UsesXHTTP() || got.Transport.Path != tr.Path || got.Transport.Host != tr.Host || got.Transport.Mode != tr.Mode {
			t.Errorf("%s: transport %+v, want %+v", c.name, got.Transport, tr)
		}
		wantX, err1 := model.ParseXHTTPExtra(tr.Extra, tr.Mode)
		gotX, err2 := model.ParseXHTTPExtra(got.Transport.Extra, got.Transport.Mode)
		if err1 != nil || err2 != nil || !reflect.DeepEqual(gotX, wantX) {
			t.Errorf("%s: extra\n got %s\nwant %s (%v %v)", c.name, got.Transport.Extra, tr.Extra, err1, err2)
		}
		if again := forkOutbound(t, got); again != out {
			t.Errorf("%s: outbound after the round trip\n got %s\nwant %s", c.name, again, out)
		}
	}
}

// A hand-written fork outbound: zero values (the fork's own example writes every field) set nothing,
// fork-only options Xray's settings lack are named in a note, and a download tls the download
// connection cannot carry, or settings the fork refuses, refuse the outbound.
func TestSingboxXHTTPHandWritten(t *testing.T) {
	ob := func(transport string) string {
		return `{"outbounds":[{"type":"vless","tag":"v","server":"198.51.100.10","server_port":443,` +
			`"uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":true,"server_name":"example.com"},` +
			`"transport":` + transport + `}]}`
	}
	cases := []struct {
		name, transport, wantExtra, wantNote, wantErr string
	}{
		{name: "zero values", transport: `{"type":"xhttp","mode":"stream-up","path":"/x","headers":{},"x_padding_bytes":"100-1000",` +
			`"no_grpc_header":false,"x_padding_key":"","uplink_chunk_size":0,"xmux":{"max_connections":0,"h_keep_alive_period":0},` +
			`"no_sse_header":true,"sc_max_buffered_posts":30}`},
		{name: "fork only", transport: `{"type":"xhttp","path":"/x","domain_strategy":"prefer_ipv4","cwnd":32,` +
			`"download":{"server":"198.51.100.40","server_port":443,"x_padding_bytes":"100-1000","detour":"direct"}}`,
			wantExtra: `{"downloadSettings":{"address":"198.51.100.40","network":"xhttp","port":443}}`,
			wantNote:  "cwnd, domain_strategy, download.detour not carried"},
		{name: "download pin", transport: `{"type":"xhttp","download":{"server":"198.51.100.40","server_port":443,` +
			`"tls":{"enabled":true,"certificate_public_key_sha256":["AAAA"],"ech":{"enabled":true}}}}`,
			wantErr: "tls.certificate_public_key_sha256, tls.ech not carried for the download connection"},
		{name: "download no server", transport: `{"type":"xhttp","download":{"server_port":443}}`, wantErr: "no address"},
		{name: "download not object", transport: `{"type":"xhttp","download":"198.51.100.40"}`, wantErr: "not an object"},
		{name: "download stream-one", transport: `{"type":"xhttp","mode":"stream-one","download":{"server":"198.51.100.40","server_port":443}}`,
			wantErr: "stream-one"},
		{name: "host header", transport: `{"type":"xhttp","headers":{"Host":"example.com"}}`, wantErr: "Host"},
		{name: "bad mode", transport: `{"type":"xhttp","mode":"bogus"}`, wantErr: "mode"},
	}
	for _, c := range cases {
		eps, errs, notes := parseSingbox(ob(c.transport))
		if c.wantErr != "" {
			if len(eps) != 0 || len(errs) != 1 || !strings.Contains(errs[0], c.wantErr) {
				t.Errorf("%s: endpoints %d, errs %v, want %q", c.name, len(eps), errs, c.wantErr)
			}
			continue
		}
		if len(eps) != 1 || len(errs) != 0 {
			t.Fatalf("%s: endpoints %d, errs %v", c.name, len(eps), errs)
		}
		if got := eps[0].Transport.Extra; got != c.wantExtra {
			t.Errorf("%s: extra %s, want %s", c.name, got, c.wantExtra)
		}
		if c.wantNote == "" && len(notes) != 0 || c.wantNote != "" && (len(notes) != 1 || !strings.Contains(notes[0], c.wantNote)) {
			t.Errorf("%s: notes %v, want %q", c.name, notes, c.wantNote)
		}
	}
}
