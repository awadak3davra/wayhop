package generator

import (
	"path/filepath"
	"reflect"
	"testing"

	"wayhop/internal/model"
)

// xhttpDownloadExtra sends downloads to a server of their own, over REALITY.
const xhttpDownloadExtra = `{"xPaddingBytes":"200-800","downloadSettings":{"address":"198.51.100.40","port":8443,
"network":"xhttp","security":"reality","realitySettings":{"serverName":"example.com","fingerprint":"firefox",
"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","shortId":"ab12"},
"xhttpSettings":{"host":"dl.example.com","path":"/down","headers":{"X-D":"e"},"xmux":{"maxConnections":"2-4"}}}}`

// Xray's downloadSettings is the fork's transport "download" (option/v2ray_transport.go,
// V2RayXHTTPDownloadOptions): its own server, server_port, tls and XHTTP settings, padding included,
// since the fork refuses a download without it. The download server bypasses the tunnels like the
// endpoint's own.
func TestXHTTPDownloadFollowsTheFork(t *testing.T) {
	cases := []struct {
		name, extra string
		want        map[string]any
	}{
		{name: "reality", extra: xhttpDownloadExtra, want: map[string]any{
			"server": "198.51.100.40", "server_port": 8443, "host": "dl.example.com", "path": "/down",
			"headers": map[string]any{"X-D": "e"}, "x_padding_bytes": "100-1000",
			"xmux": map[string]any{"max_connections": "2-4"},
			"tls": map[string]any{"enabled": true, "server_name": "example.com",
				"utls":    map[string]any{"enabled": true, "fingerprint": "firefox"},
				"reality": map[string]any{"enabled": true, "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "short_id": "ab12"}},
		}},
		{name: "tls", extra: `{"downloadSettings":{"address":"dl.example.com","port":443,"network":"xhttp","security":"tls",
			"tlsSettings":{"serverName":"dl.example.com","alpn":["h2"],"allowInsecure":true},
			"xhttpSettings":{"path":"/d","extra":{"xPaddingBytes":64,"noGRPCHeader":true}}}}`, want: map[string]any{
			"server": "dl.example.com", "server_port": 443, "path": "/d", "x_padding_bytes": 64, "no_grpc_header": true,
			"tls": map[string]any{"enabled": true, "server_name": "dl.example.com", "insecure": true, "alpn": []string{"h2"}},
		}},
		{name: "plain", extra: `{"downloadSettings":{"address":"198.51.100.41","port":80,"network":"splithttp"}}`, want: map[string]any{
			"server": "198.51.100.41", "server_port": 80, "x_padding_bytes": "100-1000",
		}},
	}
	for _, c := range cases {
		e := xhttpEndpoint()
		e.Transport.Extra = c.extra
		ob, err := OutboundForCore(&e, "1.14.6-extended-2.7.4")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		tr, _ := ob["transport"].(map[string]any)
		if got := tr["download"]; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: download\n got %#v\nwant %#v", c.name, got, c.want)
		}
	}
	// Without a download, no "download" is written.
	e := xhttpEndpoint()
	ob, err := OutboundForCore(&e, "1.14.6-extended-2.7.4")
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := ob["transport"].(map[string]any)["download"]; ok {
		t.Errorf("download %v written without downloadSettings", d)
	}

	e.Transport.Extra = xhttpDownloadExtra
	p := &model.Profile{Endpoints: []model.Endpoint{e}}
	found := false
	for _, c := range endpointBypass(p) {
		found = found || c == "198.51.100.40/32"
	}
	if !found {
		t.Errorf("download server not bypassed: %v", endpointBypass(p))
	}
}

// An endpoint with a download connection passes the fork's `sing-box check` when
// WR_SINGBOX_EXTENDED names its binary.
func TestXHTTPDownloadCheck(t *testing.T) {
	e := xhttpEndpoint()
	e.Transport.Extra = xhttpDownloadExtra
	p := &model.Profile{Endpoints: []model.Endpoint{e}, Rules: []model.Rule{{ID: "d", Default: true, Outbound: "x"}}}
	res, err := Generate(p, Options{MixedPort: 7890, CoreVersion: "1.14.6-extended-2.7.4",
		CacheFile: filepath.Join(t.TempDir(), "cache.db")})
	if err != nil {
		t.Fatal(err)
	}
	runCheck(t, "WR_SINGBOX_EXTENDED", res.Config)
}
