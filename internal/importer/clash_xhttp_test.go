package importer

import (
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/generator"
	"wayhop/internal/model"
)

// clashXHTTPDoc is a mihomo document with one VLESS proxy over XHTTP; opts is its xhttp-opts block
// (indented 6), and more any further fields of the proxy (indented 4).
func clashXHTTPDoc(more, opts string) string {
	return `proxies:
  - name: xh
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    servername: example.com
    client-fingerprint: chrome
    alpn: [h2]
    network: xhttp
` + more + `    xhttp-opts:
` + opts
}

// mihomo's xhttp-opts (adapter/outbound/vless.go XHTTPOptions) become the extra= a share link carries,
// so a Clash subscription keeps its XHTTP nodes. They used to be refused as a transport sing-box lacks.
func TestClashXHTTPOpts(t *testing.T) {
	cases := []struct {
		name, doc, path, host, mode, extra, wantErr string
	}{
		{name: "path only", doc: clashXHTTPDoc("", "      path: /x\n"), path: "/x"},
		{name: "every setting", doc: clashXHTTPDoc("", `      path: /x
      host: cdn.example.com
      mode: packet-up
      headers:
        X-A: b
      no-grpc-header: true
      x-padding-bytes: 200-800
      x-padding-obfs-mode: true
      x-padding-key: pk
      x-padding-header: X-P
      x-padding-placement: header
      x-padding-method: tokenish
      uplink-http-method: PUT
      session-placement: cookie
      session-key: sk
      session-table: Base62
      session-length: 8-12
      seq-placement: header
      seq-key: sq
      uplink-data-placement: header
      uplink-data-key: ud
      uplink-chunk-size: 1000-2000
      sc-max-each-post-bytes: 1000000
      sc-min-posts-interval-ms: 30
      max-receive-buffer-per-stream: 4194304
      reuse-settings:
        max-concurrency: 16-32
        h-max-request-times: 600-900
        h-keep-alive-period: 30
`), path: "/x", host: "cdn.example.com", mode: "packet-up",
			extra: `{"headers":{"X-A":"b"},"noGRPCHeader":true,"xPaddingBytes":"200-800","xPaddingObfsMode":true,"xPaddingKey":"pk",` +
				`"xPaddingHeader":"X-P","xPaddingPlacement":"header","xPaddingMethod":"tokenish","uplinkHTTPMethod":"PUT",` +
				`"sessionIDPlacement":"cookie","sessionIDKey":"sk","sessionIDTable":"Base62","sessionIDLength":"8-12",` +
				`"seqPlacement":"header","seqKey":"sq","uplinkDataPlacement":"header","uplinkDataKey":"ud","uplinkChunkSize":"1000-2000",` +
				`"scMaxEachPostBytes":1000000,"scMinPostsIntervalMs":30,` +
				`"xmux":{"maxConcurrency":"16-32","hMaxRequestTimes":"600-900","hKeepAlivePeriod":30}}`},
		{name: "flow mapping", doc: `proxies:
  - {name: xh, type: vless, server: 198.51.100.10, port: 443, uuid: 11111111-1111-4111-8111-111111111111, tls: true, network: xhttp, xhttp-opts: {path: /f, mode: stream-up, headers: {X-A: b}, x-padding-bytes: "300"}}
`, path: "/f", mode: "stream-up", extra: `{"headers":{"X-A":"b"},"xPaddingBytes":300}`},
		{name: "bad mode", doc: clashXHTTPDoc("", "      mode: bogus\n"), wantErr: "mode"},
		{name: "host header", doc: clashXHTTPDoc("", "      headers:\n        Host: example.com\n"), wantErr: "Host"},
		{name: "padding off", doc: clashXHTTPDoc("", "      x-padding-bytes: 0-100\n"), wantErr: "xPaddingBytes"},
		{name: "GET outside packet-up", doc: clashXHTTPDoc("", "      mode: stream-up\n      uplink-http-method: GET\n"), wantErr: "GET"},
		{name: "keep-alive not a number", doc: clashXHTTPDoc("", "      reuse-settings:\n        h-keep-alive-period: 30s\n"),
			wantErr: "h-keep-alive-period"},
	}
	for _, c := range cases {
		eps, errs := ParseClash(c.doc)
		if c.wantErr != "" {
			if len(eps) != 0 || len(errs) != 1 || !strings.Contains(errs[0], c.wantErr) {
				t.Errorf("%s: endpoints %d, errs %v, want %q", c.name, len(eps), errs, c.wantErr)
			}
			continue
		}
		if len(eps) != 1 || len(errs) != 0 {
			t.Fatalf("%s: endpoints %d, errs %v", c.name, len(eps), errs)
		}
		tr := eps[0].Transport
		if !eps[0].UsesXHTTP() || tr.Path != c.path || tr.Host != c.host || tr.Mode != c.mode {
			t.Errorf("%s: transport %+v", c.name, tr)
		}
		want, err1 := model.ParseXHTTPExtra(c.extra, c.mode)
		got, err2 := model.ParseXHTTPExtra(tr.Extra, tr.Mode)
		if err1 != nil || err2 != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: extra\n got %s\nwant %s (%v %v)", c.name, tr.Extra, c.extra, err1, err2)
		}
	}
}

// download-settings: what it leaves out, mihomo's download connection takes from the proxy, so the
// downloadSettings written for Xray and sing-box-extended (which take nothing) carry it in full.
func TestClashXHTTPDownloadSettings(t *testing.T) {
	const opts = `      path: /up
      host: cdn.example.com
      mode: stream-up
      headers:
        X-A: b
      x-padding-bytes: 200-800
      reuse-settings:
        max-connections: 2-4
`
	const pbk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cases := []struct {
		name, more, ds, wantErr string
		want                    model.XHTTPDownload
		settings                model.XHTTPSettings
	}{
		{name: "all inherited", ds: "        path: /down\n",
			want: model.XHTTPDownload{Address: "198.51.100.10", Port: 443, Network: "xhttp", Security: "tls",
				TLSSettings: &model.XHTTPDownloadTLS{ServerName: "example.com", Fingerprint: "chrome", ALPN: model.XrayStringList{"h2"}}},
			settings: model.XHTTPSettings{Host: "cdn.example.com", Path: "/down", XHTTPExtra: model.XHTTPExtra{
				Headers: map[string]string{"X-A": "b"}, XPaddingBytes: model.XHTTPRange{From: 200, To: 800, Set: true},
				Xmux: model.XHTTPXmux{MaxConnections: model.XHTTPRange{From: 2, To: 4, Set: true}}}}},
		{name: "own server, no tls", ds: `        server: 198.51.100.40
        port: 8080
        tls: false
        host: dl.example.com
        headers:
          X-D: e
        reuse-settings:
          max-concurrency: 8
`,
			want: model.XHTTPDownload{Address: "198.51.100.40", Port: 8080, Network: "xhttp"},
			settings: model.XHTTPSettings{Host: "dl.example.com", Path: "/up", XHTTPExtra: model.XHTTPExtra{
				Headers: map[string]string{"X-D": "e"}, XPaddingBytes: model.XHTTPRange{From: 200, To: 800, Set: true},
				Xmux: model.XHTTPXmux{MaxConcurrency: model.XHTTPRange{From: 8, To: 8, Set: true}}}}},
		{name: "own tls fields", ds: `        server: dl.example.com
        servername: dl.example.com
        skip-cert-verify: true
        alpn: [h3]
        client-fingerprint: firefox
`,
			want: model.XHTTPDownload{Address: "dl.example.com", Port: 443, Network: "xhttp", Security: "tls",
				TLSSettings: &model.XHTTPDownloadTLS{ServerName: "dl.example.com", AllowInsecure: true, Fingerprint: "firefox",
					ALPN: model.XrayStringList{"h3"}}},
			settings: model.XHTTPSettings{Host: "cdn.example.com", Path: "/up", XHTTPExtra: model.XHTTPExtra{
				Headers: map[string]string{"X-A": "b"}, XPaddingBytes: model.XHTTPRange{From: 200, To: 800, Set: true},
				Xmux: model.XHTTPXmux{MaxConnections: model.XHTTPRange{From: 2, To: 4, Set: true}}}}},
		{name: "reality inherited", more: "    reality-opts:\n      public-key: " + pbk + "\n      short-id: ab12\n",
			ds: "        server: 198.51.100.41\n",
			want: model.XHTTPDownload{Address: "198.51.100.41", Port: 443, Network: "xhttp", Security: "reality",
				RealitySettings: &model.XHTTPDownloadReality{ServerName: "example.com", Fingerprint: "chrome", PublicKey: pbk, ShortID: "ab12"}},
			settings: model.XHTTPSettings{Host: "cdn.example.com", Path: "/up", XHTTPExtra: model.XHTTPExtra{
				Headers: map[string]string{"X-A": "b"}, XPaddingBytes: model.XHTTPRange{From: 200, To: 800, Set: true},
				Xmux: model.XHTTPXmux{MaxConnections: model.XHTTPRange{From: 2, To: 4, Set: true}}}}},
		{name: "ech", ds: "        ech-opts:\n          enable: true\n", wantErr: "ech-opts is not carried"},
		{name: "inherited ech", more: "    ech-opts:\n      enable: true\n", ds: "        path: /down\n", wantErr: "ech-opts is not carried"},
		{name: "disabled ech", ds: "        path: /down\n        ech-opts:\n          enable: false\n"},
		{name: "pin", more: "    fingerprint: " + strings.Repeat("ab", 32) + "\n", ds: "        path: /down\n",
			wantErr: "certificate fingerprint"},
		{name: "reality without tls", ds: "        tls: false\n        reality-opts:\n          public-key: " + pbk + "\n",
			wantErr: "REALITY needs tls"},
		{name: "shadow-tls", ds: "        shadow-tls-opts:\n          password: secret\n", wantErr: "shadow-tls-opts"},
		{name: "bad port", ds: "        port: 70000\n", wantErr: "port"},
	}
	for _, c := range cases {
		doc := clashXHTTPDoc(c.more, opts+"      download-settings:\n"+c.ds)
		eps, errs := ParseClash(doc)
		if c.wantErr != "" {
			if len(eps) != 0 || len(errs) != 1 || !strings.Contains(errs[0], c.wantErr) {
				t.Errorf("%s: endpoints %d, errs %v, want %q", c.name, len(eps), errs, c.wantErr)
			}
			if len(errs) == 1 && strings.Contains(errs[0], "secret") {
				t.Errorf("%s: the error quotes a value: %v", c.name, errs)
			}
			continue
		}
		if len(eps) != 1 || len(errs) != 0 {
			t.Fatalf("%s: endpoints %d, errs %v", c.name, len(eps), errs)
		}
		if c.want.Address == "" {
			continue
		}
		x, err := model.ParseXHTTPExtra(eps[0].Transport.Extra, eps[0].Transport.Mode)
		if err != nil || x.DownloadSettings == nil {
			t.Fatalf("%s: %v %s", c.name, err, eps[0].Transport.Extra)
		}
		got := *x.DownloadSettings
		s, err := got.Settings()
		if err != nil {
			t.Fatal(err)
		}
		got.XHTTPSettings = nil
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: download\n got %+v\nwant %+v", c.name, got, c.want)
		}
		if !reflect.DeepEqual(s, c.settings) {
			t.Errorf("%s: download settings\n got %+v\nwant %+v", c.name, s, c.settings)
		}
	}
}

// A Clash subscription's XHTTP node is kept, and gated as a share link's: the fork writes its XHTTP
// transport, download included, and a stock core needs sing-box-extended.
func TestClashXHTTPSubscriptionAndGating(t *testing.T) {
	doc := clashXHTTPDoc("", "      path: /up\n      mode: stream-up\n      download-settings:\n        server: 198.51.100.40\n") + `  - name: plain
    type: trojan
    server: 198.51.100.20
    port: 443
    password: pw
`
	eps, errs, _ := ParseSubscriptionNotes(doc)
	if len(eps) != 2 || len(errs) != 0 {
		t.Fatalf("subscription: %d endpoints, errs %v", len(eps), errs)
	}
	e := eps[0]
	if !e.UsesXHTTP() {
		t.Fatalf("first endpoint not XHTTP: %+v", e.Transport)
	}
	if !generator.XHTTPNeedsExtended(&e, "1.14.5") || generator.XHTTPNeedsExtended(&e, extendedCore) {
		t.Error("XHTTPNeedsExtended")
	}
	ob, err := generator.OutboundForCore(&e, extendedCore)
	if err != nil {
		t.Fatal(err)
	}
	tr, _ := ob["transport"].(map[string]any)
	dl, _ := tr["download"].(map[string]any)
	if tr["type"] != "xhttp" || tr["path"] != "/up" || dl["server"] != "198.51.100.40" || dl["server_port"] != 443 || dl["tls"] == nil {
		t.Errorf("extended transport %v", tr)
	}
	if ob, _ := generator.OutboundForCore(&e, "1.14.5"); ob["transport"] != nil {
		t.Errorf("stock core transport %v", ob["transport"])
	}
}
