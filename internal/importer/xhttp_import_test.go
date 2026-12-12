package importer

import (
	"net/url"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A link whose extra= sends downloads to a server of their own (Xray's downloadSettings) imports:
// sing-box-extended carries it as the transport's "download". One it cannot carry is refused with
// the reason.
func TestXHTTPLinkDownloadSettings(t *testing.T) {
	base := "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?type=xhttp&mode=stream-up&security=tls" +
		"&sni=example.com&path=%2Fx&extra="
	cases := []struct {
		extra, wantErr string
	}{
		{extra: `{"downloadSettings":{"address":"198.51.100.40","port":443,"network":"xhttp","security":"tls",` +
			`"tlsSettings":{"serverName":"dl.example.com"},"xhttpSettings":{"path":"/down"}}}`},
		{extra: `{"downloadSettings":{"address":"198.51.100.40"}}`, wantErr: "no port"},
		{extra: `{"downloadSettings":{"address":"198.51.100.40","port":443,"network":"xhttp","security":"tls",` +
			`"tlsSettings":{"echConfigList":"AAAA"}}}`, wantErr: "ECH"},
	}
	for _, c := range cases {
		e, err := Parse(base + url.QueryEscape(c.extra) + "#dl")
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want %q", c.extra, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.extra, err)
		}
		if e.Transport.Extra != c.extra || e.XHTTPDownloadAddress() != "198.51.100.40" {
			t.Errorf("transport = %+v", e.Transport)
		}
		if p := model.XHTTPProblem(e.Transport); p != "" {
			t.Errorf("problem %s", p)
		}
	}
}
