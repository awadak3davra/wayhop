package model

import (
	"strings"
	"testing"
)

// realityKey is 32 bytes of base64url, the form a REALITY public key takes.
const realityKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// Xray's downloadSettings (a second connection for the download direction) is carried: the fork's
// XHTTP has the same as "download". What Xray or the fork refuses, or the download connection cannot
// carry, is refused, and the reason never quotes a value.
func TestParseXHTTPExtraDownloadSettings(t *testing.T) {
	cases := []struct {
		name, extra, mode, wantErr string
	}{
		{name: "tls", extra: `{"downloadSettings":{"address":"dl.example.com","port":443,"network":"xhttp","security":"tls",
			"tlsSettings":{"serverName":"dl.example.com","alpn":"h2,http/1.1","fingerprint":"chrome"},
			"xhttpSettings":{"path":"/down","xPaddingBytes":"200-400"}}}`},
		{name: "reality", extra: `{"downloadSettings":{"address":"198.51.100.30","port":8443,"network":"splithttp","security":"reality",
			"realitySettings":{"serverName":"example.com","password":"` + realityKey + `","shortId":"abcd"}}}`, mode: "stream-up"},
		{name: "plain via method", extra: `{"downloadSettings":{"address":"198.51.100.30","port":80,"method":"xhttp"}}`, mode: "packet-up"},
		{name: "null", extra: `{"downloadSettings":null}`},
		{name: "stream-one", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp"}}`, mode: "stream-one",
			wantErr: "stream-one"},
		{name: "no address", extra: `{"downloadSettings":{"port":443,"network":"xhttp"}}`, wantErr: "no address"},
		{name: "no port", extra: `{"downloadSettings":{"address":"198.51.100.30","network":"xhttp"}}`, wantErr: "no port"},
		{name: "port range", extra: `{"downloadSettings":{"address":"198.51.100.30","port":70000,"network":"xhttp"}}`,
			wantErr: "no port, or one out of range"},
		{name: "not xhttp", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"ws"}}`, wantErr: "network"},
		{name: "no network", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443}}`, wantErr: "network"},
		{name: "security", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"xtls"}}`,
			wantErr: "security"},
		{name: "pin", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"tls",
			"tlsSettings":{"pinnedPeerCertSha256":"secretpin"}}}`, wantErr: "certificate"},
		{name: "ech", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"tls",
			"tlsSettings":{"echConfigList":"secretech"}}}`, wantErr: "ECH"},
		{name: "reality key", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"reality",
			"realitySettings":{"publicKey":"secretkey"}}}`, wantErr: "public key"},
		{name: "reality short id", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"reality",
			"realitySettings":{"publicKey":"` + realityKey + `","shortId":"abc"}}}`, wantErr: "shortId"},
		{name: "download host header", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp",
			"xhttpSettings":{"headers":{"Host":"secrethost"}}}}`, wantErr: "downloadSettings headers"},
		{name: "download padding off", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp",
			"xhttpSettings":{"extra":{"xPaddingBytes":"0-5"}}}}`, wantErr: "xPaddingBytes"},
		{name: "download mode", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp",
			"xhttpSettings":{"mode":"bogus"}}}`, wantErr: "mode"},
		{name: "download GET outside packet-up", extra: `{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp",
			"xhttpSettings":{"uplinkHTTPMethod":"GET"}}}`, mode: "stream-up", wantErr: "GET"},
	}
	for _, c := range cases {
		x, err := ParseXHTTPExtra(c.extra, c.mode)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("%s: err = %v, want %q", c.name, err, c.wantErr)
			}
			if err != nil && strings.Contains(err.Error(), "secret") {
				t.Errorf("%s: the error quotes a value: %v", c.name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if c.name == "null" {
			if x.DownloadSettings != nil {
				t.Errorf("null: download %+v", x.DownloadSettings)
			}
			continue
		}
		if x.DownloadSettings == nil {
			t.Errorf("%s: no download settings", c.name)
		}
	}
}

// The download connection's settings and security read as Xray reads them: xhttpSettings over
// splithttpSettings, an extra there over all but host, path and mode, password over publicKey.
func TestXHTTPDownloadSettingsAndTLS(t *testing.T) {
	x, err := ParseXHTTPExtra(`{"downloadSettings":{"address":"dl.example.com","port":443,"network":"xhttp","security":"tls",
		"tlsSettings":{"serverName":"dl.example.com","allowInsecure":true,"alpn":"h2, http/1.1","fingerprint":"firefox"},
		"splithttpSettings":{"path":"/ignored"},
		"xhttpSettings":{"host":"cdn.example.com","path":"/down","xPaddingKey":"dropped","extra":{"xPaddingBytes":"300-600","path":"/no"}}}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	s, err := x.DownloadSettings.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if s.Host != "cdn.example.com" || s.Path != "/down" || s.XPaddingKey != "" || s.XPaddingBytes != (XHTTPRange{From: 300, To: 600, Set: true}) {
		t.Errorf("settings = %+v", s)
	}
	tl := x.DownloadSettings.TLS()
	if tl.Type != "tls" || tl.SNI != "dl.example.com" || !tl.Insecure || tl.Fingerprint != "firefox" ||
		strings.Join(tl.ALPN, ",") != "h2,http/1.1" {
		t.Errorf("tls = %+v", tl)
	}
	x, err = ParseXHTTPExtra(`{"downloadSettings":{"address":"198.51.100.30","port":443,"network":"xhttp","security":"REALITY",
		"realitySettings":{"serverName":"example.com","fingerprint":"chrome","publicKey":"stale","password":"`+realityKey+`","shortId":"ab"}}}`, "")
	if err != nil {
		t.Fatal(err)
	}
	if tl := x.DownloadSettings.TLS(); tl.Type != "reality" || tl.PublicKey != realityKey || tl.ShortID != "ab" || tl.SNI != "example.com" {
		t.Errorf("reality = %+v", tl)
	}
	e := Endpoint{Transport: &Transport{Type: TransportXHTTP, Extra: `{"downloadSettings":{"address":" 198.51.100.30 ","port":443,"network":"xhttp"}}`}}
	if got := e.XHTTPDownloadAddress(); got != "198.51.100.30" {
		t.Errorf("XHTTPDownloadAddress = %q", got)
	}
	if XHTTPProblem(e.Transport) != "" {
		t.Errorf("problem: %s", XHTTPProblem(e.Transport))
	}
}
