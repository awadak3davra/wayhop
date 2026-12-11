package importer

import (
	"net/url"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// Public issue #1, point 4: a Hysteria2 link carrying its salamander obfuscation in fm= (Xray's
// finalmask, as v2rayN and older 3x-ui write it) was refused, though sing-box has salamander. The mask
// is the link's obfs now; gecko (a packetSize) too, with its bounds.
func TestHysteria2FinalMaskSalamanderIsObfs(t *testing.T) {
	cases := []struct {
		fm, obfs   string
		min, max   int
		restFM     string
		wantErrSub string
	}{
		{fm: `{"udp":[{"type":"salamander","settings":{"password":"obfspw"}}]}`, obfs: "salamander"},
		{fm: `{"udp":[{"type":"Salamander","settings":{"password":"obfspw","packetSize":"512-1200"}}]}`, obfs: "gecko", min: 512, max: 1200},
		// The rest of the finalmask stays, without the salamander mask.
		{fm: `{"udp":[{"type":"noise"},{"type":"salamander","settings":{"password":"obfspw"}}]}`, obfs: "salamander",
			restFM: `{"udp":[{"type":"noise"}]}`},
		{fm: `{"udp":[{"type":"salamander","settings":{"password":"a"}},{"type":"salamander","settings":{"password":"b"}}]}`,
			wantErrSub: "more than one salamander"},
		{fm: `{"udp":[{"type":"salamander","settings":{}}]}`, wantErrSub: "no password"},
		{fm: `{"udp":[{"type":"salamander","settings":{"password":"p","packetSize":"0-4000"}}]}`, wantErrSub: "1-2048"},
		// A mask the server undoes and sing-box lacks is still refused.
		{fm: `{"udp":[{"type":"salamander","settings":{"password":"p"}},{"type":"xdns"}]}`, wantErrSub: "xdns"},
	}
	for _, c := range cases {
		link := "hysteria2://secret@198.51.100.13:8443/?sni=example.com&fm=" + url.QueryEscape(c.fm) + "#hy2-fm"
		e, err := Parse(link)
		if c.wantErrSub != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErrSub) {
				t.Errorf("%s: err = %v, want %q", c.fm, err, c.wantErrSub)
			}
			if err != nil && strings.Contains(err.Error(), "obfspw") {
				t.Errorf("error quotes the password: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.fm, err)
		}
		if e.Params["obfs"] != c.obfs || e.Params["obfs_password"] != "obfspw" {
			t.Errorf("%s: obfs %v/%v", c.fm, e.Params["obfs"], e.Params["obfs_password"])
		}
		if c.min > 0 && (e.Params["obfs_min_packet_size"] != c.min || e.Params["obfs_max_packet_size"] != c.max) {
			t.Errorf("%s: gecko sizes %v-%v", c.fm, e.Params["obfs_min_packet_size"], e.Params["obfs_max_packet_size"])
		}
		if got, _ := e.Params[model.ParamFinalMask].(string); got != c.restFM {
			t.Errorf("%s: fm kept as %q, want %q", c.fm, got, c.restFM)
		}
	}
}

// obfs= and fm= naming the same obfuscation is one obfuscation; naming two is refused.
func TestHysteria2ObfsAndFinalMaskAgree(t *testing.T) {
	fm := url.QueryEscape(`{"udp":[{"type":"salamander","settings":{"password":"pw"}}]}`)
	if _, err := Parse("hysteria2://s@198.51.100.13:443/?obfs=salamander&obfs-password=pw&fm=" + fm); err != nil {
		t.Errorf("same obfs both ways refused: %v", err)
	}
	if _, err := Parse("hysteria2://s@198.51.100.13:443/?obfs=salamander&obfs-password=other&fm=" + fm); err == nil {
		t.Error("different obfs passwords accepted")
	}
	e, err := Parse("hysteria2://s@198.51.100.13:443/?obfs=gecko&obfs-password=pw&minPacketSize=600&maxPacketSize=1100")
	if err != nil || e.Params["obfs_min_packet_size"] != 600 || e.Params["obfs_max_packet_size"] != 1100 {
		t.Errorf("v2rayN gecko sizes: %v %v", err, e)
	}
}

// Point 5: an XHTTP link imports into the model (it used to be refused) with its mode and extra.
func TestXHTTPLinkImports(t *testing.T) {
	extra := `{"xPaddingBytes":"200-800","xmux":{"maxConcurrency":"16-32"},"headers":{"X-A":"b"}}`
	link := "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?type=xhttp&mode=stream-one&security=reality" +
		"&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab&sni=example.com&fp=chrome&path=%2Fx&host=example.com&extra=" +
		url.QueryEscape(extra) + "#xhttp-node"
	e, err := Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	tr := e.Transport
	if !e.UsesXHTTP() || tr.Mode != "stream-one" || tr.Path != "/x" || tr.Host != "example.com" || tr.Extra != extra {
		t.Fatalf("transport = %+v", tr)
	}
	for _, bad := range []string{
		`{"downloadSettings":{"address":"example.net"}}`,
		`{"headers":{"Host":"x"}}`,
		`{"uplinkHTTPMethod":"GET"}`, // only packet-up
		`{"xPaddingBytes":"0-0x"}`,
		`not json`,
	} {
		if _, err := Parse(strings.Replace(link, url.QueryEscape(extra), url.QueryEscape(bad), 1)); err == nil {
			t.Errorf("extra %s accepted", bad)
		}
	}
	if _, err := Parse(strings.Replace(link, "mode=stream-one", "mode=bogus", 1)); err == nil {
		t.Error("unknown mode accepted")
	}
}

// The subscription parser keeps XHTTP entries now, so a refresh no longer drops them without a word.
func TestXHTTPInSubscriptionIsKept(t *testing.T) {
	sub := "vless://11111111-1111-4111-8111-111111111111@198.51.100.10:443?type=xhttp&security=tls&sni=example.com#x\n" +
		"vless://22222222-2222-4222-8222-222222222222@198.51.100.20:443?type=tcp&security=tls&sni=a.example.com#t"
	eps, errs, _ := ParseSubscriptionNotes(sub)
	if len(eps) != 2 || len(errs) != 0 {
		t.Fatalf("eps %d errs %v", len(eps), errs)
	}
}
