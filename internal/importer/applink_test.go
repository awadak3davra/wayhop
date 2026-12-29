package importer

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

// A provider's page offers a button per app and seldom the address itself. Each form was refused as
// "enter the full subscription address".
func TestAppLinkGivesTheAddressInside(t *testing.T) {
	const sub = "https://sub.example/s/AbC+d%2Fe?token=1&flag=x"
	enc := strings.ReplaceAll(url.QueryEscape(sub), "+", "%20")
	b64 := base64.StdEncoding.EncodeToString([]byte(sub + "#My VPN"))
	for in, want := range map[string]string{
		"happ://add/" + sub:                                      sub,
		"HAPP://add/" + sub + "#My%20VPN":                        sub,
		"v2raytun://import/" + sub:                               sub,
		"streisand://import/" + sub + "#My":                      sub,
		"hiddify://import/" + enc:                                sub,
		"sing-box://import-remote-profile?url=" + enc + "#My":    sub,
		"clash://install-config?url=" + enc + "&name=My":         sub,
		"clash://install-config/?name=My&url=" + enc:             sub,
		"clash://install-config?url=" + sub + "&name=My":         sub,
		"v2rayng://install-config?name=My&url=" + sub:            sub,
		"sub://" + b64 + "?remarks=x":                            sub,
		"shadowrocket://add/sub://" + b64:                        sub,
		"anywhere://add-proxy?link=" + enc:                       sub,
		"  " + sub + "\n":                                        sub,
		"https://p.example/go?url=" + enc:                        "https://p.example/go?url=" + enc,
		"happ://add/trojan://pw@h.example:443#Berlin":            "trojan://pw@h.example:443#Berlin",
		"happ://routing/add/eyJhIjoxfQ==":                        "happ://routing/add/eyJhIjoxfQ==",
		"trojan://pw@h.example:443/?url=https%3A%2F%2Fa.example": "trojan://pw@h.example:443/?url=https%3A%2F%2Fa.example",
		"clash://install-config?url=":                            "clash://install-config?url=",
		"clash://install-config?url=%zz":                         "clash://install-config?url=%zz",
		"sub://%%%":                                              "sub://%%%",
		"happ://add/file:///etc/passwd":                          "file:///etc/passwd",
		"a://b/a://b/a://b/a://b/https://deep.example":           "a://b/https://deep.example",
		"": "",
		"happ://add/trojan://pw@h.example:443#My node": "trojan://pw@h.example:443#My node",
		"happ://add/two words://x":                     "happ://add/two words://x",
		"not a link":                                   "not a link",
	} {
		if got, err := AppLink(in); err != nil || got != want {
			t.Errorf("%q\n got %q, %v\nwant %q", in, got, err, want)
		}
	}
	for _, in := range []string{"happ://crypt4/AAAA", "happ://crypt/AAAA", "incy://crypt1/AAAA", "v2raytun://crypt/AAAA"} {
		if got, err := AppLink(in); !errors.Is(err, errAppOnly) || got != "" {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}

func TestParseReadsAnAppLink(t *testing.T) {
	e, err := Parse("happ://add/trojan://pw@h.example:443#Berlin")
	if err != nil || e.Name != "Berlin" || e.Server != "h.example" {
		t.Errorf("%+v %v", e, err)
	}
	// The panel offers its Subscription tab on this answer.
	for _, in := range []string{"happ://add/https://sub.example/s", "sing-box://import-remote-profile?url=https%3A%2F%2Fsub.example%2Fs#x", "happ://https%3A%2F%2Fsub.example/s"} {
		if _, err := Parse(in); err == nil || err.Error() != `unsupported scheme "https"` {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := Parse("happ://crypt4/AAAA"); !errors.Is(err, errAppOnly) {
		t.Error(err)
	}
	if _, err := Parse("happ://routing/add/eyJhIjoxfQ=="); err == nil || err.Error() != `unsupported scheme "happ"` {
		t.Error(err)
	}
}
