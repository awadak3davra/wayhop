package importer

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A Shadowsocks link whose user part carries no "method:password" pair is refused when it is read,
// in words that name what is missing; a real pair, plain or base64, and the passwordless "none"
// cipher still read.
func TestShadowsocksLinkWithoutCredentialsIsRefused(t *testing.T) {
	for _, link := range []string{
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("nonsense")) + "@203.0.113.7:8388#Bad",
		"ss://aes-256-gcm@203.0.113.7:8388#NoPw",
	} {
		if _, err := parseShadowsocks(link); err == nil || !strings.Contains(err.Error(), "missing method:password") {
			t.Errorf("%s: err %v", link, err)
		}
	}
	for _, link := range []string{
		"ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pw")) + "@203.0.113.7:8388#Ok",
		"ss://chacha20-ietf-poly1305:pw@203.0.113.7:8388#Plain",
		"ss://none:@203.0.113.7:8388#None",
	} {
		if _, err := parseShadowsocks(link); err != nil {
			t.Errorf("%s: %v", link, err)
		}
	}
}
