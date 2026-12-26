package importer

import (
	"strings"
	"testing"
)

// A MASQUE connection is named as one in every format it arrives in, and nothing of its login or key is
// repeated. The links are the form v2rayNG reads and 3x-ui 3.13.0 writes.
func TestMASQUEIsNamedNotUnsupported(t *testing.T) {
	const login = "dXNlckBleGFtcGxlLmNvbTpzZWNyZXQ"
	server := "masque://vpn.example.com:443?type=masque&security=tls&alpn=h3&sni=vpn.example.com&path=%2Fip&headers=%7B%22Authorization%22%3A%22Basic+" + login + "%22%7D#mail@example.com"
	for name, raw := range map[string]string{
		"link":       server,
		"upper case": strings.Replace(server, "masque://", "MASQUE://", 1),
		"IPv6":       "masque://[2001:db8::1]:443?alpn=h2",
		"clash":      "proxies:\n  - {name: a, type: masque, server: vpn.example.com, port: 443}\n",
		"surge":      "a = masque, vpn.example.com, 443",
	} {
		_, err := Parse(raw)
		if err == nil || !strings.Contains(err.Error(), errMASQUE.Error()) || strings.Contains(err.Error(), login) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The key is base64 and may hold a slash.
	if _, err := Parse("masque://TUhj/QWdF+x=@198.51.100.7:443?alpn=h3#w"); err != errMASQUEWARP {
		t.Errorf("WARP key: %v", err)
	}
	eps, errs := ParseSubscription(server + "\ntrojan://pw@203.0.113.9:443#ok\n")
	if len(eps) != 1 || len(errs) != 1 || errs[0] != "line 1 (masque): "+errMASQUE.Error() {
		t.Errorf("subscription: %d connections, %v", len(eps), errs)
	}
	for _, doc := range []string{
		`{"outbounds":[{"type":"masque","tag":"m","server":"vpn.example.com","server_port":443}]}`,
		`{"endpoints":[{"type":"masque-client","tag":"m"}]}`,
	} {
		if _, errs := ParseSubscription(doc); len(errs) != 1 || !strings.Contains(errs[0], errMASQUE.Error()) {
			t.Errorf("%s: %v", doc, errs)
		}
	}
}
