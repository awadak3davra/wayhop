package importer

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Documentation addresses and fake names only.
func TestSubscriptionInfoLines(t *testing.T) {
	vm := func(add, port, ps string) string {
		return "vmess://" + base64.StdEncoding.EncodeToString([]byte(
			`{"v":"2","add":"`+add+`","port":"`+port+`","id":"11111111-2222-3333-4444-555555555555","ps":"`+ps+`"}`))
	}
	ssLegacy := "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:pw@0.0.0.0:1")) + "#SS left 5 GB"
	lines := []string{
		"trojan://pw@0.0.0.0:1?security=tls#%D0%9E%D1%81%D1%82%D0%B0%D0%BB%D0%BE%D1%81%D1%8C%3A%20120%20%D0%93%D0%91", // 1
		"trojan://pw@203.0.113.1:443?security=tls#Real",                                                               // 2
		"",
		"vless://11111111-2222-3333-4444-555555555555@120:443#Expire: 2026-12-31", // 4
		vm("127.0.0.1", "443", "VMess info"),                                      // 5
		vm("a.example.com", "443", "VMess real"),                                  // 6
		ssLegacy,                                                                  // 7
		"trojan://pw@a.example.com:1#Port one",                                    // 8
		"trojan://pw@b.example.com#no port, real host",                            // 9
		"trojan://pw@0.0.0.0:1",                                                   // 10: no name, nothing to show
	}
	for _, body := range []string{strings.Join(lines, "\n"), base64.StdEncoding.EncodeToString([]byte(strings.Join(lines, "\n")))} {
		got := SubscriptionInfoLines(body)
		want := []SubInfoLine{{1, "Осталось: 120 ГБ"}, {4, "Expire: 2026-12-31"}, {5, "VMess info"}, {7, "SS left 5 GB"}, {8, "Port one"}}
		if len(got) != len(want) {
			t.Fatalf("got %+v, want %+v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
			}
		}
	}
	if got := SubscriptionInfoLines("proxies:\n  - {name: x, type: trojan, server: 0.0.0.0, port: 1, password: p}\n"); got != nil {
		t.Errorf("clash document read as share links: %+v", got)
	}
}

func TestPlaceholderServer(t *testing.T) {
	for _, c := range []struct {
		host string
		port int
		want bool
	}{
		{"0.0.0.0", 443, true}, {"::", 443, true}, {"[::1]", 443, true}, {"127.0.0.2", 443, true},
		{"", 443, true}, {"120", 443, true}, {"1.2.3", 443, true}, {"localhost", 443, true},
		{"203.0.113.1", 1, true}, {"203.0.113.1", 0, true},
		{"203.0.113.1", 443, false}, {"2001:db8::1", 443, false}, {"a.example.com", 8443, false},
		{"120.example.com", 443, false}, {"a.example.com", -1, false},
	} {
		if got := PlaceholderServer(c.host, c.port); got != c.want {
			t.Errorf("%q:%d = %v, want %v", c.host, c.port, got, c.want)
		}
	}
}
