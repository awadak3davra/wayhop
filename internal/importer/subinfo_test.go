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
		{"", 443, true}, {"120", 443, true}, {"1.2.3.4.5", 443, true}, {"0.1.2", 443, true}, {"localhost", 443, true},
		{"99999999999", 443, true}, {"0x7f000001", 443, true}, {"2130706433", 443, true},
		{"3405803777", 443, false}, {"203.0.28929", 443, false}, {"0xCB007101", 443, false},
		{"203.0.113.1", 1, true}, {"203.0.113.1", 0, true},
		{"203.0.113.1", 443, false}, {"2001:db8::1", 443, false}, {"a.example.com", 8443, false},
		{"120.example.com", 443, false}, {"a.example.com", -1, false},
	} {
		if got := PlaceholderServer(c.host, c.port); got != c.want {
			t.Errorf("%q:%d = %v, want %v", c.host, c.port, got, c.want)
		}
	}
}

// A provider's dummy entry is not always on 0.0.0.0:1: the host can be no host name at all, a
// multicast or broadcast address, or a port past 65535.
func TestPlaceholderServerNotAHost(t *testing.T) {
	for _, c := range []struct {
		host string
		port int
		want bool
	}{
		{"Traffic left", 443, true}, {"n/a", 443, true}, {"-", 443, true}, {"\U0001F4C5", 443, true},
		{"a..example.com", 443, true}, {"-a.example.com", 443, true}, {"0.1.2.3", 443, true},
		{"255.255.255.255", 443, true}, {"224.0.0.1", 443, true}, {"ff02::1", 443, true},
		{"198.51.100.7", 70000, true}, {"198.51.100.7", -5, true},
		{"198.51.100.7", 1, true}, {"198.51.100.7", 0, true},
		{"198.51.100.7", 443, false}, {"a-b.example.com", 443, false}, {"a_b.example.com", 443, false},
		{"пример.example", 443, false}, {"xn--e1afmkfd.example", 443, false}, {"example.com.", 443, false},
		{"de1", 443, false},
	} {
		if got := PlaceholderServer(c.host, c.port); got != c.want {
			t.Errorf("%q:%d = %v, want %v", c.host, c.port, got, c.want)
		}
	}
}

// A status entry on a real-looking address is recognised by its name; a server whose name only ends
// with the account's state is not.
func TestInfoName(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{
		{"Traffic left: 120 GB", true}, {"\U0001F4CA Traffic: 10/100 GB", true}, {"Expires 2026-12-31", true},
		{"⏳ Expire: 2026-12-31", true}, {"Valid until 31.12.2026", true}, {"Subscription expires in 5 days", true},
		{"5 days left", true}, {"Days left: 5", true}, {"Reset in 3 days", true},
		{"Осталось: 120 ГБ", true}, {"\U0001F4C5 Истекает 31.12.2026", true}, {"Трафик: 10/100 ГБ", true},
		{"Подписка до 31.12.2026", true}, {"30 дней", true}, {"Сброс трафика через 5 дней", true},
		{"\U0001F4C5 2026-12-31", true}, {"2026-12-31 23:59", true}, {"50 GB / 100 GB", true}, {"12.5 ГБ из 100 ГБ", true},
		{"\U0001F525 Promo: invite a friend", true}, {"Our channel t.me/example", true},
		{"\U0001F1E9\U0001F1EA Germany", false}, {"DE-1 | expires 2026-12-31", false}, {"Netherlands 2", false},
		{"Traffic-optimised NL", false}, {"Expressway FI", false}, {"1", false}, {"", false}, {"Left Coast US", false},
	} {
		if got := InfoName(c.name); got != c.want {
			t.Errorf("InfoName(%q) = %v, want %v", c.name, got, c.want)
		}
	}
}

// A share-link line whose name is a status message is an info line whatever its address, and one
// whose authority no URL parser reads still is when its name says so.
func TestSubscriptionInfoLinesByName(t *testing.T) {
	lines := []string{
		"trojan://pw@198.51.100.7:443?security=tls#%E2%8F%B3%20Expires%202026-12-31",       // 1
		"trojan://pw@198.51.100.8:443?security=tls#DE-1",                                   // 2
		"vless://11111111-2222-3333-4444-555555555555@Traffic left:443#Traffic left: 5 GB", // 3
	}
	got := SubscriptionInfoLines(strings.Join(lines, "\n"))
	want := []SubInfoLine{{1, "⏳ Expires 2026-12-31"}, {3, "Traffic left: 5 GB"}}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The all-zero UUID is a panel's placeholder account: an entry carrying it is the provider talking,
// whatever its address (here a real-looking one) and name.
func TestPlaceholderCredential(t *testing.T) {
	zero := "00000000-0000-0000-0000-000000000000"
	for id, want := range map[string]bool{zero: true, " " + zero: true, "00000000-0000-4000-8000-000000000136": false,
		"": false, "0": false, "000000000000000000000000000000000000": false} {
		if got := PlaceholderCredential(id); got != want {
			t.Errorf("PlaceholderCredential(%q) = %v, want %v", id, got, want)
		}
	}
	lines := "vless://" + zero + "@127.0.0.1:1?security=none#%F0%9F%93%A2%20Burst%3A%20promo\n" +
		"vless://" + zero + "@198.51.100.7:443?security=none#Notice\n" +
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.8:443?security=none#DE\n"
	got := SubscriptionInfoLines(lines)
	if len(got) != 2 || got[0].Name != "\U0001F4E2 Burst: promo" || got[1].Name != "Notice" {
		t.Errorf("got %+v", got)
	}
}
