package importer

import (
	"strings"
	"testing"
)

// The numeric IPv4 forms inet_aton reads (one number, short dotted, hex, octal) are the address they
// name; anything past its ranges is not one.
func TestNumericIPv4(t *testing.T) {
	for host, want := range map[string]string{
		"3405803777":    "203.0.113.1",
		"203.0.28929":   "203.0.113.1",
		"203.28929":     "203.0.113.1",
		"0xCB007101":    "203.0.113.1",
		"0xcb.0.0x71.1": "203.0.113.1",
		"0313.0.0161.1": "203.0.113.1",
		"198.3367943":   "198.51.100.7",
		"120":           "0.0.0.120",
		"0":             "0.0.0.0",
	} {
		ip, ok := NumericIPv4(host)
		if !ok || ip.String() != want {
			t.Errorf("NumericIPv4(%q) = %v, %v; want %s", host, ip, ok, want)
		}
	}
	for _, host := range []string{"", "203.0.113.1", "1.2.3.4.5", "256.1", "4294967296", "198.16777216",
		"1.2.65536", "08", "0x", "1..2", "-1", "+1", "1.2.3.", "example.com", "0x1g", "::1"} {
		if ip, ok := NumericIPv4(host); ok {
			t.Errorf("NumericIPv4(%q) = %v, want refused", host, ip)
		}
	}
}

// Issue #1: a provider listed servers as one number, which other clients connect to and sing-box
// does not read. Every import path writes the dotted address, keeps a real SNI and writes an SNI
// that only repeated the number as the address; a number that is no usable address is still refused.
func TestImportWritesNumericServerDotted(t *testing.T) {
	e, err := Parse("trojan://secret@3405803777:7443?type=tcp&security=tls&sni=example.com&fp=qq&alpn=h2,http/1.1#Node-1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if e.Server != "203.0.113.1" || e.TLS == nil || e.TLS.SNI != "example.com" {
		t.Errorf("server %q sni %+v, want 203.0.113.1 with sni example.com", e.Server, e.TLS)
	}
	e, err = Parse("trojan://secret@0xCB007101:443#bare")
	if err != nil {
		t.Fatalf("Parse without sni: %v", err)
	}
	if e.Server != "203.0.113.1" || e.TLS == nil || e.TLS.SNI != "203.0.113.1" {
		t.Errorf("server %q sni %+v, want 203.0.113.1 for both", e.Server, e.TLS)
	}
	if _, err := Parse("trojan://secret@120:443?sni=example.com#Node"); err == nil ||
		!strings.Contains(err.Error(), "server 120 (0.0.0.120) is not an address a connection can be made to") {
		t.Errorf("server 120 imported or refused for another reason: %v", err)
	}

	if _, err := Parse("trojan://secret@0x7f.1:443?sni=example.com#Node"); err == nil ||
		!strings.Contains(err.Error(), "not an address a connection can be made to") {
		t.Errorf("server 0x7f.1 (127.0.0.1) imported or refused for another reason: %v", err)
	}

	ceps, cerrs := ParseClash("proxies:\n  - {name: n, type: trojan, server: \"203.0.28929\", port: 443, password: p, sni: example.com}\n")
	if len(ceps) != 1 || len(cerrs) != 0 || ceps[0].Server != "203.0.113.1" {
		t.Errorf("Clash: %+v %v, want server 203.0.113.1", ceps, cerrs)
	}
	seps, serrs := ParseSingbox(`{"outbounds":[{"type":"trojan","tag":"n","server":"3405803777","server_port":443,"password":"p"}]}`)
	if len(seps) != 1 || len(serrs) != 0 || seps[0].Server != "203.0.113.1" {
		t.Errorf("sing-box: %+v %v, want server 203.0.113.1", seps, serrs)
	}

	sub := strings.Join([]string{
		"trojan://secret@3405803777:7443?security=tls&sni=example.com#Node-1",
		"trojan://secret@120:7443?security=tls&sni=example.com#Expire: 2026-12-31",
	}, "\n")
	if got := SubscriptionInfoLines(sub); len(got) != 1 || got[0].Line != 2 {
		t.Errorf("info lines %+v, want only line 2", got)
	}
	eps, errs := ParseSubscription(sub)
	if len(eps) != 1 || eps[0].Server != "203.0.113.1" || len(errs) != 1 {
		t.Errorf("subscription: %d endpoints %v, errors %v; want the numeric server dotted and line 2 refused", len(eps), eps, errs)
	}
}

// Issue #1 (0.6.3 report): an entry named like a server whose host is "120" was shown as one of the
// provider's info messages. It still is no address a connection can be made to (0.0.0.120 to
// inet_aton, a name DNS does not have to Go), so it is refused, but as a line not imported with that
// reason. A message on the same host, 0.0.0.0 itself, port 1 and the placeholder account stay info.
func TestMisreadNumericServerIsReportedNotInfo(t *testing.T) {
	sub := strings.Join([]string{
		"trojan://secret@120:7443?type=tcp&security=tls&sni=example.com&fp=qq&alpn=h2,http/1.1#Node-1",
		"trojan://secret@120:7443?security=tls&sni=example.com#Expire: 2026-12-31",
		"trojan://secret@0:443?security=tls&sni=example.com#Node-2",
		"trojan://secret@120:1?security=tls&sni=example.com#Node-3",
		"vless://00000000-0000-0000-0000-000000000000@120:443?security=tls&sni=example.com#Node-4",
		"trojan://secret@0x7b:443?security=tls&sni=example.com#Node-5",
	}, "\n")
	got := SubscriptionInfoLines(sub)
	lines := map[int]bool{}
	for _, l := range got {
		lines[l.Line] = true
	}
	if len(got) != 4 || lines[1] || lines[6] || !lines[2] || !lines[3] || !lines[4] || !lines[5] {
		t.Errorf("info lines %+v, want lines 2-5 (a message, 0.0.0.0, port 1, the zero account), not 1 or 6", got)
	}
	_, errs := ParseSubscription(sub)
	var line1, line6 string
	for _, e := range errs {
		switch {
		case strings.HasPrefix(e, "line 1 ("):
			line1 = e
		case strings.HasPrefix(e, "line 6 ("):
			line6 = e
		}
	}
	if !strings.Contains(line1, "server 120 (0.0.0.120) is not an address a connection can be made to") {
		t.Errorf("line 1 error %q, want the reason naming 0.0.0.120 (all errors %v)", line1, errs)
	}
	if !strings.Contains(line6, "(0.0.0.123) is not an address") {
		t.Errorf("line 6 error %q, want the reason naming 0.0.0.123", line6)
	}
	for _, e := range errs {
		if strings.Contains(e, "secret") {
			t.Errorf("an error carries the password: %q", e)
		}
	}
}

// A server in Cyrillic is looked up, and named in the TLS hello, in its xn-- form.
func TestImportWritesANonLatinServerAsDNSCarriesIt(t *testing.T) {
	for _, link := range []string{"trojan://secret@Пример.рф:443?security=tls&sni=Кино.рф#n", "trojan://secret@%D0%9F%D1%80%D0%B8%D0%BC%D0%B5%D1%80.%D1%80%D1%84:443?security=tls&sni=%D0%9A%D0%B8%D0%BD%D0%BE.%D1%80%D1%84#n"} {
		e, err := Parse(link)
		if err != nil {
			t.Errorf("%s: %v", link, err)
			continue
		}
		if e.Server != "xn--e1afmkfd.xn--p1ai" || e.TLS == nil || e.TLS.SNI != "xn--h1adke.xn--p1ai" {
			t.Errorf("%s: server %q, TLS %+v", link, e.Server, e.TLS)
		}
	}
}
