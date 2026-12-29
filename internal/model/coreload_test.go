package model

import (
	"strings"
	"testing"
)

// Each was asked of sing-box 1.13.13 and 1.14.3: refused is what they end with FATAL over.
func TestSSPluginOpts(t *testing.T) {
	for _, tc := range []struct{ plugin, opts, want, refused string }{
		{"obfs-local", "obfs=http;obfs-host=a.example", "obfs=http;obfs-host=a.example", ""},
		{"obfs-local", "obfs=http;", "obfs=http", ""},
		{"obfs-local", ";obfs=tls;;obfs-host=a.example", "obfs=tls;obfs-host=a.example", ""},
		{"obfs-local", "", "", ""},
		{"obfs-local", `a\=b=c\;d;obfs=http`, `a\=b=c\;d;obfs=http`, ""},
		{"obfs-local", "obfs=http;=x", "", "no name"},
		{"obfs-local", `obfs=http\`, "", "backslash"},
		{"obfs-local", "obfs=HTTP", "", "not http or tls"},
		{"obfs-local", "obfs", "", "not http or tls"},
		{"v2ray-plugin", "mode=websocket;tls;host=a.example;path=/a%2Fb;mux=0", "mode=websocket;tls;host=a.example;path=/a%2Fb;mux=0", ""},
		{"v2ray-plugin", "tls", "tls", ""},
		{"kcptun", "=x", "=x", ""},
		{"v2ray-plugin", "mode=quic;tls", "mode=quic;tls", ""},
		{"v2ray-plugin", "mode=quic", "", "needs tls"},
		{"v2ray-plugin", "mode=", "", "not websocket or quic"},
		{"v2ray-plugin", "mux=1.5", "", "not a number"},
		{"v2ray-plugin", "path=/50%", "", "not a valid one"},
		{"v2ray-plugin", "tls;certRaw=AAAA", "", "not a certificate"},
	} {
		got, err := SSPluginOpts(tc.plugin, tc.opts)
		if got != tc.want || (err == nil) != (tc.refused == "") || err != nil && !strings.Contains(err.Error(), tc.refused) {
			t.Errorf("%s %q: %q, %v; want %q, %q", tc.plugin, tc.opts, got, err, tc.want, tc.refused)
		}
	}
}

func TestATransportTheCoreHasNot(t *testing.T) {
	for name, tc := range map[string]struct {
		proto Protocol
		typ   string
		tls   bool
		bad   bool
	}{
		"websocket":               {ProtoVLESS, "ws", false, false},
		"xhttp in any case":       {ProtoVLESS, "XHTTP", true, false},
		"quic with TLS":           {ProtoTrojan, "quic", true, false},
		"quic without it":         {ProtoVMess, "quic", false, true},
		"a fork's":                {ProtoVLESS, "kcp", true, true},
		"the core knows no case":  {ProtoVLESS, "WS", true, true},
		"none is written for it":  {ProtoShadowsocks, "kcp", false, false},
		"a transport without one": {ProtoVLESS, "", false, false},
	} {
		e := &Endpoint{ID: "a", Protocol: tc.proto, Server: "a.example", Port: 443, Transport: &Transport{Type: tc.typ},
			Params: map[string]any{"uuid": "11111111-2222-4333-8444-555555555555", "password": "x", "method": "aes-128-gcm"}}
		if tc.tls {
			e.TLS = &TLS{Enabled: true, Type: "tls"}
		}
		if got := EndpointParamProblem(e); (got != "") != tc.bad || tc.bad && !strings.HasPrefix(got, "sing-box cannot run the transport ") {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestCanonicalizeNames(t *testing.T) {
	tls := &TLS{SNI: "Кино.рф"}
	e := Endpoint{Server: "Пример.рф", TLS: tls}
	if e.CanonicalizeNames(); e.Server != "xn--e1afmkfd.xn--p1ai" || e.TLS.SNI != "xn--h1adke.xn--p1ai" {
		t.Errorf("stored %q, %q", e.Server, e.TLS.SNI)
	}
	if tls.SNI != "Кино.рф" {
		t.Error("the caller's own TLS settings changed")
	}
	e = Endpoint{Server: "VPN.Example.com", TLS: &TLS{SNI: "WWW.Example.com"}} // both are taken as written
	if e.CanonicalizeNames(); e.Server != "VPN.Example.com" || e.TLS.SNI != "WWW.Example.com" {
		t.Errorf("an ordinary name changed: %q, %q", e.Server, e.TLS.SNI)
	}
}

// net.ParseCIDR takes "/08"; sing-box does not, and then refuses every rule of the config with it.
func TestAPrefixIsReadAsTheCoreReadsIt(t *testing.T) {
	if BadManualEntry([]string{"10.0.0.0/8", "10.0.0.0/08"}) != "10.0.0.0/08" || firstInvalidCIDR([]string{"10.0.0.0/8", "10.0.0.0/08"}) != "10.0.0.0/08" {
		t.Error("10.0.0.0/08 passed")
	}
}

// Vowel signs of Hindi and Thai are no letters, and the names are ordinary ones. A label's length counts
// in the xn-- form, which is what DNS carries.
func TestANameIsJudgedByItsDNSForm(t *testing.T) {
	if bad := BadManualEntry([]string{"उदाहरण.example", "ตัวอย่าง.example", "пример.рф"}); bad != "" {
		t.Errorf("%q was refused", bad)
	}
	long := strings.Repeat("ы", 63) + ".example"
	if BadManualEntry([]string{long}) != long {
		t.Error("a label of 63 Cyrillic letters is longer than DNS takes, and passed")
	}
}
