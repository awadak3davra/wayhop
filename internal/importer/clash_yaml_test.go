package importer

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
)

// The same two servers as different writers of YAML put them down. The first is what the others are held to.
var clashSpellings = []struct{ name, text string }{
	{"one line each", `proxies:
  - {name: "🇳🇱 Bob's one, #1", type: trojan, server: a.example, port: 443, password: "p: \"x\" and a long tail", sni: b.example, alpn: [h2, http/1.1], network: ws, ws-opts: {path: /w, headers: {Host: c.example}}}
  - {name: two, type: ss, server: 192.0.2.7, port: 8388, cipher: aes-128-gcm, password: "123456"}
rules:
  - MATCH,DIRECT
`},
	{"PyYAML and go-yaml v2: flush left, broken at 80 columns", `mixed-port: 7890
proxies:
- name: '🇳🇱 Bob''s one,
    #1'
  type: trojan
  server: a.example
  port: 443
  password: 'p: "x" and a
    long tail'
  sni: b.example
  alpn:
  - h2
  - http/1.1
  network: ws
  ws-opts:
    path: /w
    headers:
      Host: c.example
- name: two
  type: ss
  server: 192.0.2.7
  port: 8388
  cipher: aes-128-gcm
  password: '123456'
proxy-groups:
- name: g
  type: select
  proxies:
  - two
`},
	{"PyYAML, letters as escapes", `"proxies":
- name: "\U0001F1F3\U0001F1F1 Bob's one, \
    #1"
  type: trojan
  server: a.example
  port: 443
  password: "p: \"x\" and a\
    \ long tail"
  sni: b.example
  alpn: [h2, http/1.1]
  network: ws
  ws-opts:
    headers: {Host: c.example}
    path: /w
- {cipher: aes-128-gcm, name: two, password: '123456',
  port: 8388, server: 192.0.2.7, type: ss}
`},
	{"an indent of 4, a list first", `proxies:
    -   alpn:
            - h2
            - http/1.1
        name: "🇳🇱 Bob's one, #1"
        network: ws
        password: 'p: "x" and a long tail' # the password
        port: 443
        server: a.example
        sni: b.example
        type: trojan
        ws-opts:
            headers:
                Host: c.example
            path: /w

    # the second
    -
        name: two
        type: ss
        server: 192.0.2.7
        port: 8388
        cipher: aes-128-gcm
        password: "123456"
`},
	{"PHP's json_encode", `proxies:
  - {"name":"\ud83c\uddf3\ud83c\uddf1 Bob's one, #1","type":"trojan","server":"a.example","port":443,"password":"p: \"x\" and a long tail","sni":"b.example","alpn":["h2","http\/1.1"],"network":"ws","ws-opts":{"path":"\/w","headers":{"Host":"c.example"}}}
  - {"name":"two","type":"ss","server":"192.0.2.7","port":8388,"cipher":"aes-128-gcm","password":"123456","plugin":null}
`},
	{"a JSON list over many lines", `proxies: [
  {
    "name": "🇳🇱 Bob's one, #1", "type": "trojan",
    "server": "a.example", "port": 443, # the port
    "password": "p: \"x\" and a long tail", "sni": "b.example",
    "alpn": ["h2",
      "http/1.1"], "network": "ws",
    "ws-opts": {"path": "/w", "headers": {"Host": "c.example"}}
  },
  {"name": "two", "type": "ss", "server": "192.0.2.7", "port": 8388, "cipher": "aes-128-gcm", "password": "123456"}
]
`},
	{"subconverter: a tag on a password of digits", `proxies:
  - {name: "🇳🇱 Bob's one, #1", type: trojan, server: a.example, port: 443, password: "p: \"x\" and a long tail", sni: b.example, alpn: [h2, http/1.1], network: ws, ws-opts: {path: /w, headers: {Host: c.example}}}
  - {name: two, type: ss, server: 192.0.2.7, port: 8388, cipher: aes-128-gcm, password: !<str> 123456}
`},
}

func TestClashReadsEverySpelling(t *testing.T) {
	read := func(text string) string {
		eps, errs := ParseClash(text)
		b, _ := json.MarshalIndent(eps, "", " ")
		return fmt.Sprintf("%s\n%q", b, errs)
	}
	want := read(clashSpellings[0].text)
	for _, part := range []string{`"🇳🇱 Bob's one, #1"`, `p: \"x\" and a long tail`, `"http/1.1"`, `"c.example"`, `"123456"`, "\n[]"} {
		if !strings.Contains(want, part) {
			t.Fatalf("the first spelling reads without %s:\n%s", part, want)
		}
	}
	for _, s := range clashSpellings[1:] {
		for how, text := range map[string]string{"": s.text, ", lines ended the Windows way": strings.ReplaceAll(s.text, "\n", "\r\n")} {
			if got := read(text); got != want {
				t.Errorf("%s%s: read\n%s\nwant\n%s", s.name, how, got, want)
			}
			if !looksLikeClash(text) {
				t.Errorf("%s%s: not taken for a Clash config", s.name, how)
			}
		}
	}
}

func TestClashValuesThatAreNotText(t *testing.T) {
	one := func(fields string) string {
		return "proxies:\n- name: a\n  type: trojan\n  server: a.example\n  port: 443\n" + fields
	}
	for _, c := range []struct{ name, text, password, sni, err string }{
		{"none", one("  password: pw\n  sni: null\n"), "pw", "a.example", ""},
		{"none, one line", "proxies:\n- {name: a, type: trojan, server: a.example, port: 443, password: pw, sni: ~}\n", "pw", "a.example", ""},
		{"the word in quotes", one("  password: 'null'\n  sni: s.example\n"), "null", "s.example", ""},
		{"tagged", one("  password: !!str null\n"), "null", "a.example", ""},
		{"an anchor on a value", one("  password: &pw secret\n"), "secret", "a.example", ""},
		{"an alias", one("  password: *pw\n"), "", "", "alias"},
		{"a merge", one("  password: pw\n  <<: *base\n"), "", "", "alias"},
		{"an alias, one line", "proxies:\n- {name: a, type: trojan, server: a.example, port: 443, password: *pw}\n", "", "", "alias"},
		{"stars that are no alias", one("  password: '*pw'\n"), "*pw", "a.example", ""},
		{"a comment after a quote inside a word", one("  password: p'w # mine\n"), "p'w", "a.example", ""},
		{"an empty line inside a value", one("  password: 'a\n\n    b'\n"), "a\nb", "a.example", ""},
		{"a plain value over three lines", one("  password: one\n    two # and\n    three\n  sni: s.example\n"), "one two three", "s.example", ""},
		{"a comment under a plain value", one("  password: one\n    # two\n    three\n"), "one", "a.example", ""},
		{"a dash that goes on with the value", one("  password: one\n    - two\n"), "one - two", "a.example", ""},
		{"a field further in than the one before", one("  password: pw\n     sni: s.example\n"), "pw", "s.example", ""},
		{"a line of its own", one("  password: pw\n  junk\n  sni: s.example\n"), "pw", "s.example", ""},
		// The rest of an entry is read whatever one of its values lacks.
		{"a quote that never closes", one("  password: \"pw\n  sni: s.example\n"), "\"pw", "s.example", ""},
		{"an alias in a list", one("  password: pw\n  alpn:\n  - *id001\n"), "", "", "alias"},
	} {
		eps, errs := ParseClash(c.text)
		if c.err != "" {
			if len(eps) != 0 || len(errs) != 1 || !strings.Contains(errs[0], c.err) || strings.Contains(errs[0], "pw") {
				t.Errorf("%s: %d read, errors %q", c.name, len(eps), errs)
			}
			continue
		}
		if len(eps) != 1 || len(errs) != 0 || eps[0].Params["password"] != c.password || eps[0].TLS.SNI != c.sni {
			t.Errorf("%s: %+v, errors %q", c.name, eps, errs)
		}
	}
}

// One entry that never closes its quote is told of alone, in either style of writing.
func TestClashBadEntryDoesNotTakeTheNext(t *testing.T) {
	good := "- {name: b, type: ss, server: 192.0.2.7, port: 8388, cipher: aes-128-gcm, password: x}\n"
	for _, bad := range []string{"- {name: \"a, type: ss,\n   server: 192.0.2.6}\n", "- name: \"a\n  type: ss\n", "- {name: a, type: [ss\n"} {
		eps, errs := ParseClash("proxies:\n" + bad + good)
		if len(eps) != 1 || eps[0].Name != "b" || len(errs) != 1 {
			t.Errorf("%q: %+v, errors %q", bad, eps, errs)
		}
	}
}

// A long comment after an entry is not a part of it.
func TestClashCommentIsNotTheEntry(t *testing.T) {
	text := "proxies:\n- name: a\n" + strings.Repeat("# note\n", maxEntrySize/4) + "  type: ss\n  server: 192.0.2.7\n  port: 1\n  cipher: aes-128-gcm\n  password: x\n" + strings.Repeat("\n", 2*maxEntrySize)
	if eps, errs := ParseClash(text); len(eps) != 1 || len(errs) != 0 {
		t.Errorf("%d read, errors %q", len(eps), errs)
	}
}

// What a hostile subscription can make the reader do again and again stays a matter of its length.
func TestClashReadingCostIsBounded(t *testing.T) {
	const size = 2 << 20
	fill := func(head, line string) string { return head + strings.Repeat(line, size/len(line)) }
	for name, text := range map[string]string{
		"quotes that never close":   fill("proxies:\n- name: a\n", "  a: \"b\n"),
		"brackets that never close": fill("proxies:\n- name: a\n", "  a: [b\n"),
		"one long plain value":      fill("proxies:\n- name: a\n", "    b\n"),
		"entries of plain lines":    fill("proxies:\n", "- a: b\n"+strings.Repeat("      c\n", 8000)),
		"entries of open brackets":  fill("proxies:\n", "- a: b\n"+strings.Repeat("  c: [d\n", 8000)),
		"an open inline list":       fill("proxies: [\n", "{a: \"b\n"),
		"anchors":                   fill("proxies:\n- a: ", "&a "),
		"empty lines":               fill("proxies:\n- a: b\n", "\n"),
		"open flow entries":         fill("proxies:\n", "- {a: b,\n"),
	} {
		start := time.Now()
		ParseClash(text)
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("%s: %v for 2 MiB", name, d)
		}
	}
}

func TestHysteria2WithOnlyARangeOfPorts(t *testing.T) {
	const box = `{"outbounds":[{"type":"hysteria2","tag":"h","server":"a.example","server_ports":["2000:3000","4000:4000"],"password":"x","tls":{"enabled":true}}]}`
	for name, text := range map[string]string{
		"sing-box": box,
		"Clash":    "proxies:\n- {name: h, type: hysteria2, server: a.example, ports: \"2000-3000,4000\", password: x}\n",
	} {
		eps, errs := ParseSubscription(text)
		if len(eps) != 1 || len(errs) != 0 {
			t.Errorf("%s: %d read, errors %q", name, len(eps), errs)
			continue
		}
		if e := eps[0]; e.Protocol != model.ProtoHysteria2 || e.Port != 2000 || e.Params["hop_ports"] != "2000-3000,4000" {
			t.Errorf("%s: port %d, ports %v", name, e.Port, e.Params["hop_ports"])
		}
	}
	// A port named beside the range stays.
	eps, _ := ParseClash("proxies:\n- {name: h, type: hy2, server: a.example, port: 443, ports: 2000-3000, password: x}\n")
	if len(eps) != 1 || eps[0].Port != 443 {
		t.Errorf("with a port of its own: %+v", eps)
	}
}

func TestClashReservedInQuotes(t *testing.T) {
	eps, errs := ParseClash("proxies:\n- {name: w, type: wireguard, server: a.example, port: 51820, ip: 10.44.0.2, private-key: " +
		strings.Repeat("A", 43) + "=, public-key: " + strings.Repeat("B", 42) + "A=, reserved: ['1', \"2\", 3]}\n")
	if len(eps) != 1 || len(errs) != 0 {
		t.Fatalf("%+v, errors %q", eps, errs)
	}
	if r, _ := eps[0].Params["reserved"].([]int); !slices.Equal(r, []int{1, 2, 3}) {
		t.Errorf("reserved %v", eps[0].Params["reserved"])
	}
}
