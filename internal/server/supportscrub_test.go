package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/logring"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/version"
)

// scrubFixture is a profile and settings with a secret in every place that holds one.
func scrubFixture() (config.Config, model.Profile) {
	c := *config.Default()
	c.Clash.Secret = "clash-word-77"
	c.Subscription.URL = "https://sub.provider.example/s/tok3nInPath99?user=qwertyuiop12"
	c.Subscription.HWID = "0011aabbccdd"
	c.Watchdog.NotifyURL = "https://ntfy.example/my-private-topic"
	c.Telegram.Token = "123456789:" + strings.Repeat("Ab3_", 9)
	c.Telegram.Chats = []config.TelegramChat{{ID: -100200300400, Name: "Max", Role: "owner"}}
	c.PanelTLS = &config.PanelTLS{ACME: &config.PanelACME{Provider: config.PanelACMEDuckDNS, Domain: "ourhouse.duckdns.example", Token: "dns-tok-55"}}
	c.CoreOverride = `{"outbounds":{"prepend":[{"type":"socks","password":"override-pw"}]}}`
	p := model.Profile{
		Endpoints: []model.Endpoint{{
			ID: "vless-203-0-113-9-443", Name: "Amsterdam 203.0.113.9", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
			Server: "203.0.113.9", Port: 443, TLS: &model.TLS{SNI: "front.example"},
			Params: map[string]any{"uuid": "short-uuid", "password": "hunter2", "headers": map[string]any{"X-Any": "header-word"},
				"peers": []any{map[string]any{"pre_shared_key": "peer-psk-1"}}, "flow": "xtls-rprx-vision"},
		}, {
			ID: "ssh-home", Name: "home", Engine: model.EngineSingBox, Protocol: model.ProtoSSH, Server: "198.51.100.44", Port: 22,
			Params: map[string]any{"user": "root", "password": "stan"},
		}, {
			ID: "vless-a-node-with-a-long-name-number-12-443", Name: "Node 12", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "192.0.2.12", Port: 443,
		}, {
			ID: "trojan-the-server-of-a-friend-example-51820", Name: "Friend", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan, Server: "the-server.of-a-friend.example", Port: 51820,
		}},
		Groups: []model.Group{{ID: "subscription-group-of-75-servers-2026", Name: "Subscription", Members: []string{"ssh-home"}}},
	}
	return c, p
}

func TestSupportScrub(t *testing.T) {
	x := newSupportScrub(scrubFixture())
	key := strings.Repeat("Qz7+", 10) + "abc="
	for in, want := range map[string]string{
		// What the settings and the connections hold, as it is.
		"clash said clash-word-77":                             "clash said [secret]",
		"uuid short-uuid, hunter2, header-word and peer-psk-1": "uuid [secret], [secret], [secret] and [secret]",
		"flow xtls-rprx-vision as root":                        "flow xtls-rprx-vision as root",
		"a standard answer from Kazakhstan, not stan":          "a standard answer from Kazakhstan, not [secret]",
		"override-pw; dns-tok-55; 0011aabbccdd":                "[secret]; [secret]; [secret]",
		"told Max (100200300400), Maximum 5":                   "told [telegram] ([telegram]), Maximum 5",
		"ourhouse has no record":                               "[panel name] has no record",
		"path tok3nInPath99 user%3Dqwertyuiop12":               "path [secret] user%3D[secret]",
		// Links: the host at most, and nothing at all where the link is the connection.
		`Get "https://me:pw@files.example/a/b?token=1": EOF`: `Get "https://site1/…": EOF`,
		"https://raw.githubusercontent.com/x/y/list.txt":     "https://raw.githubusercontent.com/…",
		"https://github.com/ and tls://abc123.files.example": "https://github.com and tls://site2",
		"import vless://id@203.0.113.9:443#Name failed":      "import vless://… failed",
		// By shape alone.
		"bot 987654321:" + strings.Repeat("Zy9-", 9):                                  "bot [key]",
		"id 1b4e28ba-2fa1-11d2-883f-0016d3cca427.":                                    "id [uuid].",
		"key " + key + " and " + strings.TrimSuffix(key, "=") + "1":                   "key [key] and [key]",
		"mail somebody@post.example now":                                              "mail [email] now",
		"DHCPACK aa:bb:cc:dd:ee:ff, AA:BB:CC:DD:EE:FF, aa-bb-cc-dd-ee-f0":             "DHCPACK mac1, mac1, mac2",
		"to www.shop.example:443, api.shop.example, пример.рф, xn--80a.xn--p1ai":      "to site3:443, site4, site5, site6",
		"again WWW.shop.example.":                                                     "again site3.",
		"www.front.example and front.example":                                         "site7 and server2",
		"dial 203.0.113.9:443 from 192.0.2.77:5000":                                   "dial server1:443 from ip1:5000",
		"[2001:db8::7]:443 2001:db8::7: refused":                                      "[ip2]:443 ip2: refused",
		"[2001:db8:1:2:3:4:5:6]:53, fe80::1%br-lan":                                   "[ip3]:53, ip4%br-lan",
		"cut 2001:db8:aa:":                                                            "cut ip5:",
		"gone vless-192-0-2-77-443, trojan-old-example-8443, trojan-old-example-8443": "gone vless-ip1-443, trojan-gone1-8443, trojan-gone1-8443",
		"group subscription-group-of-75-servers-2026: vless-a-node-with-a-long-name-number-12-443 -> trojan-the-server-of-a-friend-example-51820": "group subscription-group-of-75-servers-2026: vless-a-node-with-a-long-name-number-12-443 -> trojan-server4-51820",
		"now vless-203-0-113-9-443 and ssh-home": "now vless-server1-443 and ssh-home",
		// And what a reader of the log needs stays.
		"2026/12/28 20:01:02 took 12:34:56, 1.5s":                          "2026/12/28 20:01:02 took 12:34:56, 1.5s",
		"192.168.77.20:51000 10.44.0.2 172.16.0.9 127.0.0.1 [::1] 0.0.0.0": "192.168.77.20:51000 10.44.0.2 172.16.0.9 127.0.0.1 [::1] 0.0.0.0",
		"8.8.8.8 198.18.0.7 fd00::5 255.255.255.255":                       "8.8.8.8 198.18.0.7 fd00::5 255.255.255.255",
		"sing-box 1.15.0-alpha.12, wayhop 0.6.7 linux.arm64":               "sing-box 1.15.0-alpha.12, wayhop 0.6.7 linux.arm64",
		"/etc/wayhop/singbox.json.good, dnsmasq.conf, server.go:33":        "/etc/wayhop/singbox.json.good, dnsmasq.conf, server.go:33",
		"\tnet/http.serverHandler(0x1)\n\tmain.main()":                     "\tnet/http.serverHandler(0x1)\n\tmain.main()",
		"converged to the committed configuration ed3e4cc7a7ab":            "converged to the committed configuration ed3e4cc7a7ab",
	} {
		// The table is walked in any order and an alias goes by who came first: compare without numbers
		// where the kind is what matters, and check the same value twice in one text above.
		if got := x.text(in); noNumbers(got) != noNumbers(want) {
			t.Errorf("%q\n became %q\n   want %q", in, got, want)
		}
	}
	// Files named by a domain, and a name in front of brackets inside a sentence.
	for _, in := range []string{"/var/lib/acme/cam.house.example/cert.pem", "cam.house.example.pem", "/etc/wayhop/house.sh", "/lib/house.sh/x", "resolved cam.house.example(1)", "workspace.so"} {
		if got := x.text(in); strings.Contains(got, "house") || strings.Contains(got, "workspace") {
			t.Errorf("%q became %q", in, got)
		}
	}
	if got := x.text("/lib/netifd/proto/amneziawg.sh absent, exec: \"/usr/lib/libmnl.so\""); strings.Contains(got, "site") {
		t.Errorf("a file of the firmware became %q", got)
	}
	a, b := x.text("one.pair.example two.pair.example"), x.text("two.pair.example one.pair.example")
	if p, q := strings.Fields(a), strings.Fields(b); p[0] != q[1] || p[1] != q[0] || p[0] == p[1] {
		t.Errorf("one name has two aliases, or two names one: %q, %q", a, b)
	}
}

func noNumbers(s string) string {
	for _, kind := range []string{"site", "ip", "mac", "server", "gone"} {
		for i := len(s) - 1; i >= 0; i-- {
			if strings.HasPrefix(s[i:], kind) {
				end := i + len(kind)
				for end < len(s) && s[end] >= '0' && s[end] <= '9' {
					end++
				}
				if end > i+len(kind) {
					s = s[:i+len(kind)] + "#" + s[end:]
				}
			}
		}
	}
	return s
}

// The scrub covers a field nobody told it about, and does not write into what the report borrows.
func TestSupportScrubWalksEverything(t *testing.T) {
	x := newSupportScrub(scrubFixture())
	shared := []string{"cam.house.example"}
	v := struct {
		New   string
		Deep  struct{ List []struct{ In string } }
		Names []string
		Plain string `scrub:"-"`
	}{New: "cam.house.example", Names: shared, Plain: "a.constant"}
	v.Deep.List = []struct{ In string }{{"cam.house.example"}}
	x.all(&v)
	if v.New != "site1" || v.Deep.List[0].In != "site1" || v.Names[0] != "site1" || v.Plain != "a.constant" {
		t.Errorf("scrubbed to %+v", v)
	}
	if shared[0] != "cam.house.example" {
		t.Error("the scrub wrote into the caller's own list")
	}
}

// Every field of the report has a kind the scrub knows (it panics at another), and only what is this
// build's own or the firmware's number goes out as it is.
func TestSupportReportKinds(t *testing.T) {
	var skipped []string
	var fill func(v reflect.Value, name string)
	fill = func(v reflect.Value, name string) {
		switch v.Kind() {
		case reflect.Struct:
			for i := range v.NumField() {
				f := v.Type().Field(i)
				if f.Tag.Get("scrub") == "-" {
					skipped = append(skipped, name+f.Name)
					continue
				}
				fill(v.Field(i), name+f.Name+".")
			}
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0), name)
		case reflect.String:
			v.SetString("cam.house.example")
		}
	}
	var b supportBundle
	fill(reflect.ValueOf(&b).Elem(), "")
	newSupportScrub(scrubFixture()).all(&b)
	js, err := json.Marshal(b)
	if err != nil || strings.Contains(string(js), "house") || !strings.Contains(string(js), "site1") {
		t.Errorf("%v\n%s", err, js)
	}
	if got, want := strings.Join(skipped, " "), "Made Version Commit Date Dirty OS Arch Router.Release Router.Target Router.Packages "+
		"Core.Version Review.AppliedAt Review.Findings.Code Capabilities.ID"; got != want {
		t.Errorf("not scrubbed: %s\nwant: %s", got, want)
	}
}

// The whole report of a router whose log, checks and settings are full of what must not leave it.
func TestSupportReportOfABusyRouter(t *testing.T) {
	s, _ := backup_newServer(t)
	c, p := scrubFixture()
	*s.cfg = c
	for _, e := range p.Endpoints {
		e.Enabled = false
		if err := s.store.UpsertEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	l := log.New(logring.Entries(logring.Daemon), "", 0)
	l.Print("first line of trouble")
	for range supportLogLines - 2 {
		l.Print("GET /api/state 200 (1s)")
	}
	l.Print("dial tcp 203.0.113.9:443 for cam.house.example, key " + strings.Repeat("Qz7+", 10) + "abc=, " + strings.Repeat("ж", supportLineLen))
	s.keepCapabilities(platform.CapabilitySet{ProbedAt: time.Now(), Items: map[string]platform.Capability{
		"protocol.snell":  {ID: "protocol.snell", State: platform.CapAvailableAfterInstall, Evidence: "sing-box 1.12.17\nTags: many"},
		"engine.sing-box": {ID: "engine.sing-box", State: platform.CapSupported},
	}})
	b := s.buildSupportBundle(context.Background(), []healthRow{
		{ID: "a", Label: "A", Status: "pass", Summary: "cam.house.example works"},
		{ID: "b", Label: "B", Status: "na"},
		{ID: "c", Label: "Resolver", Status: "warn", Summary: "cam.house.example does not answer", Detail: "asked 192.0.2.77", Fix: "ask hunter2"},
	})
	js, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"203.0", "203-0", "198.51", "house", "Qz7", "hunter2", "192.0.2", "clash-word", "provider", "short-uuid", "stan\"", "tok3n"} {
		if strings.Contains(string(js), leak) {
			t.Errorf("the report holds %q", leak)
		}
	}
	if b.ChecksRun != 2 || len(b.Checks) != 1 || b.Checks[0].Summary != "Resolver: site1 does not answer" || b.Checks[0].Fix != "ask [secret]" {
		t.Errorf("checks: %d %+v", b.ChecksRun, b.Checks)
	}
	if n := len(b.Log.WayHop); n != supportLogLines || b.Log.WayHop[0] != "first line of trouble" {
		t.Errorf("%d lines from %q", n, b.Log.WayHop[0])
	}
	last := b.Log.WayHop[len(b.Log.WayHop)-1]
	if !strings.HasPrefix(last, "dial tcp server1:443 for site1, key [key], жж") || !strings.HasSuffix(last, "ж…") || len(last) > supportLineLen+len("…") {
		t.Errorf("the last line: %q", last)
	}
	if b.Router.Platform == "" || b.Review.Verdict == "" || len(b.Capabilities) != 1 || b.Capabilities[0].Evidence != "sing-box 1.12.17" || b.Version != version.Version || b.Made == "" {
		t.Errorf("a helper cannot tell what the router is: %+v %+v, %d capabilities", b.Router, b.Review, len(b.Capabilities))
	}
}

func TestSupportCoreLines(t *testing.T) {
	var in []string
	in = append(in, "+0300 2026-12-28 20:00:00 ERROR [1 5ms] connection: refused")
	for range 50 {
		in = append(in, "+0300 2026-12-28 20:00:01 INFO [2 0ms] inbound/tun: connection to somewhere")
	}
	out := coreLines(append(in, "decode config: unknown field"))
	if len(out) != supportCoreTail+1 || !strings.Contains(out[0], "ERROR") || out[len(out)-1] != "decode config: unknown field" {
		t.Errorf("%d lines: %q … %q", len(out), out[0], out[len(out)-1])
	}
	if got := coreLines(nil); len(got) != 0 {
		t.Errorf("no log gave %q", got)
	}
}

// What the panel's button gets: the rows of the checks are in the file, the person can read it, and nothing keeps a copy.
func TestSupportBundleAnswer(t *testing.T) {
	s, _ := backup_newServer(t)
	was := supportRows
	supportRows = func(*Server, context.Context) []healthRow {
		return []healthRow{{ID: "x", Label: "Lists", Status: "fail", Summary: "a < b & cam.house.example is silent"}}
	}
	defer func() { supportRows = was }()
	w := httptest.NewRecorder()
	s.handleSupportBundle(w, httptest.NewRequest(http.MethodGet, "/api/support-bundle", nil))
	var b supportBundle
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || w.Code != http.StatusOK {
		t.Fatalf("%d, %v", w.Code, err)
	}
	if h := w.Header(); h.Get("Content-Type") != "application/json" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("sent as %v", h)
	}
	if len(b.Checks) != 1 || b.ChecksRun != 1 {
		t.Fatalf("checks %+v of %d", b.Checks, b.ChecksRun)
	}
	if text := w.Body.String(); !strings.Contains(text, "a < b & site1 is silent") || !strings.Contains(text, "\n  \"made\": ") {
		t.Errorf("not for a person to read: %.300s", text)
	}
}
