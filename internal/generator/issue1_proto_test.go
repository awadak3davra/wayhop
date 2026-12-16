package generator

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func xhttpEndpoint() model.Endpoint {
	return model.Endpoint{ID: "x", Name: "X", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: "198.51.100.10", Port: 443, Params: map[string]any{"uuid": "11111111-1111-4111-8111-111111111111"},
		TLS: &model.TLS{Enabled: true, Type: "tls", SNI: "example.com", ALPN: []string{"h2"}},
		Transport: &model.Transport{Type: "xhttp", Path: "/x", Host: "example.com", Mode: "stream-up",
			Extra: `{"headers":{"X-A":"b"},"xPaddingBytes":"200-800","sessionIDPlacement":"header","xmux":{"maxConcurrency":"16-32","hKeepAlivePeriod":30}}`}}
}

func outboundByTag(t *testing.T, cfg map[string]any, tag string) map[string]any {
	t.Helper()
	for _, ob := range cfg["outbounds"].([]map[string]any) {
		if ob["tag"] == tag {
			return ob
		}
	}
	t.Fatalf("no outbound %q", tag)
	return nil
}

func TestCoreIsExtended(t *testing.T) {
	for v, want := range map[string]bool{
		"sing-box version 1.14.3-extended-2.7.3\n\nEnvironment: go1.25": true,
		"sing-box version 1.14.9-extended-2.7.5\n\nEnvironment: go1.25": true,
		"1.15.0-alpha.3-extended-2.8.0":                                 true,
		"sing-box version 1.14.5\n":                                     false,
		"":                                                              false,
	} {
		if got := CoreIsExtended(v); got != want {
			t.Errorf("CoreIsExtended(%q) = %v", v, got)
		}
	}
}

// On sing-box-extended the XHTTP transport is the fork's, field for field; on any other core (or an
// unknown one) the outbound goes out without a transport, since upstream refuses the type and with it
// the whole shared config.
func TestXHTTPTransportFollowsTheCore(t *testing.T) {
	p := &model.Profile{Endpoints: []model.Endpoint{xhttpEndpoint()},
		Rules: []model.Rule{{ID: "d", Default: true, Outbound: "x"}}}
	for _, v := range []string{"", "sing-box version 1.14.5\n"} {
		res, err := Generate(p, Options{MixedPort: 7890, CoreVersion: v})
		if err != nil {
			t.Fatal(err)
		}
		if tr, ok := outboundByTag(t, res.Config, "x")["transport"]; ok {
			t.Errorf("core %q: transport %v emitted", v, tr)
		}
	}
	res, err := Generate(p, Options{MixedPort: 7890, CoreVersion: "sing-box version 1.14.6-extended-2.7.4\n"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"type": "xhttp", "mode": "stream-up", "host": "example.com", "path": "/x",
		"headers": map[string]any{"X-A": "b"}, "x_padding_bytes": "200-800", "session_placement": "header",
		"xmux": map[string]any{"max_concurrency": "16-32", "h_keep_alive_period": int64(30)}}
	if got := outboundByTag(t, res.Config, "x")["transport"]; !reflect.DeepEqual(got, want) {
		t.Errorf("extended transport\n got %#v\nwant %#v", got, want)
	}
	// Without xPaddingBytes the fork refuses the transport, so Xray's default is written.
	e := xhttpEndpoint()
	e.Transport.Extra = ""
	ob, err := OutboundForCore(&e, "1.14.6-extended-2.7.4")
	if err != nil || ob["transport"].(map[string]any)["x_padding_bytes"] != "100-1000" {
		t.Errorf("default padding: %v %v", err, ob["transport"])
	}
	if ob, _ := OutboundFor(&e); ob["transport"] != nil {
		t.Errorf("core-less OutboundFor emits %v", ob["transport"])
	}
	if !XHTTPNeedsExtended(&e, "1.14.5") || XHTTPNeedsExtended(&e, "1.14.6-extended-2.7.4") {
		t.Error("XHTTPNeedsExtended")
	}
}

// Block QUIC: off leaves the config byte-identical; on, each rule to a tunnel gets a udp/443 reject in
// front of it matching the same connections, a tunnel default gets one at the end, and direct traffic
// keeps QUIC.
func TestBlockQUICRules(t *testing.T) {
	ep := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
			Server: "198.51.100.20", Port: 443, Params: map[string]any{"password": "pw"}, TLS: &model.TLS{Enabled: true, Type: "tls"}}
	}
	p := &model.Profile{Endpoints: []model.Endpoint{ep("t1")},
		Rules: []model.Rule{
			{ID: "via", DomainSuffix: []string{"example.com"}, Outbound: "t1"},
			{ID: "dir", DomainSuffix: []string{"example.org"}, Outbound: model.OutboundDirect},
			{ID: "def", Default: true, Outbound: "t1"},
		}}
	base := Options{MixedPort: 7890, TunEnabled: true}
	off, err := Generate(p, base)
	if err != nil {
		t.Fatal(err)
	}
	on := base
	on.BlockQUIC = true
	res, err := Generate(p, on)
	if err != nil {
		t.Fatal(err)
	}
	offRules := off.Config["route"].(map[string]any)["rules"].([]map[string]any)
	rules := res.Config["route"].(map[string]any)["rules"].([]map[string]any)
	if len(rules) != len(offRules)+2 {
		t.Fatalf("rules %d, want %d + 2:\n%v", len(rules), len(offRules), rules)
	}
	// The guards (sniff, the endpoint bypass to direct) lead, untouched.
	if rules[0]["action"] != "sniff" || rules[1]["outbound"] != model.OutboundDirect || rules[1]["ip_cidr"] == nil {
		t.Errorf("the guards no longer lead: %v", rules[:2])
	}
	rules = rules[1:]
	// The reject in front of the tunnel rule.
	lg := rules[1]
	sub, _ := lg["rules"].([]map[string]any)
	if lg["type"] != "logical" || lg["action"] != "reject" || len(sub) != 2 ||
		!reflect.DeepEqual(sub[0]["domain_suffix"], []string{"example.com"}) || sub[0]["outbound"] != nil ||
		sub[1]["network"] != "udp" || !reflect.DeepEqual(sub[1]["port"], []int{443}) {
		t.Errorf("tunnel-rule reject = %v", lg)
	}
	if rules[2]["outbound"] != "t1" || rules[3]["outbound"] != model.OutboundDirect {
		t.Errorf("order: %v", rules)
	}
	if last := rules[len(rules)-1]; !reflect.DeepEqual(last, QUICRejectRule()) {
		t.Errorf("tunnel default: last rule %v", last)
	}
	// A direct default gets no catch-all reject.
	p.Rules[2].Outbound = model.OutboundDirect
	res, _ = Generate(p, on)
	rules = res.Config["route"].(map[string]any)["rules"].([]map[string]any)
	if last := rules[len(rules)-1]; last["action"] == "reject" && last["type"] == nil {
		t.Errorf("direct default got a QUIC reject: %v", last)
	}
	// Checked without the TUN, whose auto_redirect needs Linux.
	p.Rules[2].Outbound = "t1"
	noTUN := on
	noTUN.TunEnabled = false
	res, _ = Generate(p, noTUN)
	runCheck(t, "WR_SINGBOX", res.Config)
}

// The all-protocols profile with Block QUIC on passes `sing-box check` (when WR_SINGBOX names a
// binary), and an XHTTP endpoint passes the fork's when WR_SINGBOX_EXTENDED names one.
func TestBlockQUICAndXHTTPCheck(t *testing.T) {
	res, err := Generate(allProtocolProfile(), Options{MixedPort: 7890, BlockQUIC: true, CacheFile: filepath.Join(t.TempDir(), "cache.db")})
	if err != nil {
		t.Fatal(err)
	}
	runCheck(t, "WR_SINGBOX", res.Config)
	p := allProtocolProfile()
	p.Endpoints = append(p.Endpoints, xhttpEndpoint())
	res, err = Generate(p, Options{MixedPort: 7890, BlockQUIC: true, CoreVersion: "1.14.6-extended-2.7.4",
		CacheFile: filepath.Join(t.TempDir(), "cache.db")})
	if err != nil {
		t.Fatal(err)
	}
	runCheck(t, "WR_SINGBOX_EXTENDED", res.Config)
}

func runCheck(t *testing.T, env string, cfg map[string]any) {
	t.Helper()
	bin := os.Getenv(env)
	if bin == "" {
		t.Logf("%s not set: generation only", env)
		return
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "c.json")
	if err := os.WriteFile(f, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bin, "check", "-c", f).CombinedOutput(); err != nil {
		t.Fatalf("%s check: %v\n%s", env, err, strings.TrimSpace(string(out)))
	}
}
