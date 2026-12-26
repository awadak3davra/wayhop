package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/store"
)

// Documentation addresses and generated values only: subfieldsKey is 32 equal bytes.
func subfieldsKey(b byte) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Repeat(string(rune(b)), 32)))
}

func subfieldsParam(k string) func(model.Endpoint) string {
	return func(e model.Endpoint) string {
		b, _ := json.Marshal(e.Params[k])
		return string(b)
	}
}

func subfieldsTLS(f func(*model.TLS) any) func(model.Endpoint) string {
	return func(e model.Endpoint) string {
		if e.TLS == nil {
			return "no tls"
		}
		return fmt.Sprint(f(e.TLS))
	}
}

func subfieldsTransport(f func(*model.Transport) any) func(model.Endpoint) string {
	return func(e model.Endpoint) string {
		if e.Transport == nil {
			return "tcp"
		}
		return fmt.Sprint(f(e.Transport))
	}
}

// subfieldsCase is one thing a provider changes about a server that keeps its address and account.
type subfieldsCase struct {
	name          string
	before, after string // the subscription's one entry
	get           func(model.Endpoint) string
	// ram: told only by what the previous refresh listed (importer.EntryDigest), so a change made while
	// the daemon was restarted is not seen. The rest is importer.ContentKey or importer.AgreedKey.
	ram bool
}

func subfieldsCases() []subfieldsCase {
	esc := url.QueryEscape
	const (
		uuid    = "00000000-0000-4000-8000-000000000001"
		vlessAt = "vless://" + uuid + "@203.0.113.10:443?type=tcp&security=tls&sni=a.example.com"
		ssAt    = "ss://YWVzLTI1Ni1nY206cHc@203.0.113.10:8388"
		hyAt    = "hysteria2://pw@203.0.113.10:443?sni=a.example.com"
		// ECHConfigLists for example.com and example.net, as in importer/ech_test.go.
		ech1 = "AEb+DQBCAAAgACDv1FlTLOHACGPvieDrkqLa8zJ86loXc/u6LLmehtFpUQAMAAEAAQABAAIAAQADAAtleGFtcGxlLmNvbQAA"
	)
	raw, _ := base64.StdEncoding.DecodeString(ech1)
	raw[20] ^= 0x55 // another key in the same config
	ech2 := base64.StdEncoding.EncodeToString(raw)
	reality := func(key byte, sid string) string {
		pbk := strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(subfieldsKey(key)), "=")
		return "vless://" + uuid + "@203.0.113.10:443?type=tcp&security=reality&sni=a.example.com&fp=chrome&pbk=" + pbk + "&sid=" + sid
	}
	wg := func(q string) string {
		return "wireguard://" + esc(subfieldsKey('a')) + "@203.0.113.10:51820?publickey=" + esc(subfieldsKey('b')) + "&address=" + esc("10.77.0.2/32") + q
	}
	const awgH = "&s1=20&s2=30&h1=1111&h2=2222&h3=3333&h4=4444"
	awg := func(q string) string { return wg("&jc=4&jmin=40&jmax=70" + q) }
	clash := func(fields string) string { return "proxies:\n  - {name: A, server: 203.0.113.10, " + fields + "}\n" }
	sing := func(fields string) string {
		return `{"outbounds":[{"tag":"A","server":"203.0.113.10",` + fields + `}]}`
	}
	pcs1, pcs2 := strings.Repeat("a", 64), strings.Repeat("b", 64)
	sni := subfieldsTLS(func(t *model.TLS) any { return t.SNI })
	insecure := subfieldsTLS(func(t *model.TLS) any { return t.Insecure })
	pins := subfieldsTLS(func(t *model.TLS) any { return t.PinCertSHA256 })
	path := subfieldsTransport(func(t *model.Transport) any { return t.Path })
	host := subfieldsTransport(func(t *model.Transport) any { return t.Host })
	p := subfieldsParam
	return []subfieldsCase{
		{name: "vless uuid", before: vlessAt, after: strings.Replace(vlessAt, "0001@", "0002@", 1), get: p("uuid")},
		{name: "vless flow added", before: vlessAt, after: vlessAt + "&flow=xtls-rprx-vision", get: p("flow")},
		{name: "vless flow dropped", before: vlessAt + "&flow=xtls-rprx-vision", after: vlessAt, get: p("flow")},
		{name: "vless packet encoding", before: vlessAt, after: vlessAt + "&packetEncoding=xudp", get: p("packet_encoding"), ram: true},
		{name: "vless sni", before: vlessAt, after: strings.Replace(vlessAt, "sni=a.", "sni=b.", 1), get: sni},
		{name: "vless alpn", before: vlessAt + "&alpn=h2", after: vlessAt + "&alpn=http%2F1.1", get: subfieldsTLS(func(t *model.TLS) any { return t.ALPN })},
		{name: "vless allowInsecure", before: vlessAt, after: vlessAt + "&allowInsecure=1", get: insecure, ram: true},
		{name: "vless fingerprint", before: vlessAt + "&fp=chrome", after: vlessAt + "&fp=firefox", get: subfieldsTLS(func(t *model.TLS) any { return t.Fingerprint }), ram: true},
		{name: "vless certificate pin", before: vlessAt + "&pcs=" + pcs1, after: vlessAt + "&pcs=" + pcs2, get: pins, ram: true},
		{name: "vless ech config", before: vlessAt + "&ech=" + esc(ech1), after: vlessAt + "&ech=" + esc(ech2), get: subfieldsTLS(func(t *model.TLS) any {
			if t.ECH == nil {
				return ""
			}
			return t.ECH.Config
		}), ram: true},
		{name: "vless reality key", before: reality('c', "ab12"), after: reality('d', "ab12"), get: subfieldsTLS(func(t *model.TLS) any { return t.PublicKey })},
		{name: "vless reality short id", before: reality('c', "ab12"), after: reality('c', "cd34"), get: subfieldsTLS(func(t *model.TLS) any { return t.ShortID })},
		{name: "vless ws path", before: strings.Replace(vlessAt, "type=tcp", "type=ws&path=%2Fa", 1), after: strings.Replace(vlessAt, "type=tcp", "type=ws&path=%2Fb", 1), get: path},
		{name: "vmess ws host", before: clash("port: 443, type: vmess, uuid: " + uuid + ", alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /a, headers: {Host: a.example.com}}"),
			after: clash("port: 443, type: vmess, uuid: " + uuid + ", alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {path: /a, headers: {Host: b.example.com}}"), get: host},
		{name: "vmess alter id", before: clash("port: 443, type: vmess, uuid: " + uuid + ", alterId: 0, cipher: auto"),
			after: clash("port: 443, type: vmess, uuid: " + uuid + ", alterId: 4, cipher: auto"), get: p("alter_id"), ram: true},
		{name: "vless grpc service", before: strings.Replace(vlessAt, "type=tcp", "type=grpc&serviceName=a", 1), after: strings.Replace(vlessAt, "type=tcp", "type=grpc&serviceName=b", 1),
			get: subfieldsTransport(func(t *model.Transport) any { return t.ServiceName })},
		{name: "trojan password", before: "trojan://pw1@203.0.113.10:443?sni=a.example.com", after: "trojan://pw2@203.0.113.10:443?sni=a.example.com", get: p("password")},
		{name: "anytls password", before: "anytls://pw1@203.0.113.10:443?sni=a.example.com", after: "anytls://pw2@203.0.113.10:443?sni=a.example.com", get: p("password")},
		{name: "ss plugin added", before: ssAt, after: ssAt + "?plugin=" + esc("obfs-local;obfs=http;obfs-host=a.example.com"), get: p("plugin")},
		{name: "ss plugin options", before: ssAt + "?plugin=" + esc("obfs-local;obfs=http;obfs-host=a.example.com"),
			after: ssAt + "?plugin=" + esc("obfs-local;obfs=tls;obfs-host=a.example.com"), get: p("plugin_opts")},
		{name: "hysteria2 obfs password", before: hyAt + "&obfs=salamander&obfs-password=one", after: hyAt + "&obfs=salamander&obfs-password=two", get: p("obfs_password")},
		{name: "hysteria2 hop ports", before: hyAt + "&mport=20000-20100", after: hyAt + "&mport=30000-30100", get: p("hop_ports")},
		{name: "hysteria2 pin", before: hyAt + "&pinSHA256=" + pcs1, after: hyAt + "&pinSHA256=" + pcs2, get: pins, ram: true},
		{name: "hysteria2 insecure", before: hyAt, after: hyAt + "&insecure=1", get: insecure, ram: true},
		{name: "tuic password", before: "tuic://" + uuid + ":one@203.0.113.10:443?sni=a.example.com", after: "tuic://" + uuid + ":two@203.0.113.10:443?sni=a.example.com", get: p("password")},
		{name: "tuic udp relay mode", before: "tuic://" + uuid + ":one@203.0.113.10:443?sni=a.example.com&udp_relay_mode=native",
			after: "tuic://" + uuid + ":one@203.0.113.10:443?sni=a.example.com&udp_relay_mode=quic", get: p("udp_relay_mode"), ram: true},
		{name: "snell psk", before: clash("port: 443, type: snell, psk: one, version: 4"), after: clash("port: 443, type: snell, psk: two, version: 4"), get: p("psk")},
		{name: "snell obfs", before: clash("port: 443, type: snell, psk: one, version: 4"), after: clash("port: 443, type: snell, psk: one, version: 4, obfs-opts: {mode: http, host: a.example.com}"), get: p("obfs_mode"), ram: true},
		{name: "wireguard preshared key", before: wg("&presharedkey=" + esc(subfieldsKey('e'))), after: wg("&presharedkey=" + esc(subfieldsKey('f'))), get: p("pre_shared_key")},
		{name: "wireguard preshared key added", before: wg(""), after: wg("&presharedkey=" + esc(subfieldsKey('f'))), get: p("pre_shared_key")},
		{name: "wireguard address", before: wg(""), after: strings.Replace(wg(""), "10.77.0.2", "10.77.0.3", 1), get: p("local_address")},
		{name: "wireguard reserved", before: wg("&reserved=1,2,3"), after: wg("&reserved=4,5,6"), get: p("reserved")},
		{name: "wireguard mtu", before: wg("&mtu=1420"), after: wg("&mtu=1280"), get: p("mtu"), ram: true},
		{name: "amneziawg S1", before: awg(awgH), after: awg(strings.Replace(awgH, "s1=20", "s1=21", 1)), get: p("s1")},
		{name: "amneziawg H1", before: awg(awgH), after: awg(strings.Replace(awgH, "h1=1111", "h1=5555", 1)), get: p("h1")},
		{name: "amneziawg header protection", before: awg(awgH), after: awg(awgH + "&headerprotectionkey=" + esc(subfieldsKey('h'))), get: p("header_protection_key")},
		{name: "amneziawg Jc", before: awg(awgH), after: strings.Replace(awg(awgH), "jc=4", "jc=8", 1), get: p("jc"), ram: true},
		{name: "amneziawg I1", before: awg(awgH), after: awg(awgH + "&i1=" + esc("<b 0x01>")), get: p("i1"), ram: true},
		{name: "http password", before: sing(`"type":"http","server_port":443,"username":"u","password":"one"`),
			after: sing(`"type":"http","server_port":443,"username":"u","password":"two"`), get: p("password")},
	}
}

// Every setting of a server its provider can change is taken into the stored connection, which keeps
// its id, its name and its place in the operator's group. Read as "unchanged", the connection stays on
// a value the server no longer answers, while the refresh reports success.
func TestSubRefresh_TakesWhatTheProviderChanged(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		for _, c := range subfieldsCases() {
			name := c.name
			if restarted {
				name += ", after a restart"
				if c.ram {
					continue
				}
			}
			t.Run(name, func(t *testing.T) {
				s, prov := subprune_setup(t, true)
				if strings.HasPrefix(c.name, "snell") {
					subfieldsSnell(s)
				}
				prov.raw(c.before)
				if n, _ := subprune_refresh(t, s); n != 1 {
					_, why := s.subStatus.skippedSnapshot()
					t.Fatalf("the first refresh added %d, want 1 (%s)", n, why)
				}
				e := s.store.Profile().Endpoints[0]
				e.Name = "Mine"
				if err := s.store.UpsertEndpoint(e); err != nil {
					t.Fatal(err)
				}
				if err := s.store.UpsertGroup(model.Group{ID: "g", Name: "G", Type: model.GroupURLTest, Members: []string{e.ID}}); err != nil {
					t.Fatal(err)
				}
				if _, res := subprune_refresh(t, s); res.Unchanged != 1 || res.Updated != 0 {
					t.Fatalf("the same answer again: %+v, want unchanged", res)
				}
				if restarted {
					s.subStatus.forget()
				}
				want := c.get(subfieldsParse(t, c.after))
				if had := c.get(e); had == want {
					t.Fatalf("the case changes nothing: %s", had)
				}
				prov.raw(c.after)
				_, res := subprune_refresh(t, s)
				p := s.store.Profile()
				if len(p.Endpoints) != 1 {
					t.Fatalf("%d connections, want the one it was (%+v)", len(p.Endpoints), res)
				}
				got := p.Endpoints[0]
				if v := c.get(got); v != want {
					t.Errorf("stored %s, want the provider's %s (%+v)", v, want, res)
				}
				if got.ID != e.ID || got.Name != "Mine" || got.Enabled != e.Enabled || got.Origin != e.Origin {
					t.Errorf("identity changed: %s %q enabled %v origin %q", got.ID, got.Name, got.Enabled, got.Origin)
				}
				if m := p.Groups[0].Members; len(m) != 1 || m[0] != e.ID {
					t.Errorf("the group now holds %v", m)
				}
				if res.Updated != 1 || res.Unchanged != 1 {
					t.Errorf("result %+v, want one updated", res)
				}
				if _, res := subprune_refresh(t, s); res.Updated != 0 || len(s.store.Profile().Endpoints) != 1 {
					t.Errorf("the same answer once more: %+v, want nothing new", res)
				}
			})
		}
	}
}

// subfieldsSnell is a router whose core carries Snell.
func subfieldsSnell(s *Server) {
	s.caps.mu.Lock()
	defer s.caps.mu.Unlock()
	s.caps.set = platform.CapabilitySet{ProbedAt: time.Now(), Items: map[string]platform.Capability{}}
	for _, id := range []string{platform.CapEngineSingbox, platform.CapProtocolPrefix + "snell"} {
		s.caps.set.Items[id] = platform.Capability{ID: id, State: platform.CapSupported}
	}
}

// An edit of such a setting makes the connection the operator's: a refresh leaves the edit alone and
// adds no second copy. One the operator may choose freely (allowInsecure) stays theirs as long as the
// provider's entry stays what it was, and the connection stays the subscription's.
func TestSubRefresh_KeepsTheOperatorsOwnSettings(t *testing.T) {
	const link = "vless://00000000-0000-4000-8000-000000000001@203.0.113.10:443?type=tcp&security=tls&sni=a.example.com&allowInsecure=1"
	for _, c := range []struct {
		name   string
		edit   func(*model.Endpoint)
		owned  bool // the edit makes it the operator's
		stored func(model.Endpoint) bool
	}{
		{"flow", func(e *model.Endpoint) {
			e.Params = map[string]any{"uuid": e.Params["uuid"], "flow": "xtls-rprx-vision"}
		}, true, func(e model.Endpoint) bool { return e.Params["flow"] == "xtls-rprx-vision" }},
		{"insecure", func(e *model.Endpoint) { tls := *e.TLS; tls.Insecure = false; e.TLS = &tls }, false,
			func(e model.Endpoint) bool { return !e.TLS.Insecure }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, prov := subprune_setup(t, true)
			prov.raw(link)
			subprune_refresh(t, s)
			e := s.store.Profile().Endpoints[0]
			rev := store.At(model.EndpointRev(e))
			c.edit(&e)
			if code, out := s.saveEndpoint(context.Background(), e, nil, rev); code != http.StatusOK {
				t.Fatalf("save: %d %v", code, out)
			}
			for i, restart := range []bool{false, false, true} {
				if restart {
					s.subStatus.forget()
				}
				_, res := subprune_refresh(t, s)
				eps := s.store.Profile().Endpoints
				if len(eps) != 1 || !c.stored(eps[0]) || res.Updated != 0 {
					t.Fatalf("refresh %d: %d connections, %+v, result %+v: the edit was lost or copied", i+1, len(eps), eps[0], res)
				}
				if owned := eps[0].Origin == ""; owned != c.owned {
					t.Fatalf("refresh %d: origin %q, want the operator's own = %v", i+1, eps[0].Origin, c.owned)
				}
			}
		})
	}
}

// Pasting the link again updates its connection in place, also when what changed is such a setting.
func TestBulkEndpoints_ANewObfsPasswordUpdatesInPlace(t *testing.T) {
	s, _ := sharehandlers_server(t)
	for i, pass := range []string{"one", "two"} {
		e := subfieldsParse(t, "hysteria2://pw@203.0.113.10:443?sni=a.example.com&obfs=salamander&obfs-password="+pass)
		body, _ := json.Marshal(map[string]any{"endpoints": []model.Endpoint{e}})
		if w := profilehandlers_post(s.handleBulkEndpoints, string(body)); w.Code != http.StatusOK {
			t.Fatalf("import: %d %s", w.Code, w.Body.String())
		}
		eps := s.store.Profile().Endpoints
		if len(eps) != 1 || eps[0].Params["obfs_password"] != pass {
			t.Fatalf("import %d: %d connections, the first with %v", i+1, len(eps), eps[0].Params)
		}
	}
}

func subfieldsParse(t *testing.T, body string) model.Endpoint {
	t.Helper()
	eps, errs := importer.ParseSubscription(body)
	if len(eps) != 1 || len(errs) != 0 {
		t.Fatalf("%d entries, errors %v", len(eps), errs)
	}
	return eps[0]
}
