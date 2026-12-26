package importer

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func wgTestKey(c string) string { return strings.Repeat(c, 43) + "=" }

func awgTestConf(server, key, extra string) string {
	return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.8.0.2/32\n" + extra +
		"[Peer]\nPublicKey = " + wgTestKey("B") + "\nEndpoint = " + server + "\nAllowedIPs = 0.0.0.0/0\n"
}

// parsedAs is a file as the daemon reads it, and as the profile keeps it (after a JSON round trip).
func parsedAs(t *testing.T, text string) model.Endpoint {
	t.Helper()
	eps, _, _, err := ParseFile(text)
	if err != nil || len(eps) != 1 {
		t.Fatalf("ParseFile: %d connections, %v", len(eps), err)
	}
	return eps[0]
}

func storedAs(t *testing.T, e model.Endpoint) model.Endpoint {
	t.Helper()
	e.Import = ""
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Endpoint
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The table of the update: what the file decides and what stays the operator's.
func TestUpdateFromTakesTheFileAndKeepsTheRest(t *testing.T) {
	have := storedAs(t, parsedAs(t, awgTestConf("192.0.2.10:51820", wgTestKey("A"), "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 20\nHeaderProtectionKey = old\n")))
	have.ID, have.Name, have.Enabled = "home", "My tunnel", false
	have.Health = &model.Health{URL: "https://example.com/generate_204", Interval: 90}
	have.Carrier = &model.Carrier{Paths: []string{"other"}}
	have.AWGUserspace = true
	have.PersistentKeepalive = 25
	before := storedAs(t, have)

	file := parsedAs(t, awgTestConf("198.51.100.7:443", wgTestKey("C"), "Jc = 5\nJmin = 40\nJmax = 70\nS1 = 33\n"))
	got, err := UpdateFrom(have, file)
	if err != nil {
		t.Fatal(err)
	}
	if got.Server != "198.51.100.7" || got.Port != 443 || got.Params["private_key"] != wgTestKey("C") ||
		got.Params["jc"] != 5 || got.Params["s1"] != 33 {
		t.Errorf("the file's server, key and options were not taken: %s:%d %v", got.Server, got.Port, got.Params)
	}
	if _, ok := got.Params["header_protection_key"]; ok {
		t.Error("a protocol option the new file no longer has stayed: the server would refuse the tunnel")
	}
	if got.PersistentKeepalive != 0 {
		t.Error("the keepalive differs from what importing the link again does (Reimport)")
	}
	if got.ID != "home" || got.Name != "My tunnel" || got.Enabled || got.Health != have.Health ||
		got.Carrier != have.Carrier || !got.AWGUserspace || got.Import != "" {
		t.Errorf("the operator's own part changed: %+v", got)
	}
	if !reflect.DeepEqual(storedAs(t, have), before) {
		t.Error("UpdateFrom wrote into the stored connection's maps")
	}
}

// A share link cannot express the peer list a .conf brought, and the core dials that list first.
func TestUpdateFromLeavesNoOldAddressBehind(t *testing.T) {
	have := storedAs(t, parsedAs(t, awgTestConf("192.0.2.10:51820", wgTestKey("A"), "")))
	have.ID, have.Name = "home", "Home"
	link := parsedAs(t, "wireguard://"+strings.Repeat("C", 43)+"%3D@198.51.100.7:51820?publickey="+strings.Repeat("D", 43)+"%3D&address=10.9.0.2%2F32#New")
	got, err := UpdateFrom(have, link)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), "192.0.2.10") {
		t.Errorf("the old server is still in the connection: %s", raw)
	}

	realm := model.Endpoint{ID: "r", Name: "R", Engine: model.EngineSingBox, Protocol: model.ProtoHysteria2, Enabled: true,
		Params: map[string]any{"password": "one", "realm": "realm://token@192.0.2.10/home", "up_mbps": 50}}
	got, err = UpdateFrom(realm, parsedAs(t, "hysteria2://two@198.51.100.7:443?sni=example.com#H"))
	if err != nil {
		t.Fatal(err)
	}
	if got.UsesRealm() || got.Server != "198.51.100.7" || got.Params["up_mbps"] != 50 {
		t.Errorf("the old realm is still what is dialled, or the bandwidth was lost: %+v", got)
	}
}

func TestUpdateFromAnotherProtocol(t *testing.T) {
	vless := storedAs(t, parsedAs(t, "vless://11111111-1111-4111-8111-111111111111@192.0.2.10:443?security=tls&sni=example.com&type=ws&path=%2Fold#V"))
	vless.ID, vless.Name = "exit", "Exit"
	vless.Multiplex = &model.Multiplex{Enabled: true}
	vless.TLS.PinPubKeySHA256 = []string{"typed-pin"}
	got, err := UpdateFrom(vless, parsedAs(t, "trojan://secret@198.51.100.7:8443?sni=example.net#T"))
	if err != nil {
		t.Fatalf("one core proxy to another: %v", err)
	}
	if got.ID != "exit" || got.Name != "Exit" || got.Protocol != model.ProtoTrojan || got.Params["uuid"] != nil ||
		got.Transport != nil || got.Multiplex != nil || got.TLS.SNI != "example.net" {
		t.Errorf("the old protocol's settings stayed: %+v", got)
	}
	if len(got.TLS.PinPubKeySHA256) != 1 {
		t.Error("a pin the operator added was dropped without a word")
	}
	if kept := KeptFromOld(got, model.Endpoint{}); len(kept) == 0 || kept[0] != KeptPin {
		t.Errorf("the kept pin is not named: %v", kept)
	}

	wg := parsedAs(t, awgTestConf("192.0.2.10:51820", wgTestKey("A"), ""))
	awg := parsedAs(t, awgTestConf("198.51.100.7:443", wgTestKey("C"), "Jc = 5\nJmin = 40\nJmax = 70\n"))
	if got, err := UpdateFrom(wg, awg); err != nil || got.Engine != model.EngineAmneziaWG {
		t.Errorf("WireGuard to AmneziaWG: %v %s", err, got.Engine)
	}
	external := awg
	external.Engine = model.EngineExternal
	for name, c := range map[string][2]model.Endpoint{
		"AmneziaWG to WireGuard": {awg, wg}, "VLESS to AmneziaWG": {vless, awg}, "AmneziaWG to VLESS": {awg, vless},
		"the router's own": {external, awg}, "OpenVPN to VLESS": {{Engine: model.EngineSingBox, Protocol: model.ProtoOpenVPN}, vless},
	} {
		if got, err := UpdateFrom(c[0], c[1]); err == nil || !SameEndpoint(got, c[0]) {
			t.Errorf("%s was taken (%v)", name, err)
		}
	}
}

func TestKeptFromOldNamesTheOldServersKeys(t *testing.T) {
	ssh := storedAs(t, parsedAs(t, "ssh://root:one@192.0.2.10:22#S"))
	ssh.Params["host_key"] = []any{"ssh-ed25519 " + strings.Repeat("A", 40)}
	file := parsedAs(t, "ssh://root:two@198.51.100.7:22#S")
	got, err := UpdateFrom(ssh, file)
	if err != nil {
		t.Fatal(err)
	}
	if got.Params["password"] != "two" || !reflect.DeepEqual(KeptFromOld(got, file), []string{KeptHostKey}) {
		t.Errorf("kept = %v, password %v", KeptFromOld(got, file), got.Params["password"])
	}

	pinned := storedAs(t, parsedAs(t, "trojan://one@192.0.2.10:443?sni=example.com#P"))
	pinned.TLS.PinCertSHA256 = []string{"typed-pin"}
	file = parsedAs(t, "trojan://two@198.51.100.7:443?sni=example.com#P")
	if got, err = UpdateFrom(pinned, file); err != nil || !reflect.DeepEqual(KeptFromOld(got, file), []string{KeptPin}) {
		t.Errorf("a certificate pin typed in the form: kept = %v, %v", KeptFromOld(got, file), err)
	}
	if fresh := parsedAs(t, awgTestConf("192.0.2.10:51820", wgTestKey("A"), "")); len(KeptFromOld(fresh, fresh)) != 0 {
		t.Error("a file is said to keep what it brought itself")
	}
}

func TestParseFile(t *testing.T) {
	eps, errs, _, err := ParseFile("trojan://a@192.0.2.1:443#One\nnot a link\ntrojan://b@192.0.2.2:443#Two\n")
	if err != nil || len(eps) != 2 || len(errs) != 1 {
		t.Errorf("a list of links: %d connections, %v, %v", len(eps), errs, err)
	}
	const secret = "Zm9yLXRlc3Q"
	if _, _, _, err := ParseFile("[Interface]\nPrivateKey = " + secret + "\n"); err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("a .conf with no server: %v", err)
	}
	if _, _, _, err := ParseFile("\xff\xfe\x00binary"); err == nil {
		t.Error("a file that is no configuration was read as one")
	}
}

// A name made here says the old address, so it moves with it; one the user or the link gave stays.
func TestUpdateFromMovesOnlyTheNameMadeFromTheAddress(t *testing.T) {
	old, file := awgTestConf("192.0.2.10:51820", wgTestKey("A"), ""), parsedAs(t, awgTestConf("198.51.100.7:443", wgTestKey("C"), ""))
	have := storedAs(t, parsedAs(t, old))
	if got, err := UpdateFrom(have, file); err != nil || got.Name != "WireGuard 198.51.100.7" {
		t.Errorf("name %q, %v", got.Name, err)
	}
	have.Name = "Home 192.0.2.10"
	if got, err := UpdateFrom(have, file); err != nil || got.Name != "Home 192.0.2.10" {
		t.Errorf("a name the user gave became %q, %v", got.Name, err)
	}
}

// A file of several links none of which can be used says why, not that it holds several.
func TestParseFileNamesTheReasonOfItsLinks(t *testing.T) {
	_, _, _, err := ParseFile("masque://a.example.com:443\nmasque://b.example.com:443\n")
	if err == nil || !strings.Contains(err.Error(), errMASQUE.Error()) {
		t.Errorf("got %v", err)
	}
}
