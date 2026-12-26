package ndmrci

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStartFailure(t *testing.T) {
	for out, want := range map[string]string{
		// Public issue #1, 14.12, KN-3812: from a shell, even right after a reboot.
		"[C] Dec 15 00:23:22 ndm: ndmc: system failed [0xcffd0063].\nndmc: initialization failure.\n": "0xcffd0063",
		"ndm: ndmc: system failed [0xCFFD0062].\nndm: Cli::Main: failed to initialize.\n":             "0xcffd0062",
		"ndmc: initialization failure.\n": "",
	} {
		if code, ok := StartFailure(out); !ok || code != want {
			t.Errorf("StartFailure(%q) = %q, %v; want %q, true", out, code, ok, want)
		}
	}
	for _, out := range []string{"", "Command::Base error[7405600]: no such command: rout.",
		`{"status":[{"status":"error","code":"7405600"}]}`, "Network::RoutingTable: added static route.",
		// NDM's own report of a failed system call is an answer to a command it received, not ndmc
		// failing to start: taking it for one sent the command a second time through the RCI.
		"Network::Interface::Repository: system failed [0xcffd0091].\n"} {
		if code, ok := StartFailure(out); ok {
			t.Errorf("StartFailure(%q) = %q, true; want NDM's own answer", out, code)
		}
	}
}

// Parse posts the command as RCI's {"parse": ...} body and returns NDM's answer as it came.
func TestParsePostsOneCommand(t *testing.T) {
	var got map[string]string
	var contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentType = r.Header.Get("Content-Type")
		if r.Method != http.MethodPost || r.URL.Path != "/rci/parse" {
			http.Error(w, "wrong endpoint", http.StatusNotFound)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		io.WriteString(w, `{"status":[{"status":"message","message":"ok"}]}`)
	}))
	defer srv.Close()
	raw, err := Parse(context.Background(), srv.URL+"/rci/parse", "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto", 1<<20)
	if err != nil || !strings.Contains(string(raw), `"message":"ok"`) {
		t.Fatalf("Parse = %q, %v", raw, err)
	}
	if got["parse"] != "ip route 203.0.113.67 255.255.255.255 Wireguard0 auto" || len(got) != 1 || contentType != "application/json" {
		t.Errorf("request body = %v, content type %q", got, contentType)
	}
}

func TestParseRefusesWhatItCannotTrust(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "deny") {
			http.Error(w, "no", http.StatusForbidden)
			return
		}
		io.WriteString(w, strings.Repeat("x", 100))
	}))
	defer srv.Close()
	if _, err := Parse(context.Background(), srv.URL+"/deny", "show version", 1<<20); err == nil {
		t.Error("a non-200 answer was accepted")
	}
	if _, err := Parse(context.Background(), srv.URL+"/big", "show version", 10); err == nil {
		t.Error("an answer over the limit was accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Parse(ctx, srv.URL+"/x", "show version", 1<<20); err == nil {
		t.Error("a cancelled request returned an answer")
	}
}

// `show running-config` comes back as the configuration's own lines.
func TestTextRunningConfigIsItsLines(t *testing.T) {
	raw := `{"message":["! $$$ Model: Keenetic","","interface Wireguard0","    description VPN","!"],"prompt":"(config)"}`
	text, refused, err := Text([]byte(raw))
	if err != nil || refused || text != "! $$$ Model: Keenetic\n\ninterface Wireguard0\n    description VPN\n!\n" {
		t.Errorf("Text = %q, %v, %v", text, refused, err)
	}
}

// The RCI names a renamed interface by its system name on every line, ndmc by its alias everywhere
// but the interface's own header. WayHop writes and looks for its routes by the alias, so the text
// has to read as ndmc's: the shape below is a live router's, KeeneticOS 5.2.1, with its addresses
// replaced.
func TestTextRunningConfigNamesInterfacesAsNdmcDoes(t *testing.T) {
	lines := []string{
		"interface GigabitEthernet1",
		"    rename ISP",
		"    description Uplink",
		"    up",
		"!",
		"interface GigabitEthernet1/0",
		"    rename 0",
		"    role inet for GigabitEthernet1",
		"!",
		"interface Bridge0",
		"    rename Home",
		"    include WifiMaster0/AccessPoint0",
		"!",
		"interface WifiMaster0/AccessPoint0",
		"    rename AccessPoint",
		"!",
		"interface Wireguard0",
		"    description VPN",
		"!",
		"ip route 203.0.113.9 255.255.255.255 GigabitEthernet1 auto !wr_bypass",
		"ip route 198.51.100.0 255.255.255.0 Wireguard0 auto",
		"ip dhcp pool _WEBADMIN",
		"    bind Bridge0",
		"!",
		"dns-proxy",
		"    interface Bridge0",
		"!",
	}
	raw, _ := json.Marshal(map[string]any{"message": lines, "prompt": "(config)"})
	text, refused, err := Text(raw)
	if err != nil || refused {
		t.Fatalf("Text: refused %v, err %v", refused, err)
	}
	for _, want := range []string{
		"\nip route 203.0.113.9 255.255.255.255 ISP auto !wr_bypass\n",
		"\nip route 198.51.100.0 255.255.255.0 Wireguard0 auto\n", // no alias: as it is
		"\n    role inet for ISP\n",
		"\n    include AccessPoint\n",
		"\n    bind Home\n",
		"\n    interface Home\n",                       // a reference inside another section
		"interface GigabitEthernet1\n    rename ISP\n", // the interface's own header keeps the system name
		"\ninterface Bridge0\n    rename Home\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Text is missing %q in:\n%s", want, text)
		}
	}
	if strings.Count(text, "\n") != len(lines) {
		t.Errorf("Text has %d lines, the configuration %d", strings.Count(text, "\n"), len(lines))
	}
	// A configuration with no renamed interface comes back as it is.
	plain := `{"message":["interface Wireguard0","    description VPN","!","ip route 203.0.113.9 255.255.255.255 Wireguard0 auto"]}`
	if text, _, _ := Text([]byte(plain)); text != "interface Wireguard0\n    description VPN\n!\nip route 203.0.113.9 255.255.255.255 Wireguard0 auto\n" {
		t.Errorf("an unrenamed configuration was changed: %q", text)
	}
}

// Only NDM's verdict on the command is a refusal. The data of an answer has "status" fields of its
// own (every WireGuard interface in `show interface`): one of them reading "error" is the router's
// state, and made every read of that table through the RCI fail.
func TestTextReadsOnlyTheCommandsVerdict(t *testing.T) {
	data := `{"Wireguard0":{"id":"Wireguard0","wireguard":{"status":"up"}},"UsbLte0":{"id":"UsbLte0","modem":{"status":"error"}}}`
	if text, refused, err := Text([]byte(data)); err != nil || refused || !strings.Contains(text, "status: error") {
		t.Errorf("an interface's own status was read as NDM's refusal: refused %v, err %v\n%s", refused, err, text)
	}
	for _, raw := range []string{
		`{"status":[{"status":"error","code":"7405600"}]}`,
		`{"prompt":"(config)","status":"error"}`,
		`[{"status":[{"status":"message"}]},{"status":[{"status":"error","message":"no such command"}]}]`,
		`[{"parse":{"prompt":"(config)","status":[{"status":"error"}]}}]`,
	} {
		if _, refused, err := Text([]byte(raw)); err != nil || !refused {
			t.Errorf("Text(%s): refused %v, err %v; want a refusal", raw, refused, err)
		}
	}
}

// NDM's refusal is reported, and its text still reads like ndmc's, so the native-apply path's own
// check recognises it too.
func TestTextReportsRefusal(t *testing.T) {
	raw := `{"prompt":"(config)","status":[{"status":"error","code":"7405600","ident":"Command::Base","message":"no such command: nosuchthing."}]}`
	text, refused, err := Text([]byte(raw))
	if err != nil || !refused || !strings.Contains(text, "status: error") || !strings.Contains(text, "no such command: nosuchthing.") {
		t.Errorf("Text = %q, %v, %v", text, refused, err)
	}
	if _, refused, _ := Text([]byte(`{"status":[{"status":"message","message":"Network::RoutingTable: added static route."}]}`)); refused {
		t.Error("a successful command's answer was read as a refusal")
	}
}

// Keys keep NDM's order and sit on one colon column per object; a nested block sits further right;
// named collections get ndmc's headers.
func TestTextLayout(t *testing.T) {
	raw := `{"policy":{"Policy0":{"description":"Bypass","mark":"ffffaaa","table4":4096},
		"Policy1":{"mark":"ffffaab","table4":4098}},
		"release":"5.02.C.1.0-1","ndw":{"components":"base,wireguard"},"traits":["Mac","Switch"],"up":true,"none":null}`
	text, _, err := Text([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"policy, name = Policy0, description = Bypass:\n",
		"policy, name = Policy1:\n",
		"       mark: ffffaaa\n",
		"release: 5.02.C.1.0-1\n",
		"traits: Mac\n", "traits: Switch\n",
		"     up: true\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Text is missing %q in:\n%s", want, text)
		}
	}
	if strings.Index(text, "Policy0") > strings.Index(text, "Policy1") || strings.Index(text, "policy,") > strings.Index(text, "release:") {
		t.Errorf("keys out of NDM's order:\n%s", text)
	}
	if !strings.Contains(text, "components: base,wireguard") {
		t.Errorf("nested scalar missing:\n%s", text)
	}
}

func TestTextRefusesMalformed(t *testing.T) {
	for _, raw := range []string{"", "{", `{"a":1} trailing`, "<html>", strings.Repeat("[", 100) + strings.Repeat("]", 100)} {
		if _, _, err := Text([]byte(raw)); err == nil {
			t.Errorf("Text(%q) accepted", raw)
		}
	}
}
