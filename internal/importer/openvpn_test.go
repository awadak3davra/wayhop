package importer

import (
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// Placeholder PEM bodies: the importer carries blocks verbatim and never parses them.
const (
	ovpnTestCA   = "-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----"
	ovpnTestCert = "-----BEGIN CERTIFICATE-----\nTESTCLIENT\n-----END CERTIFICATE-----"
	ovpnTestKey  = "-----BEGIN PRIVATE KEY-----\nTESTKEY\n-----END PRIVATE KEY-----"
	ovpnTestWrap = "-----BEGIN OpenVPN Static key V1-----\nTESTWRAP\n-----END OpenVPN Static key V1-----"
)

// A typical provider profile: user/pass, inline CA, tls-crypt, two remotes on different
// transports, CRLF line endings, and routing directives WayHop ignores because it owns routing.
func TestParseOpenVPN_ProviderProfile(t *testing.T) {
	profile := strings.Join([]string{
		"# exported by a provider", "client", "dev tun", "proto udp",
		"remote vpn.example.com 1194", "remote 192.0.2.10 443 tcp-client", "remote-random",
		"resolv-retry infinite", "nobind", "persist-key", "persist-tun",
		"auth-user-pass", "data-ciphers AES-256-GCM:CHACHA20-POLY1305", "auth SHA256",
		"verify-x509-name server.example.com name", "remote-cert-tls server", "tun-mtu 1400",
		"comp-lzo no", "redirect-gateway def1", "block-outside-dns", "verb 3",
		"<ca>", ovpnTestCA, "</ca>", "<tls-crypt>", ovpnTestWrap, "</tls-crypt>",
	}, "\r\n")
	e, err := Parse(profile)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if e.Protocol != model.ProtoOpenVPN || e.Engine != model.EngineSingBox || e.Server != "vpn.example.com" || e.Port != 1194 {
		t.Fatalf("endpoint = %s/%s %s:%d", e.Protocol, e.Engine, e.Server, e.Port)
	}
	p := e.Params
	want := map[string]any{
		"mode": "tls", "network": "udp", "remote_random": true, "auth_user_pass": true,
		"data_ciphers": []any{"AES-256-GCM", "CHACHA20-POLY1305"}, "auth": "SHA256",
		"server_name": "server.example.com", "server_name_type": "name", "remote_cert_tls": "server",
		"mtu": 1400, "compression_lzo": "no", "control_wrap": "tls_crypt",
		"ca": ovpnTestCA + "\n", "control_key": ovpnTestWrap + "\n",
		"servers": []any{
			map[string]any{"server": "vpn.example.com", "port": 1194, "network": "udp"},
			map[string]any{"server": "192.0.2.10", "port": 443, "network": "tcp"},
		},
	}
	for k, v := range want {
		if !reflect.DeepEqual(p[k], v) {
			t.Errorf("param %s = %#v, want %#v", k, p[k], v)
		}
	}
	for _, k := range []string{"cert", "key", "redirect_gateway", "username", "password"} {
		if _, ok := p[k]; ok {
			t.Errorf("param %s set, want absent", k)
		}
	}
}

// Certificate authentication with tls-auth: key-direction 1 is the client side.
func TestParseOpenVPN_CertificateAndTLSAuth(t *testing.T) {
	profile := "client\ndev tun\nproto tcp\nremote 198.51.100.7\nport 8443\nkey-direction 1\ncipher AES-256-CBC\n" +
		"<ca>\n" + ovpnTestCA + "\n</ca>\n<cert>\n" + ovpnTestCert + "\n</cert>\n<key>\n" + ovpnTestKey +
		"\n</key>\n<tls-auth>\n" + ovpnTestWrap + "\n</tls-auth>\n"
	e, err := Parse(profile)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	p := e.Params
	if e.Port != 8443 || p["network"] != "tcp" || p["control_wrap"] != "tls_auth" || p["control_direction"] != "client" ||
		p["cert"] != ovpnTestCert+"\n" || p["key"] != ovpnTestKey+"\n" || p["cipher"] != "AES-256-CBC" || p["servers"] != nil {
		t.Fatalf("endpoint %s:%d params %#v", e.Server, e.Port, p)
	}
}

func TestParseOpenVPN_StaticKey(t *testing.T) {
	profile := "dev tun\nremote 203.0.113.5 1194\nmode p2p\nifconfig 10.8.0.2 10.8.0.1\n" +
		"<secret>\n" + ovpnTestWrap + "\n</secret>\nkey-direction 1\n"
	e, err := Parse(profile)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	p := e.Params
	if p["mode"] != "static_key" || p["static_key"] != ovpnTestWrap+"\n" || p["address"] != "10.8.0.2" ||
		p["peer_address"] != "10.8.0.1" || p["key_direction"] != "client" {
		t.Fatalf("params %#v", p)
	}
}

// What the endpoint cannot carry is refused with the reason, never stored half-understood.
func TestParseOpenVPN_Refusals(t *testing.T) {
	inline := "<ca>\n" + ovpnTestCA + "\n</ca>\n"
	for name, tc := range map[string]struct{ profile, want string }{
		"ca file":            {"client\nremote vpn.example.com\nauth-user-pass\nca ca.crt\n", `references the file "ca.crt"`},
		"tls-auth file":      {"client\nremote vpn.example.com\nauth-user-pass\ntls-auth ta.key 1\n" + inline, `references the file "ta.key"`},
		"tap":                {"client\ndev tap\nremote vpn.example.com\nauth-user-pass\n" + inline, "dev tap"},
		"pkcs12":             {"client\nremote vpn.example.com\n<pkcs12>\nAAAA\n</pkcs12>\n", "PKCS#12"},
		"http proxy":         {"client\nremote vpn.example.com\nhttp-proxy 192.0.2.1 3128\nauth-user-pass\n" + inline, "HTTP proxy"},
		"server profile":     {"dev tun\nremote vpn.example.com\nmode server\n" + inline, "server profile"},
		"no ca":              {"client\nremote vpn.example.com\nauth-user-pass\n", "no CA certificate"},
		"cert without key":   {"client\nremote vpn.example.com\n" + inline + "<cert>\n" + ovpnTestCert + "\n</cert>\n", "needs its key"},
		"no auth":            {"client\nremote vpn.example.com\n" + inline, "cannot authenticate"},
		"unclosed":           {"client\nremote vpn.example.com\nauth-user-pass\n<ca>\n" + ovpnTestCA + "\n", "never closed"},
		"server proto":       {"client\nproto tcp-server\nremote vpn.example.com\nauth-user-pass\n" + inline, "not a client transport"},
		"static no ifconfig": {"dev tun\nremote vpn.example.com\n<secret>\n" + ovpnTestWrap + "\n</secret>\n", "ifconfig"},
	} {
		e, err := Parse(tc.profile)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Parse = %+v, %v; want an error containing %q", name, e, err, tc.want)
		}
	}
}

// The sniff never steals a share link: a URI scheme wins, even with OpenVPN words in its name.
func TestParseOpenVPN_ShareLinkWithOpenVPNWordsStaysAShareLink(t *testing.T) {
	e, err := Parse("trojan://secretpass@example.com:443?security=tls&sni=example.com#client%0Aremote%20x%20<ca>")
	if err != nil || e.Protocol != model.ProtoTrojan {
		t.Fatalf("got %+v, %v; want the trojan link", e, err)
	}
}

// A profile with the login inside, and one that lists its servers as <connection> blocks: both were
// refused as "inline <...> is not supported".
func TestParseOpenVPN_LoginAndConnectionsInside(t *testing.T) {
	head := "client\ndev tun\nproto udp\nport 1195\n<ca>\n" + ovpnTestCA + "\n</ca>\n"
	for _, c := range []struct{ name, login, user, password string }{
		{"both", "<auth-user-pass>\nkim\npass word#1\n</auth-user-pass>\n", "kim", "pass word#1"},
		{"a third line", "<auth-user-pass>\nkim\npw\nleft over\n</auth-user-pass>\n", "kim", "pw"},
		{"the password is asked for", "<auth-user-pass>\nkim\n</auth-user-pass>\n", "kim", ""},
		{"with the directive too", "auth-user-pass [inline]\r\n<Auth-User-Pass>\r\nkim\r\npw\r\n</Auth-User-Pass>\r\n", "kim", "pw"},
		{"empty", "<auth-user-pass>\n</auth-user-pass>\n", "", ""},
	} {
		e, err := Parse(head + "remote vpn.example.com\n" + c.login)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		user, _ := e.Params["username"].(string)
		password, _ := e.Params["password"].(string)
		if user != c.user || password != c.password || e.Params["auth_user_pass"] != true {
			t.Errorf("%s: login %q %q, asks %v", c.name, user, password, e.Params["auth_user_pass"])
		}
		for k, v := range map[string]string{"username": c.user, "password": c.password} {
			if _, ok := e.Params[k]; ok != (v != "") {
				t.Errorf("%s: an empty %s was stored", c.name, k)
			}
		}
	}

	e, err := Parse(head + "<connection>\nremote a.example\nproto tcp\nport 443\n</connection>\nremote b.example\n" +
		"<connection>\nremote c.example 1300\n</connection>\nremote d.example 1400 tcp\nauth-user-pass\n")
	if err != nil {
		t.Fatal(err)
	}
	want := []any{
		map[string]any{"server": "a.example", "port": 443, "network": "tcp"},
		map[string]any{"server": "b.example", "port": 1195, "network": "udp"},
		map[string]any{"server": "c.example", "port": 1300, "network": "udp"},
		map[string]any{"server": "d.example", "port": 1400, "network": "tcp"},
	}
	if !reflect.DeepEqual(e.Params["servers"], want) || e.Server != "a.example" || e.Port != 443 || e.Params["network"] != "tcp" {
		t.Errorf("servers = %v, first %s:%d", e.Params["servers"], e.Server, e.Port)
	}
	for text, reason := range map[string]string{
		"<connection>\nremote a.example\n":                  "<connection> is never closed",
		"<connection>\nremote a.example\n<connection>\n":    "<connection> inside another",
		"remote a.example\n<auth-user-pass>\nkim\n":         "<auth-user-pass> is never closed",
		"<connection>\nproto tcp\n</connection>\n#remote x": "",
	} {
		if _, err := parseOpenVPN(head + text); err == nil || !strings.Contains(err.Error(), reason) {
			t.Errorf("%q: err = %v, want %q", text, err, reason)
		}
	}
}

// Importing the provider's file again keeps the login typed in the form, unless the file has one itself.
func TestReimportOpenVPNKeepsTheTypedLogin(t *testing.T) {
	file := "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\n<ca>\n" + ovpnTestCA + "\n</ca>\n"
	have, err := Parse(file)
	if err != nil {
		t.Fatal(err)
	}
	have.Params["username"], have.Params["password"] = "typed", "typed-pw"
	for text, want := range map[string]string{file: "typed typed-pw",
		file + "<auth-user-pass>\nfresh\nfresh-pw\n</auth-user-pass>\n": "fresh fresh-pw"} {
		link, err := Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		merged := Reimport(*have, *link)
		if got := merged.Params["username"].(string) + " " + merged.Params["password"].(string); got != want {
			t.Errorf("login after the import = %q, want %q", got, want)
		}
	}
}
