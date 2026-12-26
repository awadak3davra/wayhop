package exporter

import (
	"regexp"
	"strings"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// TestSubscriptionCannotAddLines: a server's key, address or name with a line break in it does not become a
// line of the file the panel exports. wg-quick runs PostUp as root on the computer the file is used on.
func TestSubscriptionCannotAddLines(t *testing.T) {
	const bad = "PostUp = touch /tmp/x"
	peer := func(server, key string) string {
		return `{"address":"` + server + `","port":51820,"public_key":"` + key + `\n` + bad + `","pre_shared_key":"CCCC\r` + bad + `","allowed_ips":["0.0.0.0/0\n` + bad + `"]}`
	}
	singbox := func(peers string) string {
		return `{"endpoints":[{"type":"wireguard","tag":"wg","address":["10.77.0.2/32\n` + bad + `"],"private_key":"AAAA\n` + bad + `","peers":[` + peers + `]}]}`
	}
	clash := "proxies:\n  - name: w\n    type: wireguard\n    server: \"192.0.2.1\\n" + bad + "\"\n    port: 51820\n    ip: \"10.77.0.2\\n" + bad +
		"\"\n    private-key: \"AAAA\\n" + bad + "\"\n    public-key: \"BBBB\\n" + bad + "\"\n    pre-shared-key: \"CC\\n" + bad + "\"\n    udp: true\n"
	link := "wireguard://AAAA%0APostUp%20%3D%20x@192.0.2.1:51820?publickey=BBBB%0APostUp%20%3D%20x&address=10.77.0.2%2F32%0APostUp%20%3D%20x&presharedkey=CC%0APostUp%20%3D%20x#w"
	hook := regexp.MustCompile(`(?im)^\s*(PostUp|PreUp|PostDown|up |script-security)|\r`)
	for name, text := range map[string]string{
		"sing-box": singbox(peer("192.0.2.1", "BBBB")), "sing-box, two peers": singbox(peer("192.0.2.1", "BBBB") + "," + peer("192.0.2.2", "DDDD")),
		"clash": clash, "link": link} {
		eps, errs := importer.ParseSubscription(text)
		if len(eps) != 1 {
			t.Errorf("%s: %d connections, %q", name, len(eps), errs)
			continue
		}
		eps[0].Params["mtu"], eps[0].Params["persistent_keepalive"] = "1420\n"+bad, "25\n"+bad
		conf := plainWGConf(eps[0])
		if hook.MatchString(conf) || !strings.Contains(conf, "PrivateKey = AAAA\n") || !strings.Contains(conf, "PublicKey = BBBB\n") {
			t.Errorf("%s:\n%s", name, conf)
		}
	}
	evil := "AES-256-GCM\nscript-security 2\nup /tmp/x"
	pem := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
	conf, ok := ovpnConf(model.Endpoint{Server: "vpn.example.com\nup /tmp/x", Port: 1194, Params: map[string]any{
		"cipher": evil, "auth": evil, "server_name": evil, "data_ciphers": []any{evil}, "compression": evil,
		"ca": pem + "\n </ca>\nscript-security 2\nup /tmp/x\n<ca>", "cert": pem}})
	if !ok || hook.MatchString(conf) || strings.Count(conf, pem) != 2 || strings.Count(conf, "</ca>") != 1 {
		t.Errorf("OpenVPN:\n%s", conf)
	}
}
