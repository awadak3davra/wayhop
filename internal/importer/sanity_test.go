package importer

import (
	"encoding/base64"
	"strings"
	"testing"

	"wayhop/internal/model"
)

const sanityUUID = "11111111-1111-4111-8111-111111111111"

// What a provider puts in a subscription beside its servers ("Expires 31.12", "Traffic 10 GB"), and
// links that name no credential, are not connections: each is refused with a reason.
func TestParseRefusesLinksThatAreNotConnections(t *testing.T) {
	for link, want := range map[string]string{
		"vless://" + sanityUUID + "@120:443?type=tcp&security=tls&sni=x.example.com#Expires%2031.12": "server 120 (0.0.0.120) is not an address a connection can be made to",
		"trojan://secret@1.2.3.4.5:443?sni=example.com#five-parts":                                   "neither an IP address nor a host name",
		"vless://" + sanityUUID + "@0.0.0.0:1?type=tcp&security=none#Traffic%2010GB":                 "not an address a connection can be made to",
		"trojan://secret@[::]:443?sni=example.com#unspecified":                                       "not an address a connection can be made to",
		"vless://@198.51.100.7:443?security=tls&sni=example.com#no-uuid":                             "no uuid",
		"trojan://@198.51.100.7:443?sni=example.com#no-password":                                     "no password",
		"anytls://@198.51.100.7:443?sni=example.com#no-password":                                     "no password",
	} {
		e, err := Parse(link)
		if err == nil {
			t.Errorf("%s imported as %s %s:%d, want it refused", link, e.Protocol, e.Server, e.Port)
			continue
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error %q, want it to say %q", link, err, want)
		}
	}
}

// Addresses that look odd and are real: a single-label host name on the LAN, a loopback relay, a
// host name that starts with digits.
func TestParseKeepsUnusualButRealServers(t *testing.T) {
	for _, link := range []string{
		"trojan://secret@nas:443?sni=example.com#lan",
		"trojan://secret@127.0.0.1:1080?sni=example.com#relay",
		"trojan://secret@1.example.com:443#digits-first",
		"vless://" + sanityUUID + "@[2001:db8::1]:443?security=tls&sni=example.com#v6",
	} {
		if _, err := Parse(link); err != nil {
			t.Errorf("%s refused: %v", link, err)
		}
	}
}

// A password is the whole userinfo: url.Parse splits it at the first colon, and reading the user
// half alone stored "pa" for "pa:ss".
func TestParseKeepsAPasswordWithAColon(t *testing.T) {
	for _, scheme := range []string{"trojan", "anytls"} {
		e, err := Parse(scheme + "://pa:ss@198.51.100.7:443?sni=example.com#colon")
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		if got := e.Params["password"]; got != "pa:ss" {
			t.Errorf("%s password = %q, want pa:ss", scheme, got)
		}
		e, err = Parse(scheme + "://plain@198.51.100.7:443?sni=example.com#plain")
		if err != nil || e.Params["password"] != "plain" {
			t.Errorf("%s plain password: %v, %v", scheme, e, err)
		}
	}
}

// One entry of a Clash list that cannot be read is one error: the others import, and the error does
// not quote the entry, which holds its password.
func TestClashListSurvivesOneMalformedEntry(t *testing.T) {
	for name, doc := range map[string]string{
		"block list": "proxies:\n" +
			"  - {name: good, type: trojan, server: 198.51.100.7, port: 443, password: p}\n" +
			"  - {name: bad, type: trojan, server: 198.51.100.8, port: 443, password: hunter2\n" +
			"  - {name: good2, type: trojan, server: 198.51.100.9, port: 443, password: p}\n",
		"inline list": `proxies: [{name: good, type: trojan, server: 198.51.100.7, port: 443, password: p}, ` +
			`{name: "bad, type: trojan, server: 198.51.100.8, port: 443, password: hunter2}, ` +
			`{name: good2, type: trojan, server: 198.51.100.9, port: 443, password: p}]` + "\n",
	} {
		eps, errs := ParseClash(doc)
		if len(eps) == 0 {
			t.Errorf("%s: nothing imported, errors %v", name, errs)
			continue
		}
		if eps[0].Name != "good" {
			t.Errorf("%s: first endpoint %q, want good", name, eps[0].Name)
		}
		if len(errs) == 0 {
			t.Errorf("%s: the malformed entry raised no error", name)
		}
		for _, e := range errs {
			if strings.Contains(e, "hunter2") {
				t.Errorf("%s: the error quotes the entry's password: %q", name, e)
			}
		}
	}
}

func vmessLink(port string) string {
	body := `{"v":"2","ps":"vm","add":"198.51.100.7",` + port + `"id":"` + sanityUUID + `","aid":0,"net":"tcp"}`
	return "vmess://" + base64.StdEncoding.EncodeToString([]byte(body))
}

// A vmess port that is not a number is an error, not port 443.
func TestParseVMessPortIsANumberOrAbsent(t *testing.T) {
	for port, want := range map[string]int{``: 443, `"port":"",`: 443, `"port":8443,`: 8443, `"port":"8443",`: 8443, `"port":" 8443 ",`: 8443} {
		e, err := Parse(vmessLink(port))
		if err != nil || e.Port != want {
			t.Errorf("port %q: endpoint %+v, error %v, want port %d", port, e, err, want)
		}
	}
	for _, port := range []string{`"port":"abc",`, `"port":8443.9,`, `"port":"443x",`, `"port":true,`} {
		if e, err := Parse(vmessLink(port)); err == nil {
			t.Errorf("port %q imported as port %d, want it refused", port, e.Port)
		}
	}
}

// A sing-box config and a Clash list go through parsers of their own, and the same entries are
// refused there, one by one, while the rest of the document imports.
func TestOtherFormatsRefuseTheSameEntries(t *testing.T) {
	sb := `{"outbounds":[
	  {"type":"vless","tag":"no-server","server_port":443,"uuid":"` + sanityUUID + `"},
	  {"type":"trojan","tag":"no-password","server":"198.51.100.8","server_port":443},
	  {"type":"trojan","tag":"dummy","server":"0.0.0.0","server_port":1,"password":"p"},
	  {"type":"trojan","tag":"good","server":"198.51.100.9","server_port":443,"password":"p"}],
	 "endpoints":[{"type":"wireguard","tag":"w","private_key":"aGVsbG8=","peers":[{"port":51820,"public_key":"aGVsbG8="}]}]}`
	eps, errs := ParseSingbox(sb)
	if len(eps) != 1 || eps[0].Server != "198.51.100.9" {
		t.Errorf("sing-box config imported %+v, want only the entry that is a connection", eps)
	}
	if len(errs) != 4 {
		t.Errorf("sing-box config: %d errors %v, want one for each of the four refused entries", len(errs), errs)
	}
	for _, e := range eps {
		if p := (&model.Profile{Endpoints: []model.Endpoint{e}}).Validate(); p != nil {
			t.Errorf("imported endpoint fails Validate: %v", p)
		}
	}

	clash := `proxies:
  - {name: dummy, type: trojan, server: 0.0.0.0, port: 1, password: p}
  - {name: digits, type: trojan, server: "120", port: 443, password: p}
  - {name: no-password, type: trojan, server: 198.51.100.8, port: 443}
  - {name: no-uuid, type: vless, server: 198.51.100.8, port: 443, tls: true}
  - {name: good, type: trojan, server: 198.51.100.9, port: 443, password: p}
`
	ceps, cerrs := ParseClash(clash)
	if len(ceps) != 1 || ceps[0].Name != "good" {
		t.Errorf("Clash list imported %+v, want only the entry that is a connection", ceps)
	}
	if len(cerrs) != 4 {
		t.Errorf("Clash list: %d errors %v, want one for each of the four refused entries", len(cerrs), cerrs)
	}
}

// TCP with an HTTP header is the "http" transport, in a link and in a vmess body; plain TCP stays
// plain.
func TestParseReadsTheTCPHTTPHeaderAsATransport(t *testing.T) {
	e, err := Parse("vless://" + sanityUUID + "@198.51.100.7:80?type=tcp&headerType=http&host=example.com&path=%2Fa#h")
	if err != nil {
		t.Fatal(err)
	}
	if e.Transport == nil || e.Transport.Type != "http" || e.Transport.Host != "example.com" || e.Transport.Path != "/a" {
		t.Errorf("link transport = %+v, want http with its host and path", e.Transport)
	}
	body := `{"v":"2","ps":"vm","add":"198.51.100.7","port":80,"id":"` + sanityUUID + `","aid":0,"net":"tcp","type":"http","host":"example.com","path":"/a"}`
	e, err = Parse("vmess://" + base64.StdEncoding.EncodeToString([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	if e.Transport == nil || e.Transport.Type != "http" || e.Transport.Host != "example.com" {
		t.Errorf("vmess transport = %+v, want http with its host", e.Transport)
	}
	for _, link := range []string{
		"vless://" + sanityUUID + "@198.51.100.7:443?type=tcp&headerType=none&security=tls&sni=example.com#plain",
		"vless://" + sanityUUID + "@198.51.100.7:443?type=tcp&security=tls&sni=example.com#plain2",
	} {
		if e, err := Parse(link); err != nil || e.Transport != nil {
			t.Errorf("%s: transport %+v, error %v, want plain TCP", link, e.Transport, err)
		}
	}
}
