package importer

import "testing"

// A link's name is its #fragment, which url.Parse does not check for control characters.
func TestLinkNameHoldsNoControlCharacters(t *testing.T) {
	for raw, want := range map[string]string{
		"trojan://pw@example.com:443?security=tls#Home\ngarbage": "Home garbage",
		"trojan://pw@example.com:443#A%0AB%09C":                  "A B C",
		"trojan://pw@example.com:443#%0A%0D":                     "TROJAN example.com",
		"trojan://pw@example.com:443#Two  spaces kept":           "Two  spaces kept",
	} {
		e, err := Parse(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if e.Name != want {
			t.Errorf("%q: name %q, want %q", raw, e.Name, want)
		}
	}
}

// A mark that reverses the text after it does not come in with a name, in any import format: the
// panel says names inside its own sentences.
func TestImportedNameCannotTurnTheTextAfterIt(t *testing.T) {
	const rlo, rli = "\u202e", "\u2067"
	if e, err := Parse("trojan://pw@example.com:443#Home%20%E2%80%AEkcab"); err != nil || e.Name != "Home kcab" {
		t.Errorf("share link: %v, %v", e, err)
	}
	if e, err := Parse("trojan://pw@example.com:443#%E2%80%AE"); err != nil || e.Name != "TROJAN example.com" {
		t.Errorf("a name of nothing else: %v, %v", e, err)
	}
	for format, text := range map[string]string{
		"clash":    "proxies:\n  - {name: \"Home " + rlo + "kcab\", type: trojan, server: example.com, port: 443, password: pw}\n",
		"sing-box": `{"outbounds":[{"type":"trojan","tag":"Home ` + rli + `kcab","server":"example.com","server_port":443,"password":"pw"}]}`,
		"surge":    "[Proxy]\nHome " + rlo + "kcab = trojan, example.com, 443, password=pw\n",
	} {
		eps, errs := ParseSubscription(text)
		if len(eps) != 1 || eps[0].Name != "Home kcab" {
			t.Errorf("%s: %+v, %v", format, eps, errs)
		}
	}
	if got := sanitizeTitle("My VPN " + rlo + "kcab"); got != "My VPN kcab" {
		t.Errorf("subscription title %q", got)
	}
}
