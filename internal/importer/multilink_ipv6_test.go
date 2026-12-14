package importer

import (
	"strings"
	"testing"
)

// U-A1: two links pasted under Paste link became one connection, the second link glued into its
// name. Several links are refused with what to do instead.
func TestParseRefusesSeveralLinks(t *testing.T) {
	for _, in := range []string{
		"trojan://pw@203.0.113.81:443#M1\ntrojan://pw@203.0.113.82:443#M2",
		"trojan://pw@203.0.113.81:443#M1\r\nvless://garbage\r\ntrojan://pw@203.0.113.83:443#M3",
		"trojan://pw@203.0.113.81:443\n  trojan://pw@203.0.113.82:443",
	} {
		_, err := Parse(in)
		if err == nil || !strings.Contains(err.Error(), "several links found") {
			t.Errorf("Parse(%q) err = %v, want the several-links refusal", in, err)
		}
	}
	if e, err := Parse("trojan://pw@203.0.113.81:443#M1\n"); err != nil || e.Name != "M1" {
		t.Errorf("one link with a trailing newline: %v %+v", err, e)
	}
}

// U-A3: an unbracketed IPv6 with a port was accepted by guessing where the port starts.
func TestParseRefusesAnUnbracketedIPv6WithAPort(t *testing.T) {
	for _, in := range []string{
		"trojan://pw@2001:db8::1:443#BareV6",
		"vless://11111111-2222-3333-4444-555555555555@2001:db8::1:443?security=none#x",
	} {
		if _, err := Parse(in); err == nil || !strings.Contains(err.Error(), "brackets") {
			t.Errorf("Parse(%q) err = %v, want the brackets refusal", in, err)
		}
	}
	e, err := Parse("trojan://pw@[2001:db8::1]:443#V6")
	if err != nil || e.Server != "2001:db8::1" || e.Port != 443 {
		t.Errorf("bracketed IPv6: %v %+v", err, e)
	}
}
