package awg

import (
	"encoding/hex"
	"strings"
	"testing"
)

// What GenIPacket writes passes both checks: amneziawg-go's grammar unchanged (no rewrite, no note)
// and the kernel module's limits.
func TestGenIPacketPassesBothParsers(t *testing.T) {
	for _, c := range []struct{ kind, name string }{{"quic", ""}, {"dns", "www.example.com"}, {"dns", "Example.ORG."}} {
		spec, err := GenIPacket(c.kind, c.name)
		if err != nil {
			t.Fatalf("%s: %v", c.kind, err)
		}
		out, note, err := GoIPacket(spec)
		if err != nil || note != "" || out != spec {
			t.Errorf("%s: GoIPacket(%q) = %q, %q, %v", c.kind, spec, out, note, err)
		}
		if p := IPacketProblem(spec); p != "" {
			t.Errorf("%s: %s", c.kind, p)
		}
	}
}

// The QUIC Initial is 1200 bytes and its Length field counts what follows it.
func TestGenIPacketQUICShape(t *testing.T) {
	spec, _ := GenIPacket("quic", "")
	if spec != "<b 0xc30000000108><r 8><b 0x0000449e><r 1182>" {
		t.Fatalf("spec = %s", spec)
	}
	if size, length := 6+8+4+1182, 0x449e&0x3fff; size != quicInitialSize || length != 1182 {
		t.Fatal("sizes do not add up")
	}
}

// The DNS query carries the name as labels and asks for A in IN.
func TestGenIPacketDNSShape(t *testing.T) {
	spec, err := GenIPacket("dns", "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := "<r 2><b 0x01000001000000000000" + hex.EncodeToString([]byte("\x03www\x07example\x03com\x00\x00\x01\x00\x01")) + ">"
	if spec != want {
		t.Fatalf("spec = %s\nwant   %s", spec, want)
	}
	for _, bad := range []string{"", "a..b", "x_y.com", strings.Repeat("a", 64) + ".com", strings.Repeat("a.", 130) + "com"} {
		if _, err := GenIPacket("dns", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := GenIPacket("http", ""); err == nil {
		t.Error("an unknown kind was accepted")
	}
}
