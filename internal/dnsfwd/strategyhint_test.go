package dnsfwd

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
)

// An HTTPS (type 65) record carries address hints: ipv4hint (key 4) and ipv6hint (key 6). With
// ipv4_only the forwarder promises that no address of the family left out reaches the client.
func TestDNSReview_StrategyLeavesIPv6HintInHTTPSRecord(t *testing.T) {
	v6 := net.ParseIP("2001:db8::1").To16()
	var rdata []byte
	rdata = binary.BigEndian.AppendUint16(rdata, 1) // SvcPriority
	rdata = append(rdata, 0)                        // TargetName "."
	rdata = binary.BigEndian.AppendUint16(rdata, 1) // alpn
	rdata = binary.BigEndian.AppendUint16(rdata, 3)
	rdata = append(rdata, 2, 'h', '2')
	rdata = binary.BigEndian.AppendUint16(rdata, 4) // ipv4hint
	rdata = binary.BigEndian.AppendUint16(rdata, 4)
	rdata = append(rdata, 192, 0, 2, 1)
	rdata = binary.BigEndian.AppendUint16(rdata, 6) // ipv6hint
	rdata = binary.BigEndian.AppendUint16(rdata, 16)
	rdata = append(rdata, v6...)
	fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) {
		return testResponse(q, 0, []testRR{{name: "example.com", typ: 65, ttl: 300, data: rdata}}, nil), nil
	}}
	cfg := coreConfig(1)
	cfg.Strategy = StrategyIPv4Only
	s := newCoreServer(t, cfg, fake)
	reply, err := s.Resolve(context.Background(), testQuery(7, "example.com", 65, 1))
	if err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 1 {
		t.Fatalf("upstream calls = %d", fake.callCount())
	}
	if bytes.Contains(reply, v6) {
		t.Fatalf("ipv4_only reply still carries an IPv6 address (ipv6hint) in its HTTPS record")
	}
	if !bytes.Contains(reply, []byte{192, 0, 2, 1}) || !bytes.Contains(reply, []byte{2, 'h', '2'}) {
		t.Fatalf("the record lost more than the ipv6hint: %x", reply)
	}
	// The mirror: ipv6_only takes the ipv4hint out and keeps the rest.
	out, changed, err := stripAddressHint(rdata, typeHTTPS, typeA)
	if err != nil || !changed || bytes.Contains(out, []byte{192, 0, 2, 1}) || !bytes.Contains(out, v6) {
		t.Fatalf("ipv6_only strip = %x %v %v", out, changed, err)
	}
	// Nothing to strip, and a broken record refused rather than guessed at.
	if same, changed, err := stripAddressHint(out, typeHTTPS, typeA); err != nil || changed || !bytes.Equal(same, out) {
		t.Fatalf("second strip changed it: %v %v", changed, err)
	}
	if _, _, err := stripAddressHint(rdata[:len(rdata)-3], typeHTTPS, typeAAAA); err == nil {
		t.Fatal("a truncated record was accepted")
	}
}
