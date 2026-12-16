package awg

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// I-packets (I1-I5) are sent by the side that starts a handshake, before its initiation, and the
// other side drops them as messages of an unknown type (amneziawg-go v3.1.20261116: device/send.go
// sends them, device/receive.go skips what no H range claims). So they need not match the server's,
// and a client can make its own. GenIPacket writes one in the tag grammar both implementations read,
// shaped like the first datagram of a common UDP protocol. Fixed bytes are <b>, the bytes a real
// sender would pick at random are <r>, so they differ on every handshake as they would on the wire.

// IPacketKinds are the shapes GenIPacket can write.
var IPacketKinds = []string{"quic", "dns"}

// quicInitialSize is what a QUIC client pads its Initial datagram to (RFC 9000, section 14.1).
const quicInitialSize = 1200

// GenIPacket returns an I-packet of the given kind. name is the domain a "dns" packet asks for;
// "quic" ignores it.
func GenIPacket(kind, name string) (string, error) {
	switch kind {
	case "quic":
		return quicInitial(), nil
	case "dns":
		return dnsQuery(name)
	}
	return "", fmt.Errorf("unknown kind %q; one of %s", kind, strings.Join(IPacketKinds, ", "))
}

// quicInitial is a QUIC version 1 Initial (RFC 9000, section 17.2.2): a long header with a 4-byte
// packet number (first byte 0xc3), version 1, an 8-byte random destination connection ID, no source
// ID and no token, then the Length field and that many random bytes - the packet number and the
// encrypted payload, which look random on the wire. 1200 bytes in all.
func quicInitial() string {
	const head = 1 + 4 + 1 + 8 + 1 + 1 + 2 // first byte, version, DCID length, DCID, SCID length, token length, Length
	rest := quicInitialSize - head
	length := 0x4000 | rest // a two-byte variable-length integer (RFC 9000, section 16)
	return fmt.Sprintf("<b 0xc30000000108><r 8><b 0x0000%04x><r %d>", length, rest)
}

// dnsQuery is a DNS query for name's A record (RFC 1035, section 4.1): a random ID, the
// recursion-desired flag, one question.
func dnsQuery(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" {
		return "", fmt.Errorf("a DNS packet needs a domain to ask for")
	}
	if len(name) > 253 {
		return "", fmt.Errorf("%q is longer than a domain name can be", name)
	}
	var q []byte
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("%q is not a domain name: each part is 1 to 63 characters", name)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("%q is not a domain name: only letters, digits and hyphens", name)
			}
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0, 0, 1, 0, 1) // root, QTYPE A, QCLASS IN
	// flags 0x0100 (RD), QDCOUNT 1, ANCOUNT 0, NSCOUNT 0, ARCOUNT 0
	return "<r 2><b 0x01000001000000000000" + hex.EncodeToString(q) + ">", nil
}
