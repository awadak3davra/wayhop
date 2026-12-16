package dnsfwd

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// answerAddrs returns the A and AAAA addresses in a reply's answer section, in order, CNAMEs skipped.
// A reply that does not parse yields what was read before the fault.
func answerAddrs(msg []byte) []netip.Addr {
	if len(msg) < dnsHeaderLen {
		return nil
	}
	_, off, err := parseName(msg, dnsHeaderLen, true)
	if err != nil || off+4 > len(msg) || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return nil
	}
	off += 4
	var out []netip.Addr
	for i := 0; i < int(binary.BigEndian.Uint16(msg[6:8])); i++ {
		rr, next, err := parseRR(msg, off)
		if err != nil {
			return out
		}
		data := msg[rr.rdataStart:rr.rdataEnd]
		switch {
		case rr.typ == 1 && len(data) == 4:
			out = append(out, netip.AddrFrom4([4]byte(data)))
		case rr.typ == 28 && len(data) == 16:
			out = append(out, netip.AddrFrom16([16]byte(data)).Unmap())
		}
		off = next
	}
	return out
}

// dottedName turns a wire-format name (length-prefixed labels, as queryInfo.qname holds it) into
// "www.example.com". The root is "".
func dottedName(wire string) string {
	var b strings.Builder
	for i := 0; i < len(wire); {
		n := int(wire[i])
		i++
		if n == 0 || i+n > len(wire) {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(wire[i : i+n])
		i += n
	}
	return b.String()
}
