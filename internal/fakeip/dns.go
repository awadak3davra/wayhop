package fakeip

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

const (
	dnsHeaderLen = 12
	dnsTypeA     = 1
	dnsTypeAAAA  = 28
	dnsTypeOPT   = 41
	dnsTypeHTTPS = 65
	dnsTypeSVCB  = 64
	dnsTypeANY   = 255
)

type queryInfo struct {
	questionEnd  int
	questionType uint16
	questionIN   bool
	hasOPT       bool
	do           bool
}

// Answer builds a minimal FakeIP DNS response.
func Answer(query []byte, fake netip.Addr, ttl uint32) (reply []byte, ok bool, err error) {
	info, err := parseQuery(query)
	if err != nil {
		return nil, false, err
	}
	// SVCB (64) and ANY (255) get the empty answer HTTPS does: the handler routes them here, and no
	// reply at all left the client waiting for its timeout.
	switch info.questionType {
	case dnsTypeA, dnsTypeAAAA, dnsTypeHTTPS, dnsTypeSVCB, dnsTypeANY:
	default:
		return nil, false, nil
	}
	if !info.questionIN {
		return nil, false, nil
	}
	if info.questionType == dnsTypeA && !fake.Is4() {
		return nil, false, errors.New("fakeip: answer address must be IPv4")
	}

	arCount := uint16(0)
	if info.hasOPT {
		arCount = 1
	}
	anCount := uint16(0)
	if info.questionType == dnsTypeA {
		anCount = 1
	}

	reply = make([]byte, dnsHeaderLen, dnsHeaderLen+info.questionEnd-dnsHeaderLen+27)
	copy(reply, query[:dnsHeaderLen])
	flags := uint16(0x8000) | uint16(0x0080) | (binary.BigEndian.Uint16(query[2:4]) & 0x0100)
	binary.BigEndian.PutUint16(reply[2:4], flags)
	binary.BigEndian.PutUint16(reply[4:6], 1)
	binary.BigEndian.PutUint16(reply[6:8], anCount)
	binary.BigEndian.PutUint16(reply[8:10], 0)
	binary.BigEndian.PutUint16(reply[10:12], arCount)
	reply = append(reply, query[dnsHeaderLen:info.questionEnd]...)

	if info.questionType == dnsTypeA {
		reply = append(reply, 0xc0, 0x0c)
		reply = appendUint16(reply, dnsTypeA)
		reply = appendUint16(reply, 1)
		reply = appendUint32(reply, ttl)
		reply = appendUint16(reply, 4)
		addr := fake.As4()
		reply = append(reply, addr[:]...)
	}
	if info.hasOPT {
		reply = append(reply, 0)
		reply = appendUint16(reply, dnsTypeOPT)
		reply = appendUint16(reply, 1232)
		var optTTL uint32
		if info.do {
			optTTL = 0x8000
		}
		reply = appendUint32(reply, optTTL)
		reply = appendUint16(reply, 0)
	}
	return reply, true, nil
}

func parseQuery(query []byte) (queryInfo, error) {
	if len(query) < dnsHeaderLen {
		return queryInfo{}, errors.New("fakeip: truncated DNS header")
	}
	if query[2]&0x80 != 0 || (query[2]>>3)&0x0f != 0 {
		return queryInfo{}, errors.New("fakeip: not a standard DNS query")
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		return queryInfo{}, errors.New("fakeip: DNS query must have one question")
	}

	off, err := skipName(query, dnsHeaderLen, false)
	if err != nil {
		return queryInfo{}, err
	}
	if len(query)-off < 4 {
		return queryInfo{}, errors.New("fakeip: truncated DNS question")
	}
	info := queryInfo{
		questionEnd:  off + 4,
		questionType: binary.BigEndian.Uint16(query[off : off+2]),
		questionIN:   binary.BigEndian.Uint16(query[off+2:off+4]) == 1,
	}
	off += 4

	remainingRecords := int(binary.BigEndian.Uint16(query[6:8])) + int(binary.BigEndian.Uint16(query[8:10]))
	for i := 0; i < remainingRecords; i++ {
		off, _, _, err = skipRecord(query, off)
		if err != nil {
			return queryInfo{}, err
		}
	}
	additional := int(binary.BigEndian.Uint16(query[10:12]))
	for i := 0; i < additional; i++ {
		var recordType uint16
		var recordTTL uint32
		off, recordType, recordTTL, err = skipRecord(query, off)
		if err != nil {
			return queryInfo{}, err
		}
		if recordType == dnsTypeOPT {
			if info.hasOPT {
				return queryInfo{}, errors.New("fakeip: duplicate OPT record")
			}
			info.hasOPT = true
			info.do = recordTTL&0x8000 != 0
		}
	}
	if off != len(query) {
		return queryInfo{}, errors.New("fakeip: trailing DNS data")
	}
	return info, nil
}

func skipName(message []byte, off int, pointers bool) (int, error) {
	for {
		if off >= len(message) {
			return 0, errors.New("fakeip: truncated DNS name")
		}
		length := message[off]
		switch length & 0xc0 {
		case 0x00:
			off++
			if length == 0 {
				return off, nil
			}
			if len(message)-off < int(length) {
				return 0, errors.New("fakeip: truncated DNS label")
			}
			off += int(length)
		case 0xc0:
			if !pointers {
				return 0, errors.New("fakeip: compressed DNS question name")
			}
			if len(message)-off < 2 {
				return 0, errors.New("fakeip: truncated DNS pointer")
			}
			target := int(binary.BigEndian.Uint16(message[off:off+2]) & 0x3fff)
			if target >= len(message) {
				return 0, errors.New("fakeip: invalid DNS pointer")
			}
			return off + 2, nil
		default:
			return 0, errors.New("fakeip: invalid DNS label")
		}
	}
}

func skipRecord(message []byte, off int) (next int, recordType uint16, ttl uint32, err error) {
	off, err = skipName(message, off, true)
	if err != nil {
		return 0, 0, 0, err
	}
	if len(message)-off < 10 {
		return 0, 0, 0, errors.New("fakeip: truncated DNS record")
	}
	recordType = binary.BigEndian.Uint16(message[off : off+2])
	ttl = binary.BigEndian.Uint32(message[off+4 : off+8])
	rdLength := int(binary.BigEndian.Uint16(message[off+8 : off+10]))
	off += 10
	if len(message)-off < rdLength {
		return 0, 0, 0, errors.New("fakeip: truncated DNS record data")
	}
	return off + rdLength, recordType, ttl, nil
}

func appendUint16(dst []byte, value uint16) []byte {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], value)
	return append(dst, encoded[:]...)
}

func appendUint32(dst []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(dst, encoded[:]...)
}

// Question returns a query's name (lowercased, no trailing dot) and type. The name must be written
// out in the question, without compression.
func Question(query []byte) (name string, qtype uint16, err error) {
	if len(query) < dnsHeaderLen || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return "", 0, errors.New("fakeip: DNS query must have one question")
	}
	var b []byte
	off := dnsHeaderLen
	for {
		if off >= len(query) {
			return "", 0, errors.New("fakeip: truncated DNS name")
		}
		n := int(query[off])
		off++
		if n == 0 {
			break
		}
		if n&0xc0 != 0 || off+n > len(query) {
			return "", 0, errors.New("fakeip: invalid DNS label")
		}
		if len(b) > 0 {
			b = append(b, '.')
		}
		for _, c := range query[off : off+n] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b = append(b, c)
		}
		off += n
		if len(b) > 253 {
			return "", 0, errors.New("fakeip: DNS name too long")
		}
	}
	if len(query)-off < 4 {
		return "", 0, errors.New("fakeip: truncated DNS question")
	}
	return string(b), binary.BigEndian.Uint16(query[off : off+2]), nil
}

// Query builds a recursive query (RD set, class IN) for name and qtype with the given ID.
func Query(name string, id, qtype uint16) ([]byte, error) {
	msg := make([]byte, dnsHeaderLen, dnsHeaderLen+len(name)+6)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	encodedLen := 1
	for _, label := range splitLabels(name) {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("fakeip: invalid name")
		}
		encodedLen += len(label) + 1
		if encodedLen > 255 {
			return nil, errors.New("fakeip: DNS name too long")
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = appendUint16(msg, qtype)
	return appendUint16(msg, 1), nil
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return out
}

// AnswerAddrs returns a reply's rcode, the IPv4 addresses of the A records in its answer section and
// the smallest TTL among them.
func AnswerAddrs(reply []byte) (addrs []netip.Addr, rcode int, ttl uint32, err error) {
	if len(reply) < dnsHeaderLen || reply[2]&0x80 == 0 {
		return nil, 0, 0, errors.New("fakeip: not a DNS reply")
	}
	rcode = int(reply[3] & 0x0f)
	off := dnsHeaderLen
	for i := 0; i < int(binary.BigEndian.Uint16(reply[4:6])); i++ {
		if off, err = skipName(reply, off, true); err != nil {
			return nil, rcode, 0, err
		}
		if len(reply)-off < 4 {
			return nil, rcode, 0, errors.New("fakeip: truncated DNS question")
		}
		off += 4
	}
	ttl = ^uint32(0)
	for i := 0; i < int(binary.BigEndian.Uint16(reply[6:8])); i++ {
		start := off
		var recordType uint16
		var recordTTL uint32
		if off, recordType, recordTTL, err = skipRecord(reply, off); err != nil {
			return nil, rcode, 0, err
		}
		if recordType != dnsTypeA || off-start < 4 {
			continue
		}
		var a [4]byte
		copy(a[:], reply[off-4:off])
		if rdlen := binary.BigEndian.Uint16(reply[off-6 : off-4]); rdlen != 4 {
			continue
		}
		addrs = append(addrs, netip.AddrFrom4(a))
		ttl = min(ttl, recordTTL)
	}
	if len(addrs) == 0 {
		ttl = 0
	}
	return addrs, rcode, ttl, nil
}
