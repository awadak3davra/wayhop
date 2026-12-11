package dnsfwd

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	dnsHeaderLen = 12
	maxUDPQuery  = 4096
	maxDNSBody   = 65536
	maxNameJumps = 64
)

var (
	errShortQuery = errors.New("dnsfwd: query shorter than DNS header")
	errBadQuery   = errors.New("dnsfwd: malformed DNS query")
)

type queryInfo struct {
	id          uint16
	qname       string
	qtype       uint16
	qclass      uint16
	questionEnd int
	udpSize     int
	key         string
}

type rrInfo struct {
	typ        uint16
	ttlOffset  int
	rdataStart int
	rdataEnd   int
}

func parseQuery(msg []byte) (queryInfo, error) {
	var info queryInfo
	if len(msg) < dnsHeaderLen {
		return info, errShortQuery
	}
	info.id = binary.BigEndian.Uint16(msg[0:2])
	info.udpSize = 512
	if msg[2]&0x80 != 0 || (msg[2]>>3)&0x0f != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return info, errBadQuery
	}

	name, end, err := parseName(msg, dnsHeaderLen, false)
	if err != nil || end+4 > len(msg) {
		return queryInfo{}, errBadQuery
	}
	info.qname = string(lowerASCII(name))
	info.qtype = binary.BigEndian.Uint16(msg[end : end+2])
	info.qclass = binary.BigEndian.Uint16(msg[end+2 : end+4])
	info.questionEnd = end + 4

	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	authority := int(binary.BigEndian.Uint16(msg[8:10]))
	additional := int(binary.BigEndian.Uint16(msg[10:12]))
	off := info.questionEnd
	for i := 0; i < answers+authority; i++ {
		_, next, err := parseRR(msg, off)
		if err != nil {
			return queryInfo{}, errBadQuery
		}
		off = next
	}
	foundOPT := false
	for i := 0; i < additional; i++ {
		rr, next, err := parseRR(msg, off)
		if err != nil {
			return queryInfo{}, errBadQuery
		}
		if rr.typ == 41 {
			if foundOPT {
				return queryInfo{}, errBadQuery
			}
			foundOPT = true
			size := int(binary.BigEndian.Uint16(msg[rr.ttlOffset-2 : rr.ttlOffset]))
			if size < 512 {
				size = 512
			}
			if size > maxUDPQuery {
				size = maxUDPQuery
			}
			info.udpSize = size
			if msg[rr.ttlOffset+2]&0x80 != 0 {
				info.key = "do"
			}
		}
		off = next
	}
	if off != len(msg) {
		return queryInfo{}, errBadQuery
	}

	key := []byte(info.qname)
	key = append(key, byte(info.qtype>>8), byte(info.qtype), byte(info.qclass>>8), byte(info.qclass))
	flags := byte(0)
	if info.key == "do" {
		flags |= 1
	}
	if msg[3]&0x10 != 0 { // CD: an answer fetched with validation off must not serve one asked with it on
		flags |= 2
	}
	if msg[2]&0x01 != 0 { // RD: a referral to a non-recursive query must not serve a recursive one
		flags |= 4
	}
	key = append(key, flags)
	info.key = string(key)
	return info, nil
}

// parseName returns the uncompressed wire name and the first byte after it.
func parseName(msg []byte, off int, pointers bool) ([]byte, int, error) {
	if off < 0 || off >= len(msg) {
		return nil, 0, errBadQuery
	}
	var name []byte
	cur := off
	next := -1
	length := 0
	jumps := 0
	for {
		if cur >= len(msg) {
			return nil, 0, errBadQuery
		}
		n := msg[cur]
		if n&0xc0 == 0xc0 {
			if !pointers || cur+1 >= len(msg) {
				return nil, 0, errBadQuery
			}
			if next < 0 {
				next = cur + 2
			}
			cur = int(n&0x3f)<<8 | int(msg[cur+1])
			jumps++
			// A real name needs a handful of pointers; a long chain is a loop or an attempt at one.
			if jumps > maxNameJumps {
				return nil, 0, errBadQuery
			}
			continue
		}
		if n&0xc0 != 0 {
			return nil, 0, errBadQuery
		}
		cur++
		if n == 0 {
			if next < 0 {
				next = cur
			}
			length++
			if length > 255 {
				return nil, 0, errBadQuery
			}
			if !pointers {
				name = append(name, 0)
			}
			return name, next, nil
		}
		if int(n)+cur > len(msg) {
			return nil, 0, errBadQuery
		}
		length += int(n) + 1
		if length+1 > 255 {
			return nil, 0, errBadQuery
		}
		if !pointers {
			name = append(name, n)
			name = append(name, msg[cur:cur+int(n)]...)
		}
		cur += int(n)
	}
}

func parseRR(msg []byte, off int) (rrInfo, int, error) {
	var rr rrInfo
	_, off, err := parseName(msg, off, true)
	if err != nil || off+10 > len(msg) {
		return rr, 0, errBadQuery
	}
	rr.typ = binary.BigEndian.Uint16(msg[off : off+2])
	rr.ttlOffset = off + 4
	size := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
	rr.rdataStart = off + 10
	rr.rdataEnd = rr.rdataStart + size
	if rr.rdataEnd < rr.rdataStart || rr.rdataEnd > len(msg) {
		return rrInfo{}, 0, errBadQuery
	}
	return rr, rr.rdataEnd, nil
}

func lowerASCII(in []byte) []byte {
	out := make([]byte, len(in))
	for i, c := range in {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func validResponse(query queryInfo, msg []byte) bool {
	if len(msg) < dnsHeaderLen || msg[2]&0x80 == 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return false
	}
	name, end, err := parseName(msg, dnsHeaderLen, false)
	if err != nil || end+4 > len(msg) {
		return false
	}
	return string(lowerASCII(name)) == query.qname &&
		binary.BigEndian.Uint16(msg[end:end+2]) == query.qtype &&
		binary.BigEndian.Uint16(msg[end+2:end+4]) == query.qclass
}

func errorResponse(query []byte, questionEnd int, rcode byte) []byte {
	end := dnsHeaderLen
	qd := uint16(0)
	if questionEnd >= dnsHeaderLen && questionEnd <= len(query) {
		end = questionEnd
		qd = 1
	}
	msg := make([]byte, end)
	copy(msg, query[:end])
	msg[2] = 0x80 | query[2]&0x01
	msg[3] = query[3]&0x10 | rcode&0x0f
	binary.BigEndian.PutUint16(msg[4:6], qd)
	binary.BigEndian.PutUint16(msg[6:8], 0)
	binary.BigEndian.PutUint16(msg[8:10], 0)
	binary.BigEndian.PutUint16(msg[10:12], 0)
	return msg
}

func truncatedResponse(query []byte, info queryInfo) []byte {
	msg := errorResponse(query, info.questionEnd, 0)
	msg[2] |= 0x02
	return msg
}

// cacheTTL returns the bounded cache lifetime and all non-OPT RR positions.
func cacheTTL(msg []byte, minTTL, maxTTL uint32) (uint32, []rrInfo, bool) {
	if len(msg) < dnsHeaderLen {
		return 0, nil, false
	}
	rcode := msg[3] & 0x0f
	if rcode != 0 && rcode != 3 {
		return 0, nil, false
	}
	_, off, err := parseName(msg, dnsHeaderLen, false)
	if err != nil || off+4 > len(msg) {
		return 0, nil, false
	}
	off += 4
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	authority := int(binary.BigEndian.Uint16(msg[8:10]))
	additional := int(binary.BigEndian.Uint16(msg[10:12]))
	positions := make([]rrInfo, 0, min(answers+authority+additional, (len(msg)-off)/11))
	var soa *rrInfo
	ttl := uint32(math.MaxUint32)
	for i := 0; i < answers+authority+additional; i++ {
		rr, next, err := parseRR(msg, off)
		if err != nil {
			return 0, nil, false
		}
		positions = append(positions, rr)
		sectionRR := i < answers+authority
		if sectionRR && rcode == 0 {
			ttl = minUint32(ttl, binary.BigEndian.Uint32(msg[rr.ttlOffset:rr.ttlOffset+4]))
		}
		negative := rcode == 3 || rcode == 0 && answers == 0 // NXDOMAIN or NODATA (RFC 2308)
		if negative && i >= answers && i < answers+authority && rr.typ == 6 && soa == nil {
			r := rr
			soa = &r
		}
		off = next
	}
	if off != len(msg) {
		return 0, nil, false
	}
	if rcode == 3 {
		if soa == nil {
			return 0, nil, false
		}
		minimum, ok := soaMinimum(msg, *soa)
		if !ok {
			return 0, nil, false
		}
		ttl = minUint32(minimum, binary.BigEndian.Uint32(msg[soa.ttlOffset:soa.ttlOffset+4]))
	} else if answers+authority == 0 {
		return 0, nil, false
	} else if answers == 0 {
		// NODATA: the negative TTL is the SOA's own TTL capped by its MINIMUM, as for NXDOMAIN; without
		// an SOA (a referral, or a server that omits it) it is not cached at all (RFC 2308 section 5).
		if soa == nil {
			return 0, nil, false
		}
		if minimum, ok := soaMinimum(msg, *soa); ok {
			ttl = minUint32(ttl, minimum)
		}
	}
	if ttl < minTTL {
		ttl = minTTL
	}
	if ttl > maxTTL {
		ttl = maxTTL
	}
	return ttl, positions, ttl > 0
}

func soaMinimum(msg []byte, rr rrInfo) (uint32, bool) {
	_, off, err := parseName(msg, rr.rdataStart, true)
	if err != nil {
		return 0, false
	}
	_, off, err = parseName(msg, off, true)
	if err != nil || off+20 > rr.rdataEnd {
		return 0, false
	}
	return binary.BigEndian.Uint32(msg[off+16 : off+20]), true
}

func minUint32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}
