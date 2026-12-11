package dnsfwd

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// The DNS plane's address-family strategy (model.DNS.Strategy), which the core applies as its DNS
// block's "strategy" (generator.dnsBlock) and this forwarder applies to the answers it relays, so a
// plane carried by WayHop's own resolver keeps the family the operator chose:
//
//   - ipv4_only: a query for AAAA is answered NOERROR (NXDOMAIN when the upstream says the name does
//     not exist) with an empty answer section; the upstream's authority section stays, so its SOA
//     still gives the client a negative-caching time, and nothing when the upstream could not be
//     reached (the query wanted nothing the plane would hand out). Every other answer loses its AAAA
//     records, in the answer and the additional section.
//   - ipv6_only: the same for A.
//   - prefer_ipv4, prefer_ipv6: passed through unchanged. They order the two families for a resolver
//     that looks a name up for itself (the core dialling a domain); a client asks for A and AAAA in
//     separate queries, and each is answered as asked. The core does the same for a client's query.
//
// A reply this cannot rewrite safely (a record type whose data may hold a compressed name it does not
// know how to expand) is replaced by an empty NOERROR: no address of the family left out reaches the
// client either way.

// Strategy values (model.DNS.Strategy).
const (
	StrategyIPv4Only   = "ipv4_only"
	StrategyIPv6Only   = "ipv6_only"
	StrategyPreferIPv4 = "prefer_ipv4"
	StrategyPreferIPv6 = "prefer_ipv6"
)

const (
	typeA    = 1
	typeAAAA = 28
)

// normalizeStrategy validates a Config.Strategy.
func normalizeStrategy(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "", StrategyIPv4Only, StrategyIPv6Only, StrategyPreferIPv4, StrategyPreferIPv6:
		return s, nil
	}
	return "", fmt.Errorf("dnsfwd: unknown strategy %q", s)
}

// droppedType is the record type the strategy leaves out, 0 for none.
func droppedType(strategy string) uint16 {
	switch strategy {
	case StrategyIPv4Only:
		return typeAAAA
	case StrategyIPv6Only:
		return typeA
	}
	return 0
}

// applyStrategy is the reply to send for query after the strategy: msg itself when it carries nothing
// to leave out. msg is never modified.
func applyStrategy(strategy string, query []byte, info queryInfo, msg []byte) []byte {
	drop := droppedType(strategy)
	if drop == 0 || len(msg) < dnsHeaderLen {
		return msg
	}
	if info.qtype == drop {
		if rcode := msg[3] & 0x0f; rcode != 0 && rcode != 3 {
			// The upstreams failed (SERVFAIL): the query asked for nothing the plane hands out.
			return emptyAnswer(query, info)
		}
	}
	out, err := filterRecords(msg, drop, info.qtype == drop)
	if err != nil {
		return emptyAnswer(query, info)
	}
	return out
}

// emptyAnswer is NOERROR with the question and nothing else.
func emptyAnswer(query []byte, info queryInfo) []byte {
	return errorResponse(query, info.questionEnd, 0)
}

var errNoRewrite = errors.New("dnsfwd: reply cannot be rewritten")

// filterRecords returns msg without the answer and additional records of type drop, and with no answer
// records at all when emptyAnswers. msg is returned as is when nothing is removed; otherwise the reply
// is rebuilt with every name written out in full, since removing a record moves the names later
// records may point at.
func filterRecords(msg []byte, drop uint16, emptyAnswers bool) ([]byte, error) {
	if binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return nil, errNoRewrite
	}
	_, off, err := parseName(msg, dnsHeaderLen, true)
	if err != nil || off+4 > len(msg) {
		return nil, errNoRewrite
	}
	questionEnd := off + 4
	counts := [3]int{
		int(binary.BigEndian.Uint16(msg[6:8])),
		int(binary.BigEndian.Uint16(msg[8:10])),
		int(binary.BigEndian.Uint16(msg[10:12])),
	}
	type record struct {
		section int
		start   int
		rr      rrInfo
	}
	records := make([]record, 0, counts[0]+counts[1]+counts[2])
	removed := 0
	off = questionEnd
	for section, n := range counts {
		for i := 0; i < n; i++ {
			rr, next, err := parseRR(msg, off)
			if err != nil {
				return nil, errNoRewrite
			}
			records = append(records, record{section: section, start: off, rr: rr})
			if dropRecord(section, rr.typ, drop, emptyAnswers) {
				removed++
			}
			off = next
		}
	}
	if off != len(msg) {
		return nil, errNoRewrite
	}
	if removed == 0 {
		return msg, nil
	}
	question, _, err := expandName(msg, dnsHeaderLen)
	if err != nil {
		return nil, errNoRewrite
	}
	out := make([]byte, dnsHeaderLen, len(msg)+64)
	copy(out, msg[:dnsHeaderLen])
	out = append(out, question...)
	out = append(out, msg[questionEnd-4:questionEnd]...)
	var kept [3]uint16
	for _, r := range records {
		if dropRecord(r.section, r.rr.typ, drop, emptyAnswers) {
			continue
		}
		owner, _, err := expandName(msg, r.start)
		if err != nil {
			return nil, errNoRewrite
		}
		rdata, err := expandRData(msg, r.rr)
		if err != nil || len(rdata) > 0xffff {
			return nil, errNoRewrite
		}
		out = append(out, owner...)
		out = append(out, msg[r.rr.ttlOffset-4:r.rr.ttlOffset+4]...) // type, class, TTL
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
		kept[r.section]++
	}
	binary.BigEndian.PutUint16(out[6:8], kept[0])
	binary.BigEndian.PutUint16(out[8:10], kept[1])
	binary.BigEndian.PutUint16(out[10:12], kept[2])
	return out, nil
}

// dropRecord says whether a record of typ in section (0 answer, 1 authority, 2 additional) goes.
func dropRecord(section int, typ, drop uint16, emptyAnswers bool) bool {
	switch section {
	case 0:
		return emptyAnswers || typ == drop
	case 2:
		return typ == drop
	}
	return false
}

// expandName is the name at off in wire form with every compression pointer followed, and the first
// byte after it in msg.
func expandName(msg []byte, off int) ([]byte, int, error) {
	// parseName has checked every bound and pointer on this walk.
	_, next, err := parseName(msg, off, true)
	if err != nil {
		return nil, 0, err
	}
	var name []byte
	cur := off
	for jumps := 0; ; {
		n := msg[cur]
		if n&0xc0 == 0xc0 {
			cur = int(n&0x3f)<<8 | int(msg[cur+1])
			if jumps++; jumps > maxNameJumps {
				return nil, 0, errBadQuery
			}
			continue
		}
		name = append(name, msg[cur:cur+1+int(n)]...)
		if n == 0 {
			return name, next, nil
		}
		cur += 1 + int(n)
	}
}

// expandRData is rr's data with the names in it written out in full: the types RFC 1035 lets a
// server compress, and those RFC 3597 section 4 says a receiver must expect compressed. Any other
// type is copied as is; RFC 3597 forbids compressing it. The few types whose names sit behind
// variable fields (NAPTR, SIG, NXT, PX, KX) are refused rather than guessed at.
func expandRData(msg []byte, rr rrInfo) ([]byte, error) {
	data := msg[rr.rdataStart:rr.rdataEnd]
	var prefix, names int
	switch rr.typ {
	case 2, 3, 4, 5, 7, 8, 9, 12, 39: // NS MD MF CNAME MB MG MR PTR DNAME
		names = 1
	case 6: // SOA: two names, then 20 bytes
		names = 2
	case 14, 17: // MINFO, RP
		names = 2
	case 15, 18, 21: // MX, AFSDB, RT: a 16-bit preference, then a name
		prefix, names = 2, 1
	case 33: // SRV: priority, weight, port, then a name
		prefix, names = 6, 1
	case 24, 26, 30, 35, 36:
		return nil, errNoRewrite
	default:
		return data, nil
	}
	if len(data) < prefix {
		return nil, errNoRewrite
	}
	out := append([]byte(nil), data[:prefix]...)
	off := rr.rdataStart + prefix
	for i := 0; i < names; i++ {
		name, next, err := expandName(msg, off)
		if err != nil || next > rr.rdataEnd {
			return nil, errNoRewrite
		}
		out = append(out, name...)
		off = next
	}
	return append(out, msg[off:rr.rdataEnd]...), nil
}
