package fakeip

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestAnswerABytes(t *testing.T) {
	query := makeTestQuery(dnsTypeA, false)
	reply, ok, err := Answer(query, netip.MustParseAddr("192.0.2.123"), 300)
	if err != nil || !ok {
		t.Fatalf("Answer = ok %v, err %v; want true, nil", ok, err)
	}
	expected := []byte{
		0x12, 0x34, 0x81, 0x80,
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00,
	}
	expected = append(expected, query[dnsHeaderLen:]...)
	expected = append(expected,
		0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x01, 0x2c,
		0x00, 0x04,
		192, 0, 2, 123,
	)
	if !bytes.Equal(reply, expected) {
		t.Fatalf("A reply bytes\n got: %x\nwant: %x", reply, expected)
	}
}

func TestAnswerAAAAAndHTTPSNODATA(t *testing.T) {
	for _, questionType := range []uint16{dnsTypeAAAA, dnsTypeHTTPS} {
		query := makeTestQuery(questionType, false)
		reply, ok, err := Answer(query, netip.MustParseAddr("192.0.2.123"), 300)
		if err != nil || !ok {
			t.Fatalf("Answer(type %d) = ok %v, err %v", questionType, ok, err)
		}
		expected := []byte{
			0x12, 0x34, 0x81, 0x80,
			0x00, 0x01, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00,
		}
		expected = append(expected, query[dnsHeaderLen:]...)
		if !bytes.Equal(reply, expected) {
			t.Fatalf("NODATA reply for type %d\n got: %x\nwant: %x", questionType, reply, expected)
		}
	}
}

func TestAnswerMXUnsupported(t *testing.T) {
	reply, ok, err := Answer(makeTestQuery(15, false), netip.MustParseAddr("192.0.2.123"), 300)
	if err != nil || ok || reply != nil {
		t.Fatalf("MX Answer = %x, %v, %v; want nil, false, nil", reply, ok, err)
	}
}

func TestAnswerEDNS(t *testing.T) {
	query := makeTestQuery(dnsTypeA, true)
	reply, ok, err := Answer(query, netip.MustParseAddr("192.0.2.123"), 300)
	if err != nil || !ok {
		t.Fatalf("Answer = ok %v, err %v", ok, err)
	}
	if got := binary.BigEndian.Uint16(reply[10:12]); got != 1 {
		t.Fatalf("ARCOUNT = %d; want 1", got)
	}
	expectedOPT := []byte{
		0x00,
		0x00, 0x29,
		0x04, 0xd0,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}
	if len(reply) < len(expectedOPT) || !bytes.Equal(reply[len(reply)-len(expectedOPT):], expectedOPT) {
		t.Fatalf("OPT suffix = %x; want %x", reply, expectedOPT)
	}
}

func TestAnswerMalformedQuery(t *testing.T) {
	noQuestion := makeTestQuery(dnsTypeA, false)
	binary.BigEndian.PutUint16(noQuestion[4:6], 0)
	twoQuestions := makeTestQuery(dnsTypeA, false)
	binary.BigEndian.PutUint16(twoQuestions[4:6], 2)
	truncatedQuestion := makeTestQuery(dnsTypeA, false)
	truncatedQuestion = truncatedQuestion[:len(truncatedQuestion)-1]
	truncatedName := makeTestQuery(dnsTypeA, false)
	truncatedName = truncatedName[:15]
	truncatedOPT := makeTestQuery(dnsTypeA, true)
	truncatedOPT = truncatedOPT[:len(truncatedOPT)-1]

	tests := []struct {
		name  string
		query []byte
	}{
		{name: "short header", query: make([]byte, dnsHeaderLen-1)},
		{name: "no question", query: noQuestion},
		{name: "two questions", query: twoQuestions},
		{name: "truncated name", query: truncatedName},
		{name: "truncated question", query: truncatedQuestion},
		{name: "truncated OPT", query: truncatedOPT},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, ok, err := Answer(test.query, netip.MustParseAddr("192.0.2.123"), 300)
			if err == nil || ok {
				t.Fatalf("Answer = ok %v, err %v; want false and an error", ok, err)
			}
		})
	}
}

func makeTestQuery(questionType uint16, edns bool) []byte {
	query := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(query[0:2], 0x1234)
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	if edns {
		binary.BigEndian.PutUint16(query[10:12], 1)
	}
	query = append(query,
		3, 'w', 'w', 'w',
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
		3, 'c', 'o', 'm',
		0,
	)
	query = appendTestUint16(query, questionType)
	query = appendTestUint16(query, 1)
	if edns {
		query = append(query, 0)
		query = appendTestUint16(query, dnsTypeOPT)
		query = appendTestUint16(query, 4096)
		query = append(query, 0, 0, 0, 0)
		query = appendTestUint16(query, 0)
	}
	return query
}

func appendTestUint16(dst []byte, value uint16) []byte {
	var encoded [2]byte
	binary.BigEndian.PutUint16(encoded[:], value)
	return append(dst, encoded[:]...)
}

func TestQuestionQueryAndAnswerAddrs(t *testing.T) {
	q, err := Query("Api.Example.COM", 0x1234, dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	name, qtype, err := Question(q)
	if err != nil || name != "api.example.com" || qtype != dnsTypeA {
		t.Fatalf("Question = %q %d %v", name, qtype, err)
	}
	fake := netip.MustParseAddr("198.18.0.7")
	reply, ok, err := Answer(q, fake, 300)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	addrs, rcode, ttl, err := AnswerAddrs(reply)
	if err != nil || rcode != 0 || len(addrs) != 1 || addrs[0] != fake || ttl != 300 {
		t.Fatalf("AnswerAddrs = %v %d %d %v", addrs, rcode, ttl, err)
	}
	if _, err := Query("bad..name", 1, dnsTypeA); err == nil {
		t.Fatal("an empty label must be refused")
	}
	if _, _, _, err := AnswerAddrs(q); err == nil {
		t.Fatal("a query is not a reply")
	}
}
