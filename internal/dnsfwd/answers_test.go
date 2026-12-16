package dnsfwd

import (
	"context"
	"net/netip"
	"sync"
	"testing"
)

// OnAnswer hears each upstream answer once, with the dotted name and its A/AAAA addresses through a
// CNAME; a cached repeat is not told again, and a name with no address is not told at all.
func TestOnAnswerTellsUpstreamAnswers(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]netip.Addr{}
	calls := 0
	cfg := Config{CacheEntries: 64, OnAnswer: func(name string, addrs []netip.Addr) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		got[name] = addrs
	}}
	fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) {
		info, _ := parseQuery(q)
		switch dottedName(info.qname) {
		case "www.example.com":
			cname := testRR{name: "www.example.com", typ: 5, ttl: 60, data: testName("edge.example.net")}
			a := testRR{name: "edge.example.net", typ: 1, ttl: 60, data: []byte{203, 0, 113, 7}}
			return testResponse(q, 0, []testRR{cname, a}, nil), nil
		case "v6.example.com":
			return testResponse(q, 0, []testRR{testAAAA("v6.example.com", 60)}, nil), nil
		}
		return testResponse(q, 3, nil, nil), nil
	}}
	s := newCoreServer(t, cfg, fake)
	for _, q := range [][]byte{
		testQuery(1, "WWW.Example.com", 1, 1),
		testQuery(2, "www.example.com", 1, 1), // from the cache
		testQuery(3, "v6.example.com", 28, 1),
		testQuery(4, "missing.example.com", 1, 1),
	} {
		if _, err := s.Resolve(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("OnAnswer called %d times: %v", calls, got)
	}
	if a := got["www.example.com"]; len(a) != 1 || a[0] != netip.MustParseAddr("203.0.113.7") {
		t.Fatalf("www: %v", got)
	}
	if a := got["v6.example.com"]; len(a) != 1 || a[0] != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("v6: %v", got)
	}
}

func TestDottedName(t *testing.T) {
	for wire, want := range map[string]string{"\x03www\x07example\x03com\x00": "www.example.com", "\x00": "", "": "", "\x03abc": "abc"} {
		if got := dottedName(wire); got != want {
			t.Errorf("%q -> %q, want %q", wire, got, want)
		}
	}
}
