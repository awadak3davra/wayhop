package dnsfwd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func testAAAA(name string, ttl uint32) testRR {
	return testRR{name: name, typ: typeAAAA, ttl: ttl, data: net.ParseIP("2001:db8::1").To16()}
}

// strategyUpstreamReply is what the fake resolver answers: the address asked for, an address of the
// other family in the additional section, and for AAAA an SOA as well (a negative-caching hint to keep).
func strategyUpstreamReply(query []byte) []byte {
	info, err := parseQuery(query)
	if err != nil {
		panic(err)
	}
	name := strings.TrimSuffix(wireNameString(info.qname), ".")
	var answer, extra testRR
	var authority []testRR
	switch info.qtype {
	case typeAAAA:
		answer, extra = testAAAA(name, 60), testA(name, 60)
		authority = []testRR{testSOA("example.com", 300, 120)}
	default:
		answer, extra = testA(name, 60), testAAAA(name, 60)
	}
	msg := testResponse(query, 0, []testRR{answer}, authority)
	binary.BigEndian.PutUint16(msg[10:12], 1)
	return append(msg, testRRBytes(extra)...)
}

// strategySections counts the records of each type in each section of msg.
func strategySections(t *testing.T, msg []byte) (rcode byte, answer, authority, additional map[uint16]int) {
	t.Helper()
	_, off, err := parseName(msg, dnsHeaderLen, true)
	if err != nil {
		t.Fatalf("question: %v", err)
	}
	off += 4
	sections := []map[uint16]int{{}, {}, {}}
	for s, count := range []int{int(binary.BigEndian.Uint16(msg[6:8])), int(binary.BigEndian.Uint16(msg[8:10])), int(binary.BigEndian.Uint16(msg[10:12]))} {
		for i := 0; i < count; i++ {
			rr, next, err := parseRR(msg, off)
			if err != nil {
				t.Fatalf("record %d of section %d: %v", i, s, err)
			}
			sections[s][rr.typ]++
			off = next
		}
	}
	if off != len(msg) {
		t.Fatalf("%d trailing bytes", len(msg)-off)
	}
	return msg[3] & 0x0f, sections[0], sections[1], sections[2]
}

func TestStrategyFiltersTheOtherFamily(t *testing.T) {
	cases := []struct {
		strategy                   string
		qtype                      uint16
		wantAnswer, wantAdditional map[uint16]int
		wantSOA                    int
	}{
		// The family left out is answered locally: empty, nothing from the upstream.
		{StrategyIPv4Only, typeAAAA, map[uint16]int{}, map[uint16]int{}, 0},
		{StrategyIPv4Only, typeA, map[uint16]int{typeA: 1}, map[uint16]int{}, 0},
		{StrategyIPv6Only, typeA, map[uint16]int{}, map[uint16]int{}, 0},
		{StrategyIPv6Only, typeAAAA, map[uint16]int{typeAAAA: 1}, map[uint16]int{}, 1},
	}
	for _, c := range cases {
		fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) { return strategyUpstreamReply(q), nil }}
		cfg := coreConfig(1)
		cfg.Strategy = c.strategy
		s := newCoreServer(t, cfg, fake)
		reply, err := s.Resolve(context.Background(), testQuery(7, "www.example.com", c.qtype, 1))
		if err != nil {
			t.Fatal(err)
		}
		rcode, answer, authority, additional := strategySections(t, reply)
		if rcode != 0 || !mapsEqual(answer, c.wantAnswer) || !mapsEqual(additional, c.wantAdditional) || authority[6] != c.wantSOA {
			t.Errorf("%s qtype %d: rcode=%d answer=%v authority=%v additional=%v", c.strategy, c.qtype, rcode, answer, authority, additional)
		}
		if binary.BigEndian.Uint16(reply[:2]) != 7 {
			t.Errorf("%s: the reply lost the client's ID", c.strategy)
		}
	}
}

func mapsEqual(a, b map[uint16]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// prefer_* (and no strategy) pass the upstream's answer through byte for byte.
func TestStrategyPreferPassesThrough(t *testing.T) {
	for _, strategy := range []string{"", StrategyPreferIPv4, StrategyPreferIPv6} {
		for _, qtype := range []uint16{typeA, typeAAAA} {
			fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) { return strategyUpstreamReply(q), nil }}
			cfg := coreConfig(1)
			cfg.Strategy = strategy
			s := newCoreServer(t, cfg, fake)
			query := testQuery(9, "www.example.com", qtype, 1)
			reply, err := s.Resolve(context.Background(), query)
			if err != nil {
				t.Fatal(err)
			}
			if want := strategyUpstreamReply(query); !bytes.Equal(reply, want) {
				t.Errorf("strategy %q qtype %d changed the reply", strategy, qtype)
			}
		}
	}
}

// A query for the family left out is answered NODATA locally, whatever the upstream would have said:
// no upstream call, NOERROR, the client's ID and question (its own spelling) echoed, nothing else.
// The other family still goes upstream.
func TestStrategyDroppedQueryAnsweredLocally(t *testing.T) {
	for _, c := range []struct {
		strategy      string
		dropped, kept uint16
	}{
		{StrategyIPv4Only, typeAAAA, typeA},
		{StrategyIPv6Only, typeA, typeAAAA},
	} {
		for _, upstreamRcode := range []byte{0, 2, 3} {
			fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) {
				if upstreamRcode == 0 {
					return strategyUpstreamReply(q), nil
				}
				return testResponse(q, upstreamRcode, nil, []testRR{testSOA("example.com", 300, 60)}), nil
			}}
			cfg := coreConfig(1)
			cfg.CacheEntries = 16
			cfg.Strategy = c.strategy
			s := newCoreServer(t, cfg, fake)
			query := testQuery(0x1234, "WwW.ExAmPlE.com", c.dropped, 1)
			reply, err := s.Resolve(context.Background(), query)
			if err != nil {
				t.Fatal(err)
			}
			rcode, answer, authority, additional := strategySections(t, reply)
			if rcode != 0 || len(answer)+len(authority)+len(additional) != 0 {
				t.Errorf("%s/%d: rcode=%d answer=%v authority=%v additional=%v", c.strategy, upstreamRcode, rcode, answer, authority, additional)
			}
			info, _ := parseQuery(query)
			if !bytes.Equal(reply[:2], query[:2]) || binary.BigEndian.Uint16(reply[4:6]) != 1 ||
				!bytes.Equal(reply[dnsHeaderLen:], query[dnsHeaderLen:info.questionEnd]) {
				t.Errorf("%s: the reply does not echo the client's ID and question", c.strategy)
			}
			if reply[2]&0x80 == 0 || reply[3]&0x80 == 0 {
				t.Errorf("%s: QR/RA not set: %#x %#x", c.strategy, reply[2], reply[3])
			}
			if n := fake.callCount(); n != 0 {
				t.Errorf("%s: %d upstream calls for the dropped family, want none", c.strategy, n)
			}
			if _, err := s.Resolve(context.Background(), testQuery(2, "www.example.com", c.kept, 1)); err != nil {
				t.Fatal(err)
			}
			if n := fake.callCount(); n != 1 {
				t.Errorf("%s: the kept family made %d upstream calls, want 1", c.strategy, n)
			}
		}
	}
}

// Without an address-family-only strategy, AAAA and A both go upstream as asked.
func TestStrategyNoneAsksUpstreamForBothFamilies(t *testing.T) {
	for _, strategy := range []string{"", StrategyPreferIPv4, StrategyPreferIPv6} {
		fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) { return strategyUpstreamReply(q), nil }}
		cfg := coreConfig(1)
		cfg.Strategy = strategy
		s := newCoreServer(t, cfg, fake)
		for _, qtype := range []uint16{typeA, typeAAAA} {
			if _, err := s.Resolve(context.Background(), testQuery(3, "www.example.com", qtype, 1)); err != nil {
				t.Fatal(err)
			}
		}
		if n := fake.callCount(); n != 2 {
			t.Errorf("strategy %q: %d upstream calls, want 2", strategy, n)
		}
	}
}

// The cache keeps the filtered reply: a second query does not bring the other family back.
func TestStrategyCachedReplyIsFiltered(t *testing.T) {
	fake := &fakeExchanger{handler: func(_ context.Context, q []byte, _ int) ([]byte, error) { return strategyUpstreamReply(q), nil }}
	cfg := coreConfig(1)
	cfg.CacheEntries = 16
	cfg.Strategy = StrategyIPv4Only
	s := newCoreServer(t, cfg, fake)
	for i := 0; i < 2; i++ {
		reply, err := s.Resolve(context.Background(), testQuery(uint16(i+1), "www.example.com", typeA, 1))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, additional := strategySections(t, reply); additional[typeAAAA] != 0 {
			t.Fatalf("query %d carried an AAAA", i)
		}
	}
	if fake.callCount() != 1 {
		t.Fatalf("upstream calls = %d, want the second answered from the cache", fake.callCount())
	}
}

// Names compressed into a record that is removed are written out in full, so the records after it
// still read the right names.
func TestFilterRecordsExpandsCompressedNames(t *testing.T) {
	query := testQuery(5, "www.example.com", typeAAAA, 1)
	msg := append([]byte(nil), query...)
	msg[2] = 0x81
	binary.BigEndian.PutUint16(msg[6:8], 2) // CNAME, AAAA
	binary.BigEndian.PutUint16(msg[8:10], 1)
	rr := func(owner []byte, typ uint16, rdata []byte) []byte {
		out := append([]byte(nil), owner...)
		var fixed [10]byte
		binary.BigEndian.PutUint16(fixed[:2], typ)
		binary.BigEndian.PutUint16(fixed[2:4], 1)
		binary.BigEndian.PutUint32(fixed[4:8], 60)
		binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rdata)))
		return append(append(out, fixed[:]...), rdata...)
	}
	ptr := func(off int) []byte { return []byte{0xc0 | byte(off>>8), byte(off)} }
	// CNAME www.example.com (pointer to the question) -> edge.cdn.example.net, written in full.
	cnameRData := testName("edge.cdn.example.net")
	msg = append(msg, rr(ptr(dnsHeaderLen), 5, cnameRData)...)
	targetOff := len(msg) - len(cnameRData) // edge.cdn.example.net in the CNAME's data
	msg = append(msg, rr(ptr(targetOff), typeAAAA, net.ParseIP("2001:db8::2").To16())...)
	// The SOA of cdn.example.net points into the CNAME's data, which the filter removes.
	soa := append(append([]byte(nil), ptr(targetOff+5)...), ptr(targetOff+5)...)
	soa = append(soa, make([]byte, 20)...)
	binary.BigEndian.PutUint32(soa[len(soa)-4:], 30)
	msg = append(msg, rr(ptr(targetOff+5), 6, soa)...)

	out, err := filterRecords(msg, typeAAAA, true)
	if err != nil {
		t.Fatal(err)
	}
	rcode, answer, authority, _ := strategySections(t, out)
	if rcode != 0 || len(answer) != 0 || authority[6] != 1 {
		t.Fatalf("answer=%v authority=%v", answer, authority)
	}
	_, off, _ := parseName(out, dnsHeaderLen, true)
	owner, _, err := expandName(out, off+4)
	if err != nil || !bytes.Equal(owner, testName("cdn.example.net")) {
		t.Fatalf("SOA owner = %q (%v)", owner, err)
	}
	if ttl, _, ok := cacheTTL(out, 0, 3600); !ok || ttl != 30 {
		t.Fatalf("negative TTL of the filtered reply = %d %v, want the SOA minimum", ttl, ok)
	}
	// Nothing to remove: the reply is returned as it came.
	if same, err := filterRecords(msg, typeA, false); err != nil || !bytes.Equal(same, msg) {
		t.Fatalf("an untouched reply was rewritten (%v)", err)
	}
}

func TestStrategyValidation(t *testing.T) {
	cfg := coreConfig(1)
	cfg.Strategy = "ipv5_only"
	if _, err := newServerWithExchangers(cfg, []Exchanger{&fakeExchanger{}}); err == nil {
		t.Fatal("an unknown strategy must be refused")
	}
	cfg.Strategy = " IPv4_Only "
	s, err := newServerWithExchangers(cfg, []Exchanger{&fakeExchanger{}})
	if err != nil || s.cfg.Strategy != StrategyIPv4Only {
		t.Fatalf("strategy = %q (%v)", s.cfg.Strategy, err)
	}
	_ = s.Close()
}

// The whole path: a client over UDP and over TCP, the forwarder, and a real DoH or DoT upstream.
func TestStrategyOverTheListenersWithEncryptedUpstreams(t *testing.T) {
	certificate, pool := testCertificate(t)
	doh := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(strategyUpstreamReply(body))
	}))
	doh.TLS = &tls.Config{Certificates: []tls.Certificate{certificate}}
	doh.StartTLS()
	defer doh.Close()

	dot, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	defer dot.Close()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := dot.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				for {
					query, err := rtReadFrame(conn)
					if err != nil {
						return
					}
					if rtWriteFrame(conn, strategyUpstreamReply(query)) != nil {
						return
					}
				}
			}()
		}
	}()

	oldRoots := testRootCAs
	testRootCAs = pool
	defer func() { testRootCAs = oldRoots }()
	upstreams := map[string]Upstream{
		"doh": {Tag: "doh", Type: "https", Addr: strings.TrimPrefix(doh.URL, "https://"), SNI: "localhost"},
		"dot": {Tag: "dot", Type: "tls", Addr: dot.Addr().String(), SNI: "localhost"},
	}
	for name, up := range upstreams {
		t.Run(name, func(t *testing.T) {
			s, err := New(Config{Listen: "127.0.0.1:0", Upstreams: []Upstream{up}, Timeout: 3 * time.Second,
				CacheEntries: -1, Strategy: StrategyIPv4Only})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			udpAddr, tcpAddr := s.Addr()
			ask := map[string]func([]byte) []byte{
				"udp": func(q []byte) []byte {
					conn, err := net.Dial("udp", udpAddr.String())
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					if _, err := conn.Write(q); err != nil {
						t.Fatal(err)
					}
					buf := make([]byte, 4096)
					n, err := conn.Read(buf)
					if err != nil {
						t.Fatal(err)
					}
					return buf[:n]
				},
				"tcp": func(q []byte) []byte {
					conn, err := net.Dial("tcp", tcpAddr.String())
					if err != nil {
						t.Fatal(err)
					}
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					if err := rtWriteFrame(conn, q); err != nil {
						t.Fatal(err)
					}
					reply, err := rtReadFrame(conn)
					if err != nil {
						t.Fatal(err)
					}
					return reply
				},
			}
			for transport, send := range ask {
				rcode, answer, authority, _ := strategySections(t, send(testQuery(0x4242, "www.example.com", typeAAAA, 1)))
				if rcode != 0 || len(answer) != 0 || len(authority) != 0 {
					t.Errorf("%s AAAA: rcode=%d answer=%v authority=%v", transport, rcode, answer, authority)
				}
				rcode, answer, _, additional := strategySections(t, send(testQuery(0x4343, "www.example.com", typeA, 1)))
				if rcode != 0 || answer[typeA] != 1 || additional[typeAAAA] != 0 {
					t.Errorf("%s A: rcode=%d answer=%v additional=%v", transport, rcode, answer, additional)
				}
			}
		})
	}
}
