package dnsfwd

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestD1MalformedQueryMatrix(t *testing.T) {
	valid := testQuery(0x1234, "example.com", 1, 1)
	withHeader := func(body []byte) []byte {
		msg := append([]byte(nil), valid[:dnsHeaderLen]...)
		msg = append(msg, body...)
		return append(msg, valid[len(valid)-4:]...)
	}
	longLabel := withHeader(append([]byte{64}, make([]byte, 64)...))
	selfPointer := withHeader([]byte{0xc0, 0x0c})
	forwardPointer := withHeader([]byte{0xc0, 0x10})
	overlongName := testQuery(1, strings.Repeat("a.", 130)+"a", 1, 1)
	truncatedRR := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(truncatedRR[6:8], 1)
	pointerLoopRR := append([]byte(nil), valid...)
	binary.BigEndian.PutUint16(pointerLoopRR[10:12], 1)
	loopOffset := len(pointerLoopRR)
	pointerLoopRR = append(pointerLoopRR, 0xc0, byte(loopOffset))
	pointerLoopRR = append(pointerLoopRR, make([]byte, 10)...)
	duplicateOPT := testQueryEDNS(1, "example.com", 1232, false)
	duplicateOPT = append(duplicateOPT, duplicateOPT[len(duplicateOPT)-11:]...)
	binary.BigEndian.PutUint16(duplicateOPT[10:12], 2)

	tests := []struct {
		name  string
		query []byte
	}{
		{name: "truncated header", query: make([]byte, dnsHeaderLen-1)},
		{name: "zero questions", query: func() []byte { q := append([]byte(nil), valid...); binary.BigEndian.PutUint16(q[4:6], 0); return q }()},
		{name: "two questions", query: func() []byte { q := append([]byte(nil), valid...); binary.BigEndian.PutUint16(q[4:6], 2); return q }()},
		{name: "QR set", query: func() []byte { q := append([]byte(nil), valid...); q[2] |= 0x80; return q }()},
		{name: "nonzero opcode", query: func() []byte { q := append([]byte(nil), valid...); q[2] |= 0x08; return q }()},
		{name: "self pointer question", query: selfPointer},
		{name: "forward pointer question", query: forwardPointer},
		{name: "label over 63", query: longLabel},
		{name: "name over 255", query: overlongName},
		{name: "truncated answer record", query: truncatedRR},
		{name: "record pointer loop", query: pointerLoopRR},
		{name: "duplicate OPT", query: duplicateOPT},
		{name: "trailing garbage", query: append(append([]byte(nil), valid...), 0xff)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseQuery(test.query); err == nil {
				t.Fatalf("parseQuery accepted malformed %d-byte query", len(test.query))
			}
		})
	}
	if _, err := parseQuery(testQueryEDNS(1, "example.com", 1232, true)); err != nil {
		t.Fatalf("valid EDNS query rejected: %v", err)
	}
}

func TestBugD1_CacheTTLHeaderCountsAmplifyMemory(t *testing.T) {
	msg := testResponse(testQuery(1, "example.com", 1, 1), 0, nil, nil)
	binary.BigEndian.PutUint16(msg[6:8], ^uint16(0))
	binary.BigEndian.PutUint16(msg[8:10], ^uint16(0))
	binary.BigEndian.PutUint16(msg[10:12], ^uint16(0))

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, _, ok := cacheTTL(msg, 0, 86400)
	runtime.ReadMemStats(&after)
	if ok {
		t.Fatal("response with truncated records was cacheable")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("cacheTTL allocated %d bytes for a %d-byte hostile response", allocated, len(msg))
	}
}

func TestBugD1_CacheAccountingUndercountsRRInfo(t *testing.T) {
	entry := cacheEntry{key: "example.com", msg: make([]byte, 100), positions: make([]rrInfo, 128)}
	got := entry.size()
	want := len(entry.msg) + len(entry.key) + int(unsafe.Sizeof(rrInfo{}))*len(entry.positions)
	if got != want {
		t.Fatalf("cache entry accounts %d bytes, but answer/key/RR positions occupy %d bytes", got, want)
	}
}

func TestD1CNAMEAndTTLZeroHandling(t *testing.T) {
	now := time.Unix(10000, 0)
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		info, _ := parseQuery(query)
		if wireNameString(info.qname) == "zero.example.com." {
			return testResponse(query, 0, []testRR{testA("zero.example.com", 0)}, nil), nil
		}
		return testResponse(query, 0, []testRR{
			{name: "www.example.com", typ: 5, ttl: 120, data: testName("target.example.com")},
			testA("target.example.com", 30),
		}, nil), nil
	}}
	cfg := coreConfig(1)
	cfg.CacheEntries = 8
	cfg.MaxTTL = 60
	cfg.Now = func() time.Time { return now }
	s := newCoreServer(t, cfg, fake)

	zero := testQuery(1, "zero.example.com", 1, 1)
	for i := 0; i < 2; i++ {
		if _, err := s.Resolve(context.Background(), zero); err != nil {
			t.Fatal(err)
		}
	}
	if fake.callCount() != 2 {
		t.Fatalf("TTL-zero answer was cached: %d upstream calls", fake.callCount())
	}

	if _, err := s.Resolve(context.Background(), testQuery(2, "www.example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	msg, err := s.Resolve(context.Background(), testQuery(3, "WWW.EXAMPLE.COM", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 3 || binary.BigEndian.Uint16(msg[:2]) != 3 {
		t.Fatalf("CNAME cache miss or ID rewrite failed: calls=%d", fake.callCount())
	}
	ttls := responseTTLs(t, msg)
	if len(ttls) != 2 || ttls[0] != 110 || ttls[1] != 20 {
		t.Fatalf("aged CNAME-chain TTLs = %v, want [110 20]", ttls)
	}
	now = now.Add(21 * time.Second)
	if _, err := s.Resolve(context.Background(), testQuery(4, "www.example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 4 {
		t.Fatal("expired CNAME chain remained cached")
	}
}

func TestD1DedupReturnsCallerIDs(t *testing.T) {
	release := make(chan struct{})
	fake := &fakeExchanger{handler: func(ctx context.Context, query []byte, _ int) ([]byte, error) {
		select {
		case <-release:
			return respondOK(query), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	s := newCoreServer(t, coreConfig(1), fake)
	const callers = 16
	type result struct {
		id  int
		msg []byte
		err error
	}
	results := make(chan result, callers)
	for i := 0; i < callers; i++ {
		go func(id int) {
			msg, err := s.Resolve(context.Background(), testQuery(uint16(1000+id), "Example.COM", 1, 1))
			results <- result{id: id, msg: msg, err: err}
		}(i)
	}
	waitFor(t, func() bool { return fake.callCount() == 1 })
	waitFor(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, current := range s.flights {
			return current.waiters == callers-1
		}
		return false
	})
	close(release)
	seen := make(map[int]bool, callers)
	for i := 0; i < callers; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if got := int(binary.BigEndian.Uint16(r.msg[:2])); got != 1000+r.id {
			t.Fatalf("caller %d received response ID %d", r.id, got)
		}
		seen[r.id] = true
	}
	if len(seen) != callers || fake.callCount() != 1 {
		t.Fatalf("dedup results=%d upstream calls=%d", len(seen), fake.callCount())
	}
}

func TestD1TCPStalledHugeFrameTimesOut(t *testing.T) {
	s := newCoreServer(t, coreConfig(1), &fakeExchanger{})
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	_, addr := s.Addr()
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var header [2]byte
	binary.BigEndian.PutUint16(header[:], ^uint16(0))
	if _, err := conn.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := conn.SetReadDeadline(time.Now().Add(12 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, header[:]); err == nil {
		t.Fatal("stalled TCP client received a response")
	}
	if elapsed := time.Since(start); elapsed > 11500*time.Millisecond {
		t.Fatalf("stalled TCP body pinned its connection for %s", elapsed)
	}
}

func FuzzD1ParseQuery(f *testing.F) {
	f.Add(testQuery(1, "example.com", 1, 1))
	f.Add(testQueryEDNS(2, "example.com", 4096, true))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1})
	f.Add(make([]byte, dnsHeaderLen))
	f.Fuzz(func(t *testing.T, msg []byte) {
		info, err := parseQuery(msg)
		if err != nil {
			return
		}
		if info.questionEnd < dnsHeaderLen || info.questionEnd > len(msg) {
			t.Fatalf("invalid question end %d for %d bytes", info.questionEnd, len(msg))
		}
		_ = validResponse(info, msg)
	})
}
