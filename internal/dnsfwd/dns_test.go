package dnsfwd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type testRR struct {
	name  string
	typ   uint16
	class uint16
	ttl   uint32
	data  []byte
}

func testName(name string) []byte {
	if name == "." || name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			panic("invalid test DNS label")
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func testQuery(id uint16, name string, qtype, qclass uint16) []byte {
	msg := make([]byte, dnsHeaderLen)
	binary.BigEndian.PutUint16(msg[:2], id)
	msg[2] = 1
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, testName(name)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[:2], qtype)
	binary.BigEndian.PutUint16(tail[2:], qclass)
	return append(msg, tail[:]...)
}

func testQueryEDNS(id uint16, name string, payload uint16, do bool) []byte {
	msg := testQuery(id, name, 1, 1)
	binary.BigEndian.PutUint16(msg[10:12], 1)
	msg = append(msg, 0)
	var opt [10]byte
	binary.BigEndian.PutUint16(opt[:2], 41)
	binary.BigEndian.PutUint16(opt[2:4], payload)
	if do {
		opt[6] = 0x80
	}
	return append(msg, opt[:]...)
}

func testResponse(query []byte, rcode byte, answers, authority []testRR) []byte {
	info, err := parseQuery(query)
	if err != nil {
		panic(err)
	}
	msg := append([]byte(nil), query[:info.questionEnd]...)
	msg[0], msg[1] = query[0], query[1]
	msg[2] = 0x80 | query[2]&1
	msg[3] = rcode
	binary.BigEndian.PutUint16(msg[6:8], uint16(len(answers)))
	binary.BigEndian.PutUint16(msg[8:10], uint16(len(authority)))
	binary.BigEndian.PutUint16(msg[10:12], 0)
	for _, rr := range append(append([]testRR(nil), answers...), authority...) {
		msg = append(msg, testRRBytes(rr)...)
	}
	return msg
}

func testRRBytes(rr testRR) []byte {
	if rr.class == 0 {
		rr.class = 1
	}
	out := testName(rr.name)
	var fixed [10]byte
	binary.BigEndian.PutUint16(fixed[:2], rr.typ)
	binary.BigEndian.PutUint16(fixed[2:4], rr.class)
	binary.BigEndian.PutUint32(fixed[4:8], rr.ttl)
	binary.BigEndian.PutUint16(fixed[8:10], uint16(len(rr.data)))
	out = append(out, fixed[:]...)
	return append(out, rr.data...)
}

func testA(name string, ttl uint32) testRR {
	return testRR{name: name, typ: 1, ttl: ttl, data: []byte{127, 0, 0, 1}}
}

func testSOA(name string, ttl, minimum uint32) testRR {
	data := testName("ns." + name)
	data = append(data, testName("hostmaster."+name)...)
	var fields [20]byte
	binary.BigEndian.PutUint32(fields[16:20], minimum)
	data = append(data, fields[:]...)
	return testRR{name: name, typ: 6, ttl: ttl, data: data}
}

func responseTTLs(t *testing.T, msg []byte) []uint32 {
	t.Helper()
	_, off, err := parseName(msg, dnsHeaderLen, false)
	if err != nil {
		t.Fatal(err)
	}
	off += 4
	count := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	var out []uint32
	for i := 0; i < count; i++ {
		rr, next, err := parseRR(msg, off)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, binary.BigEndian.Uint32(msg[rr.ttlOffset:rr.ttlOffset+4]))
		off = next
	}
	return out
}

type fakeResult struct {
	msg   []byte
	err   error
	block chan struct{}
}

type fakeExchanger struct {
	mu      sync.Mutex
	calls   int
	queries [][]byte
	results []fakeResult
	handler func(context.Context, []byte, int) ([]byte, error)
	closed  int
}

func (f *fakeExchanger) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	f.mu.Lock()
	index := f.calls
	f.calls++
	f.queries = append(f.queries, append([]byte(nil), query...))
	var result fakeResult
	if len(f.results) > 0 {
		resultIndex := index
		if resultIndex >= len(f.results) {
			resultIndex = len(f.results) - 1
		}
		result = f.results[resultIndex]
	}
	handler := f.handler
	f.mu.Unlock()
	if handler != nil {
		return handler(ctx, query, index)
	}
	if result.block != nil {
		select {
		case <-result.block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if result.err != nil {
		return nil, result.err
	}
	if result.msg != nil {
		return append([]byte(nil), result.msg...), nil
	}
	return testResponse(query, 0, []testRR{testA(strings.ToLower("example.com"), 60)}, nil), nil
}

func (f *fakeExchanger) Close() error {
	f.mu.Lock()
	f.closed++
	f.mu.Unlock()
	return nil
}

func (f *fakeExchanger) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func coreConfig(n int) Config {
	cfg := Config{Listen: "127.0.0.1:0", Timeout: time.Second, CacheEntries: -1}
	for i := 0; i < n; i++ {
		cfg.Upstreams = append(cfg.Upstreams, Upstream{Tag: fmt.Sprintf("u%d", i), Type: "udp", Addr: "127.0.0.1:53"})
	}
	return cfg
}

func newCoreServer(t *testing.T, cfg Config, fakes ...*fakeExchanger) *Server {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = time.Second
	}
	if len(cfg.Upstreams) == 0 {
		cfg.Upstreams = coreConfig(len(fakes)).Upstreams
	}
	exchangers := make([]Exchanger, len(fakes))
	for i := range fakes {
		exchangers[i] = fakes[i]
	}
	s, err := newServerWithExchangers(cfg, exchangers)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return s
}

func respondOK(query []byte) []byte {
	info, err := parseQuery(query)
	if err != nil {
		panic(err)
	}
	name := "example.com"
	if len(info.qname) > 1 {
		name = strings.TrimSuffix(wireNameString(info.qname), ".")
	}
	return testResponse(query, 0, []testRR{testA(name, 60)}, nil)
}

func wireNameString(wire string) string {
	var out strings.Builder
	for off := 0; off < len(wire); {
		n := int(wire[off])
		off++
		if n == 0 {
			break
		}
		out.WriteString(wire[off : off+n])
		out.WriteByte('.')
		off += n
	}
	return out.String()
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatal("condition was not met")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestQueryValidation(t *testing.T) {
	valid := testQuery(0x1234, "Example.COM", 1, 1)
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"response bit", func(q []byte) []byte { q[2] |= 0x80; return q }},
		{"opcode", func(q []byte) []byte { q[2] |= 0x08; return q }},
		{"question count", func(q []byte) []byte { binary.BigEndian.PutUint16(q[4:6], 2); return q }},
		{"compression pointer", func(q []byte) []byte {
			out := append([]byte(nil), q[:dnsHeaderLen]...)
			out = append(out, 0xc0, 0x0c)
			return append(out, q[len(q)-4:]...)
		}},
		{"overlong name", func(q []byte) []byte {
			out := append([]byte(nil), q[:dnsHeaderLen]...)
			for i, size := range []int{63, 63, 63, 62} {
				out = append(out, byte(size))
				for j := 0; j < size; j++ {
					out = append(out, byte('a'+i))
				}
			}
			out = append(out, 0)
			return append(out, q[len(q)-4:]...)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fake := &fakeExchanger{}
			s := newCoreServer(t, coreConfig(1), fake)
			query := test.mutate(append([]byte(nil), valid...))
			msg, err := s.Resolve(context.Background(), query)
			if err != nil {
				t.Fatal(err)
			}
			if binary.BigEndian.Uint16(msg[:2]) != 0x1234 || msg[3]&0x0f != 1 {
				t.Fatalf("got header %x, want FORMERR with preserved ID", msg[:4])
			}
			if fake.callCount() != 0 {
				t.Fatal("invalid query reached upstream")
			}
		})
	}

	s := newCoreServer(t, coreConfig(1), &fakeExchanger{})
	msg, err := s.Resolve(context.Background(), []byte{1, 2, 3})
	if !errors.Is(err, errShortQuery) || msg != nil {
		t.Fatalf("short query returned %x, %v", msg, err)
	}
}

func TestCacheKeyTTLAndLRU(t *testing.T) {
	now := time.Unix(1000, 0)
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		info, _ := parseQuery(query)
		name := strings.TrimSuffix(wireNameString(info.qname), ".")
		response := testResponse(query, 0, []testRR{testA(name, 100)}, []testRR{testA(name, 50)})
		return response, nil
	}}
	cfg := coreConfig(1)
	cfg.CacheEntries = 2
	cfg.MinTTL = 10
	cfg.MaxTTL = 40
	cfg.Now = func() time.Time { return now }
	s := newCoreServer(t, cfg, fake)

	first := testQuery(1, "ExAmPlE.CoM", 1, 1)
	if _, err := s.Resolve(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Second)
	second := testQuery(2, "example.com", 1, 1)
	msg, err := s.Resolve(context.Background(), second)
	if err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 1 || binary.BigEndian.Uint16(msg[:2]) != 2 {
		t.Fatalf("case-insensitive cache miss or wrong ID: calls=%d", fake.callCount())
	}
	ttls := responseTTLs(t, msg)
	if len(ttls) != 2 || ttls[0] != 85 || ttls[1] != 35 {
		t.Fatalf("aged TTLs = %v, want [85 35]", ttls)
	}
	if s.Stats().CacheHits != 1 {
		t.Fatal("cache hit was not counted")
	}

	for _, query := range [][]byte{
		testQuery(3, "example.com", 28, 1),
		testQuery(4, "example.com", 1, 3),
		testQueryEDNS(5, "example.com", 1232, true),
	} {
		if _, err := s.Resolve(context.Background(), query); err != nil {
			t.Fatal(err)
		}
	}
	if fake.callCount() != 4 {
		t.Fatalf("qtype/qclass/DO did not separate cache keys: %d calls", fake.callCount())
	}

	// The first key was most recently used before the three insertions; two entries remain.
	if _, err := s.Resolve(context.Background(), testQuery(6, "example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 5 {
		t.Fatalf("LRU entry was not evicted: %d calls", fake.callCount())
	}
}

func TestCacheExpiryNXDOMAINAndDisabled(t *testing.T) {
	now := time.Unix(2000, 0)
	fake := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return testResponse(query, 3, nil, []testRR{testSOA("example.com", 30, 90)}), nil
	}}
	cfg := coreConfig(1)
	cfg.CacheEntries = 8
	cfg.Now = func() time.Time { return now }
	s := newCoreServer(t, cfg, fake)
	query := testQuery(1, "example.com", 1, 1)
	if _, err := s.Resolve(context.Background(), query); err != nil {
		t.Fatal(err)
	}
	now = now.Add(10 * time.Second)
	msg, err := s.Resolve(context.Background(), testQuery(2, "example.com", 1, 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := responseTTLs(t, msg)[0]; got != 20 {
		t.Fatalf("NXDOMAIN aged SOA TTL = %d, want 20", got)
	}
	now = now.Add(21 * time.Second)
	if _, err := s.Resolve(context.Background(), testQuery(3, "example.com", 1, 1)); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 2 {
		t.Fatal("expired NXDOMAIN answer remained cached")
	}

	plain := &fakeExchanger{handler: func(_ context.Context, query []byte, _ int) ([]byte, error) {
		return testResponse(query, 0, []testRR{testA("example.com", 60)}, nil), nil
	}}
	disabled := newCoreServer(t, coreConfig(1), plain)
	for i := 0; i < 2; i++ {
		if _, err := disabled.Resolve(context.Background(), testQuery(uint16(i+10), "example.com", 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	if plain.callCount() != 2 || disabled.Stats().CacheHits != 0 {
		t.Fatal("disabled cache retained an answer")
	}
}
