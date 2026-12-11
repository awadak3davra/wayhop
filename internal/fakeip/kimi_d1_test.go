package fakeip

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestD1DNSHelperRoundTrip(t *testing.T) {
	query, err := Query("Api.Example.COM", 0x1234, dnsTypeA)
	if err != nil {
		t.Fatal(err)
	}
	name, qtype, err := Question(query)
	if err != nil || name != "api.example.com" || qtype != dnsTypeA {
		t.Fatalf("Question = %q, %d, %v", name, qtype, err)
	}
	fake := netip.MustParseAddr("198.18.0.7")
	reply, ok, err := Answer(query, fake, 300)
	if err != nil || !ok {
		t.Fatalf("Answer = %v, %v", ok, err)
	}
	addrs, rcode, ttl, err := AnswerAddrs(reply)
	if err != nil || rcode != 0 || ttl != 300 || len(addrs) != 1 || addrs[0] != fake {
		t.Fatalf("AnswerAddrs = %v, %d, %d, %v", addrs, rcode, ttl, err)
	}
}

func TestBugD1_QueryAllowsOverlongName(t *testing.T) {
	name := strings.Repeat("a.", 130) + "a"
	query, err := Query(name, 1, dnsTypeA)
	if err == nil {
		t.Fatalf("Query accepted a %d-character DNS name and produced %d wire bytes", len(name), len(query))
	}
}

func TestBugD1_AnswerAcceptsMalformedQueries(t *testing.T) {
	valid := makeTestQuery(dnsTypeA, false)
	duplicateOPT := makeTestQuery(dnsTypeA, true)
	duplicateOPT = append(duplicateOPT, duplicateOPT[len(duplicateOPT)-11:]...)
	binary.BigEndian.PutUint16(duplicateOPT[10:12], 2)
	pointerLoop := append([]byte(nil), valid[:dnsHeaderLen]...)
	pointerLoop = append(pointerLoop, 0xc0, 0x0c)
	pointerLoop = append(pointerLoop, valid[len(valid)-4:]...)
	tests := []struct {
		name  string
		query []byte
	}{
		{name: "trailing garbage", query: append(append([]byte(nil), valid...), 0xff)},
		{name: "QR set", query: func() []byte { q := append([]byte(nil), valid...); q[2] |= 0x80; return q }()},
		{name: "nonzero opcode", query: func() []byte { q := append([]byte(nil), valid...); q[2] |= 0x08; return q }()},
		{name: "duplicate OPT", query: duplicateOPT},
		{name: "question pointer loop", query: pointerLoop},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply, ok, err := Answer(test.query, netip.MustParseAddr("198.18.0.1"), 60)
			if err == nil || ok {
				t.Fatalf("Answer accepted malformed query: ok=%v err=%v reply=%x", ok, err, reply)
			}
		})
	}
}

func TestBugD1_AnswerAddrsAcceptsTruncatedQuestion(t *testing.T) {
	reply := make([]byte, dnsHeaderLen)
	reply[2] = 0x80
	binary.BigEndian.PutUint16(reply[4:6], 1)
	reply = append(reply, 0) // root owner, but no QTYPE or QCLASS
	if _, _, _, err := AnswerAddrs(reply); err == nil {
		t.Fatal("AnswerAddrs accepted a question without QTYPE and QCLASS")
	}
}

func TestD1PoolWraparoundSkipsLiveAddresses(t *testing.T) {
	p, err := New(Config{Prefix: netip.MustParsePrefix("198.18.0.0/29"), Max: 6})
	if err != nil {
		t.Fatal(err)
	}
	assigned := make([]Entry, 0, 6)
	for i := 0; i < 6; i++ {
		e, created, _ := p.Assign(fmt.Sprintf("n%d.example", i), "test")
		if !created {
			t.Fatalf("initial assignment %d was not created", i)
		}
		assigned = append(assigned, e)
	}
	if _, ok := p.Remove("n2.example"); !ok {
		t.Fatal("Remove(n2) failed")
	}
	if _, ok := p.Remove("n4.example"); !ok {
		t.Fatal("Remove(n4) failed")
	}
	first, created, _ := p.Assign("n6.example", "test")
	if !created || first.Fake != assigned[2].Fake {
		t.Fatalf("first wrapped allocation = %s, %v; want %s", first.Fake, created, assigned[2].Fake)
	}
	second, created, _ := p.Assign("n7.example", "test")
	if !created || second.Fake != assigned[4].Fake {
		t.Fatalf("second wrapped allocation = %s, %v; want %s", second.Fake, created, assigned[4].Fake)
	}
	seen := make(map[netip.Addr]string)
	for _, e := range p.Entries() {
		if previous, exists := seen[e.Fake]; exists {
			t.Fatalf("fake %s maps to both %q and %q", e.Fake, previous, e.Name)
		}
		seen[e.Fake] = e.Name
		byFake, ok := p.ByFake(e.Fake)
		if !ok || byFake.Name != e.Name {
			t.Fatalf("ByFake(%s) = %+v, %v; want %q", e.Fake, byFake, ok, e.Name)
		}
	}
}

func TestD1PoolSaveLoadAndInjectedExpiry(t *testing.T) {
	now := time.Unix(100000, 0)
	cfg := Config{
		Prefix:  netip.MustParsePrefix("198.18.0.0/24"),
		Max:     4,
		IdleTTL: time.Minute,
		Now:     func() time.Time { return now },
	}
	source, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	alpha, _, _ := source.Assign("Alpha.EXAMPLE.", "")
	source.SetReal(alpha.Name, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	now = now.Add(time.Second)
	beta, _, _ := source.Assign("beta.example", "zone")
	now = now.Add(time.Second)
	if !source.Touch(alpha.Fake) {
		t.Fatal("Touch(alpha) failed")
	}
	var snapshot bytes.Buffer
	if err := source.Save(&snapshot); err != nil {
		t.Fatal(err)
	}
	restored, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantSnapshot := append([]byte(nil), snapshot.Bytes()...)
	loaded, skipped, err := restored.Load(&snapshot)
	if err != nil || loaded != 2 || skipped != 0 {
		t.Fatalf("Load = %d, %d, %v", loaded, skipped, err)
	}
	var secondSnapshot bytes.Buffer
	if err := restored.Save(&secondSnapshot); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wantSnapshot, secondSnapshot.Bytes()) {
		t.Fatalf("Save/Load/Save changed snapshot\nfirst:  %q\nsecond: %q", wantSnapshot, secondSnapshot.Bytes())
	}
	now = beta.LastUsed.Add(time.Minute)
	expired := restored.Expire()
	if len(expired) != 1 || expired[0].Name != beta.Name {
		t.Fatalf("Expire = %+v; want only beta", expired)
	}
	if _, ok := restored.ByName(alpha.Name); !ok {
		t.Fatal("recently touched alpha expired")
	}
	if _, ok := restored.Remove("ALPHA.EXAMPLE."); !ok || restored.Len() != 0 {
		t.Fatal("Remove after expiry did not empty the pool")
	}
}

func TestD1PoolHostileLoadSanitizes(t *testing.T) {
	p, err := New(Config{
		Prefix:  netip.MustParsePrefix("198.18.0.0/29"),
		Max:     4,
		IdleTTL: time.Hour,
		Now:     func() time.Time { return time.Unix(100000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := strings.Join([]string{
		"198.18.0.1 Good.EXAMPLE. - - 99000 99999",
		"198.18.0.2 second.example group 127.0.0.1 99000 99999",
		"198.18.0.2 duplicate-fake.example - - 99000 99999",
		"198.18.0.2 SECOND.EXAMPLE - - 99000 99999",
		"198.18.0.0 network.example - - 99000 99999",
		"198.18.0.7 broadcast.example - - 99000 99999",
		"198.18.1.1 outside.example - - 99000 99999",
		"198.18.0.3 truncated.example - - 99000",
		"not a snapshot",
		"198.18.0.4 idle.example - - 99000 98000",
		"198.18.0.4 third.example - - 99000 99999",
	}, "\n")
	loaded, skipped, err := p.Load(strings.NewReader(snapshot))
	if err != nil || loaded != 3 || skipped != 8 {
		t.Fatalf("Load = %d, %d, %v; want 3, 8, nil", loaded, skipped, err)
	}
	seen := make(map[netip.Addr]string)
	for _, e := range p.Entries() {
		if previous, exists := seen[e.Fake]; exists {
			t.Fatalf("hostile load mapped %s to both %q and %q", e.Fake, previous, e.Name)
		}
		seen[e.Fake] = e.Name
	}
	if e, ok := p.ByFake(netip.MustParseAddr("198.18.0.2")); !ok || e.Name != "second.example" {
		t.Fatalf("duplicate fake was not sanitized: %+v, %v", e, ok)
	}

	oversized, err := New(Config{Prefix: netip.MustParsePrefix("198.18.0.0/24"), Max: 1})
	if err != nil {
		t.Fatal(err)
	}
	loaded, _, err = oversized.Load(strings.NewReader(strings.Repeat("x", 1024*1024+1)))
	if err == nil || loaded != 0 || oversized.Len() != 0 {
		t.Fatalf("oversized snapshot line: loaded=%d len=%d err=%v", loaded, oversized.Len(), err)
	}
}

func TestD1PoolConcurrentOperations(t *testing.T) {
	const max = 32
	var ticks atomic.Int64
	p, err := New(Config{
		Prefix:  netip.MustParsePrefix("198.18.0.0/24"),
		Max:     max,
		IdleTTL: 100 * time.Microsecond,
		Now:     func() time.Time { return time.Unix(0, ticks.Add(int64(time.Microsecond))) },
	})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				name := fmt.Sprintf("host-%d.example", (i+worker*7)%64)
				e, _, _ := p.Assign(name, "concurrent")
				if !e.Fake.IsValid() {
					t.Errorf("Assign(%q) returned an invalid fake", name)
					return
				}
				p.ByFake(e.Fake)
				if i%3 == 0 {
					p.Remove(fmt.Sprintf("host-%d.example", (i+worker+1)%64))
				}
				if i%5 == 0 {
					p.Expire()
				}
				if i%7 == 0 {
					if err := p.Save(io.Discard); err != nil {
						t.Errorf("Save: %v", err)
						return
					}
				}
			}
		}(worker)
	}
	wg.Wait()
	entries := p.Entries()
	if len(entries) > max {
		t.Fatalf("pool contains %d entries, Max=%d", len(entries), max)
	}
	seen := make(map[netip.Addr]string, len(entries))
	for _, e := range entries {
		if previous, exists := seen[e.Fake]; exists {
			t.Fatalf("fake %s maps to both %q and %q", e.Fake, previous, e.Name)
		}
		seen[e.Fake] = e.Name
		byFake, ok := p.ByFake(e.Fake)
		if !ok || byFake.Name != e.Name {
			t.Fatalf("final ByFake(%s) = %+v, %v", e.Fake, byFake, ok)
		}
	}
}

func FuzzD1DNSHelpers(f *testing.F) {
	f.Add(makeTestQuery(dnsTypeA, false))
	f.Add(makeTestQuery(dnsTypeAAAA, true))
	f.Add([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1})
	f.Add(make([]byte, dnsHeaderLen))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = Question(data)
		_, _ = Query(string(data), 1, dnsTypeA)
		_, _, _, _ = AnswerAddrs(data)
		reply, ok, err := Answer(data, netip.MustParseAddr("198.18.0.1"), 60)
		if err == nil && ok {
			if _, _, _, err := AnswerAddrs(reply); err != nil {
				t.Fatalf("Answer generated an unreadable reply: %v", err)
			}
		}
	})
}
