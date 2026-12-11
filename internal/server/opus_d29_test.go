package server

import (
	"fmt"
	"testing"
)

// OPUS-D29: the FakeIP resolver has no budget for new mappings. dnsmasq forwards every distinct name
// under a FakeIP list's suffix (from any segment it serves), so one client
// asking random names under a suffix with wildcard records (a free hosting zone, a CDN zone)
// gets one tunnel lookup, one shell + iptables + ipset spawn and a full rewrite of both state files
// per name, all under fakeIPRuntime.mu (every other FakeIP answer waits), and the pool's LRU, keyed
// on DNS query time only, evicts the mappings other clients are using: their cached fakes are then
// REJECTed for up to the answer TTL. The harness pool holds 8; production holds 4096.
func TestOpusD29FakeIPFloodEvictsOtherClients(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	fakeIPAsk(t, s, "victim.a.example.com", 1)
	before := len(ops.runs)
	for i := 0; i < 8; i++ {
		fakeIPAsk(t, s, fmt.Sprintf("r%d.b.example.com", i), 1)
	}
	if _, ok := s.fakeIP.pool.ByName("victim.a.example.com"); !ok {
		t.Errorf("a mapping answered moments ago (TTL %d s) was evicted by another client's flood", fakeIPAnswerTTL)
	}
	if n := len(ops.runs) - before; n >= 8 {
		t.Errorf("8 fresh names cost %d kernel programs: no rate limit on new mappings", n)
	}
}
