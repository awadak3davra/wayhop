package server

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"wayhop/internal/fakeip"
)

// New FakeIP mappings are budgeted: a burst, then the sustained rate; a known name never waits.
func TestFakeIPNewMappingBudget(t *testing.T) {
	var r fakeIPRuntime
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < fakeIPNewBurst; i++ {
		if !r.takeNewMappingLocked(now) {
			t.Fatalf("token %d refused inside the burst", i)
		}
	}
	if r.takeNewMappingLocked(now) {
		t.Fatal("a new name past the burst was allowed at once")
	}
	if !r.takeNewMappingLocked(now.Add(time.Second / fakeIPNewPerSecond)) {
		t.Fatal("the refill did not allow one more after its interval")
	}
}

// The budget is for the work a new mapping costs. A name that ends without one (it does not exist, it
// answers with a LAN address) gives its token back: kept spent, some twenty such queries a second
// from one LAN host held the bucket empty and refused every other client's new names.
func TestFakeIPNamesWithoutAMappingDoNotSpendTheBudget(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	r := &s.fakeIP
	r.suffixes = append(r.suffixes, fakeIPSuffix{suffix: "missing.example.net", zone: "list_x"})
	r.newTokens, r.newAt = 1, time.Now().Add(time.Hour) // one token, and no refill while the test runs
	for i := 0; i < 5; i++ {
		if reply := fakeIPAsk(t, s, fmt.Sprintf("r%d.missing.example.net", i), 1); reply[3]&0x0f != 3 {
			t.Fatalf("a name that does not exist: rcode %d on query %d", reply[3]&0x0f, i)
		}
		if reply := fakeIPAsk(t, s, fmt.Sprintf("r%d.lan.example.com", i), 1); reply[3]&0x0f != 2 {
			t.Fatalf("a name with a LAN address: rcode %d on query %d", reply[3]&0x0f, i)
		}
	}
	if r.newTokens != 1 {
		t.Fatalf("%v tokens left after ten names that got no mapping, want the 1 there was", r.newTokens)
	}
	if addrs, rcode, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "x.a.example.com", 1)); rcode != 0 || len(addrs) != 1 {
		t.Fatalf("a real new name after them: rcode %d %v", rcode, addrs)
	}
	if r.newTokens != 0 {
		t.Fatalf("an installed mapping left %v tokens: it did not pay", r.newTokens)
	}
	// The bucket is empty now: a new name waits, a known one is answered all the same.
	if reply := fakeIPAsk(t, s, "y.a.example.com", 1); reply[3]&0x0f != 2 {
		t.Fatalf("a new name past the budget: rcode %d", reply[3]&0x0f)
	}
	if _, rcode, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "x.a.example.com", 1)); rcode != 0 {
		t.Fatalf("a known name past the budget: rcode %d", rcode)
	}
	// A kernel program that fails has run all the same: its token stays spent.
	r.newTokens = 1
	ops.fail = errors.New("iptables refused")
	if reply := fakeIPAsk(t, s, "z.a.example.com", 1); reply[3]&0x0f != 2 || r.newTokens != 0 {
		t.Fatalf("a refused kernel program: rcode %d, %v tokens", reply[3]&0x0f, r.newTokens)
	}
}
