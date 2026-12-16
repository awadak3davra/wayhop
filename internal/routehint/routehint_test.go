package routehint

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

func public(netip.Addr) bool { return true }

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func hungFlow(i int, dst string) Flow {
	return Flow{Key: fmt.Sprintf("tcp 10.0.0.2:%d %s:443", 40000+i, dst), Dst: netip.MustParseAddr(dst), Dport: 443, TCP: true, State: "SYN_SENT"}
}

// A hung flow counts once, and only after two reads in a row: a handshake caught in its first
// moment is not a hang.
func TestHungFlowsCountOnceAfterTwoReads(t *testing.T) {
	tr, names := NewTracker(), NewNames()
	names.Note("blocked.example", []netip.Addr{netip.MustParseAddr("203.0.113.9")}, t0)
	var flows []Flow
	for i := 0; i < 3; i++ {
		flows = append(flows, hungFlow(i, "203.0.113.9"))
	}
	tr.Observe(t0, flows, public)
	if c := tr.Candidates(t0, names); len(c) != 0 {
		t.Fatalf("one read made candidates: %+v", c)
	}
	for i := 1; i <= 3; i++ {
		tr.Observe(t0.Add(time.Duration(i)*15*time.Second), flows, public)
	}
	c := tr.Candidates(t0.Add(time.Minute), names)
	if len(c) != 1 || c[0].Name != "blocked.example" || c[0].Hung != 3 {
		t.Fatalf("candidates = %+v", c)
	}
}

// Fewer than Threshold hangs, a connection that worked, a routed (marked) flow and a flow that is not
// web traffic make no candidate; one that worked clears the address for the window.
func TestFalsePositivesAreLeftOut(t *testing.T) {
	tr, names := NewTracker(), NewNames()
	flows := []Flow{hungFlow(0, "198.51.100.1"), hungFlow(1, "198.51.100.1")} // two only
	for i := 0; i < 3; i++ {
		f := hungFlow(10+i, "198.51.100.2")
		f.Mark = 0x100 // went through an exit
		flows = append(flows, f)
		g := hungFlow(20+i, "198.51.100.3")
		g.Dport = 22
		flows = append(flows, g)
		h := hungFlow(30+i, "198.51.100.4")
		flows = append(flows, h)
	}
	flows = append(flows, Flow{Key: "ok", Dst: netip.MustParseAddr("198.51.100.4"), Dport: 443, TCP: true, State: "ESTABLISHED", Up: 2000, Down: 500000})
	tr.Observe(t0, flows, public)
	tr.Observe(t0.Add(15*time.Second), flows, public)
	if c := tr.Candidates(t0.Add(time.Minute), names); len(c) != 0 {
		t.Fatalf("candidates = %+v", c)
	}
}

// A TLS hello with next to nothing back is a hang; addresses of one name are one candidate; an
// unnamed address is its own; hangs older than the window no longer count.
func TestGroupingAndWindow(t *testing.T) {
	tr, names := NewTracker(), NewNames()
	a1, a2 := netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("203.0.113.11")
	names.Note("site.example", []netip.Addr{a1, a2}, t0)
	var flows []Flow
	for i := 0; i < 3; i++ {
		flows = append(flows, Flow{Key: fmt.Sprintf("a%d", i), Dst: a1, Dport: 443, TCP: true, State: "ESTABLISHED", Up: 517, Down: 0})
		flows = append(flows, Flow{Key: fmt.Sprintf("b%d", i), Dst: a2, Dport: 443, TCP: true, State: "ESTABLISHED", Up: 517, Down: 60})
		flows = append(flows, hungFlow(i, "192.0.2.50"))
	}
	tr.Observe(t0, flows, public)
	tr.Observe(t0.Add(15*time.Second), flows, public)
	c := tr.Candidates(t0.Add(time.Minute), names)
	if len(c) != 2 || c[0].Name != "site.example" || len(c[0].Addrs) != 2 || c[0].Hung != 6 || c[1].Name != "" || c[1].Addrs[0].String() != "192.0.2.50" {
		t.Fatalf("candidates = %+v", c)
	}
	tr.Observe(t0.Add(Window+time.Minute), nil, public)
	if c := tr.Candidates(t0.Add(Window+time.Minute), names); len(c) != 0 {
		t.Fatalf("after the window: %+v", c)
	}
}

// The tables stay within their bounds whatever arrives.
func TestBounds(t *testing.T) {
	names := NewNames()
	for i := 0; i < MaxNames*2; i++ {
		names.Note(fmt.Sprintf("n%d.example", i), []netip.Addr{netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})}, t0.Add(time.Duration(i)*time.Millisecond))
	}
	if names.Len() > MaxNames {
		t.Fatalf("names = %d", names.Len())
	}
	if _, ok := names.Lookup(netip.AddrFrom4([4]byte{10, 0, 31, 0xff}), t0.Add(time.Hour)); !ok {
		t.Error("a recent name was evicted")
	}
	tr := NewTracker()
	var flows []Flow
	for i := 0; i < MaxFlows*2; i++ {
		flows = append(flows, Flow{Key: fmt.Sprint(i), Dst: netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}), Dport: 443, TCP: true, State: "SYN_SENT"})
	}
	tr.Observe(t0, flows, public)
	tr.Observe(t0.Add(15*time.Second), flows, public)
	if len(tr.pending) > MaxFlows || len(tr.counted) > MaxFlows || len(tr.addrs) > MaxAddrs {
		t.Fatalf("pending %d counted %d addrs %d", len(tr.pending), len(tr.counted), len(tr.addrs))
	}
}
