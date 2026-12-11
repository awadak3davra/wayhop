package ctflush

import (
	"net/netip"
	"testing"

	"wayhop/internal/pbr"
)

// OPUS-D8 #1: a remote-list zone (OpenWrt fast mode) keeps its content out of the plan; render.go
// marks `ip daddr @rlist_<zone>_4` with the zone's mark, but newView sees a zone with no V4/V6/Domains
// and drops it as "matches nothing". Any Apply that changes the plan then resets every flow the
// remote list routes into its tunnel.
func TestOpusD8RemoteListZoneFlowsKeptOnUnrelatedApply(t *testing.T) {
	tun := pbr.Egress{Tag: "awg1", Kind: pbr.EgressInterface, Mark: 0x20000}
	remote := pbr.Zone{Name: "list_geo", EgressTag: "awg1", Mark: 0x20000, RemoteList: "geo", RemoteSource: "https://example.org/geo.srs"}
	old := plan([]pbr.Egress{wan, tun}, remote)
	cur := plan([]pbr.Egress{wan, tun}, remote, pbr.Zone{Name: "list_other", EgressTag: "awg1", Mark: 0x20000, V4: []string{"198.51.100.0/24"}})
	// 203.0.113.7 is in the remote list's rlist set (in RAM, not in the plan), saved with awg1's mark.
	f := &fakeTable{entries: map[uint8][]Entry{2: {entry("203.0.113.7", 0x20000)}}}
	res, err := Flush(f, old, cur, Options{Plane: PlaneNft})
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted != 0 {
		t.Errorf("a flow the remote list still routes into awg1 was reset by an unrelated Apply: %+v", res)
	}
}

// OPUS-D8 #2: on the ipset plane Flush keeps a flow whose zone now marks it for another exit ("the
// zone re-marks the next packet"). The flow's NAT binding (MASQUERADE to the old exit, done on its
// first packet) and Keenetic's fast NAT do not follow the mark: FlushUnrouted exists because exactly
// that was measured on a Keenetic. A list moved from awg2 to awg1 leaves its flows dead or on awg2.
func TestOpusD8IpsetMovedListFlowIsStale(t *testing.T) {
	old, cur := movePlans()
	d := newDecider(old, cur, Options{Plane: PlaneIpset})
	if !d.stale(entry("198.18.7.51", 0x30000)) {
		t.Error("moved list (awg2 -> awg1): the flow keeps awg2's NAT binding and must be reset")
	}
}

// OPUS-D8 #3: FlushUnrouted skips every private destination, including the ones a zone names
// (pbr.Plan.UnpinnedPrivate: an office 10.77.0.0/16 behind a tunnel). Flush honours the unpin;
// FlushUnrouted does not, so such a flow that took the main table in NDM's rebuild window is never
// moved back into the tunnel.
func TestOpusD8UnroutedUnpinnedPrivateIsReset(t *testing.T) {
	tun := pbr.Egress{Tag: "awg1", Kind: pbr.EgressInterface, Mark: 0x20000}
	p := plan([]pbr.Egress{wan, tun}, pbr.Zone{Name: "office", EgressTag: "awg1", Mark: 0x20000, V4: []string{"10.77.0.0/16"}})
	if len(p.UnpinnedPrivate()) == 0 {
		t.Fatal("setup: the office range should be unpinned")
	}
	e := Entry{Family: 2, Src: netip.MustParseAddr("192.168.50.10"), Dst: netip.MustParseAddr("10.77.1.5"), tuple: []byte{4, 0, 1, 0}}
	f := &fakeTable{entries: map[uint8][]Entry{2: {e}}}
	res, err := FlushUnrouted(f, p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Deleted != 1 {
		t.Errorf("an unmarked flow to a listed private range was kept: %+v", res)
	}
}
