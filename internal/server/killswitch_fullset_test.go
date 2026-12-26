package server

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
)

// manyAddrs is n addresses from 198.18.0.0 up, as one hostile zone could answer with.
func manyAddrs(n int) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range out {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], 0xc6120000+uint32(i))
		out[i] = netip.PrefixFrom(netip.AddrFrom4(b), 32)
	}
	return out
}

// A full ipset refuses every new address, so a kill-switched name resolved then would leave by the
// provider: the mirror cuts a set back long before it is full, and leaves an ordinary one alone.
func TestKillSwitchMirrorCutsAFilledSetBack(t *testing.T) {
	s, table, _ := mirrorServer(t)
	members := manyAddrs(100000)
	s.ksb.reader = func(executionKernelIpsetArtifactV1) ksMembers {
		return func(_ context.Context, set string) ([]netip.Prefix, error) {
			if strings.HasSuffix(set, "dom_4") {
				return members, nil
			}
			return nil, nil
		}
	}
	var programs []string
	old := ksIpsetRestore
	ksIpsetRestore = func(_ context.Context, _ executionKernelIpsetArtifactV1, program string) error {
		programs = append(programs, program)
		return nil
	}
	t.Cleanup(func() { ksIpsetRestore = old })
	s.killSwitchMirrorTick(context.Background())
	if len(programs) != 1 || strings.Count(programs[0], "\n") != 100000-ksSetKeep || !strings.HasPrefix(programs[0], "del wr_list_dom_4 198.") {
		t.Fatalf("%d programs", len(programs))
	}
	if n := len(table.routes); n < ksSetKeep || n > ksSetKeep+10 {
		t.Fatalf("%d routes in the backstop, want the %d addresses that stay", n, ksSetKeep)
	}
	members, programs = manyAddrs(5000), nil
	s.killSwitchMirrorTick(context.Background())
	if len(programs) != 0 {
		t.Fatal("an ordinary set was cut")
	}
}

// What stays is what the resolver added or renewed last, and what was there before the flood.
func TestKillSwitchTrimKeepsTheFirstAndTheLatest(t *testing.T) {
	var es []ksEntry
	for i, p := range manyAddrs(10) {
		es = append(es, ksEntry{"s", p, 1000 + i})
	}
	program, kept := ksTrimProgram("s", es, 3)
	want := []string{"198.18.0.9/32", "198.18.0.8/32", "198.18.0.0/32"}
	if len(kept) != 3 || strings.Count(program, "del s ") != 7 {
		t.Fatalf("kept %v, program:\n%s", kept, program)
	}
	for i, p := range kept {
		if p.String() != want[i] || strings.Contains(program, want[i]+"\n") {
			t.Fatalf("kept %v, want %v; program:\n%s", kept, want, program)
		}
	}
	if program, _ := ksTrimProgram("s", es[:3], 3); program != "" {
		t.Fatalf("program for a set within the bound: %q", program)
	}
}
