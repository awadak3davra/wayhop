package server

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

func remoteKSPlan(source string) *pbr.Plan {
	return &pbr.Plan{Table: "wayhop_pbr", Mask: 0x00ff0000, FastDNS: true,
		Egresses: []pbr.Egress{{Tag: "direct", Kind: pbr.EgressWAN, Mark: 0x10000, Table: 254},
			{Tag: "wg1", Kind: pbr.EgressInterface, Iface: "wr_wg1", Mark: 0x20000, Table: 151, FailClosed: true}},
		Zones: []pbr.Zone{{Name: "list_feed", EgressTag: "wg1", Mark: 0x20000, RemoteList: "feed", RemoteSource: source}},
	}
}

// A kill-switched list fed from a remote URL: its prefixes are in the guard and in its boot copy, so
// they are held from the boot (S18), not from WayHop's load of the list. A start with no copy of the
// list keeps the prefixes the boot copy held instead of loading a guard without them.
func TestBootGuardHoldsRemoteListPrefixes(t *testing.T) {
	bootGuardPaths(t)
	const src = "https://example.com/feed.srs"
	plan := remoteKSPlan(src)
	s, _ := openwrtServer(t, refrouterProfile(), &fakeTables{})
	s.fastDNS.mu.Lock()
	s.fastDNS.remote = map[string]fastRemoteEntry{"feed": {set: pbr.RemoteSet{Source: src, CIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}}, fetched: time.Now()}}
	s.fastDNS.mu.Unlock()
	if !s.refreshGuardRemote(plan) {
		t.Fatal("the first content must change the snapshot")
	}
	if s.refreshGuardRemote(plan) {
		t.Fatal("the same content must not read as a change (the tick would reload the guard every time)")
	}
	s.syncBootGuard(plan)
	body, err := os.ReadFile(ksBootGuardFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\tset list_feed_r4 { type ipv4_addr; flags interval; elements = { 203.0.113.0/24 } }\n",
		"\tset list_feed_r6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 } }\n",
		"\t\tip daddr @list_feed_r4 jump ks_0\n",
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("boot copy lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(string(body), src) {
		t.Fatal("the source URL was written to flash")
	}

	// A restart with no copy of the list in RAM (none on flash, nothing fetched yet).
	s2, _ := openwrtServer(t, refrouterProfile(), &fakeTables{})
	s2.refreshGuardRemote(plan)
	if got := s2.nftGuardProgram(plan); got != string(body) {
		t.Fatalf("without the list's content the guard must keep the boot copy's prefixes:\n%s\nboot copy:\n%s", got, body)
	}
	// The plane's own content wins over the carried copy once the list is loaded.
	s2.fastDNS.mu.Lock()
	s2.fastDNS.live = map[string]pbr.RemoteSet{"feed": {Source: src, CIDRs: []string{"198.51.100.0/24"}}}
	s2.fastDNS.mu.Unlock()
	if !s2.refreshGuardRemote(plan) {
		t.Fatal("new content must read as a change")
	}
	if g := s2.nftGuardProgram(plan); !strings.Contains(g, "elements = { 198.51.100.0/24 }") || strings.Contains(g, "203.0.113.0/24") {
		t.Fatalf("guard does not follow the loaded content:\n%s", g)
	}
	// Content of another source than the one the plan was reviewed with is not the list's, and a
	// carried copy of the old source is not used for the new one.
	other := remoteKSPlan("https://example.com/other.srs")
	s3, _ := openwrtServer(t, refrouterProfile(), &fakeTables{})
	s3.refreshGuardRemote(other)
	if g := s3.nftGuardProgram(other); strings.Contains(g, "_r4") {
		t.Fatalf("prefixes of another source were held:\n%s", g)
	}
}

// The guard's remote copy is bounded: past ksGuardRemoteMax a list is left out (and logged).
func TestGuardRemoteBounded(t *testing.T) {
	bootGuardPaths(t)
	const src = "https://example.com/feed.srs"
	plan := remoteKSPlan(src)
	s, _ := openwrtServer(t, refrouterProfile(), &fakeTables{})
	big := make([]string, ksGuardRemoteMax+1)
	for i := range big {
		big[i] = "10.0.0.1/32"
	}
	s.fastDNS.mu.Lock()
	s.fastDNS.remote = map[string]fastRemoteEntry{"feed": {set: pbr.RemoteSet{Source: src, CIDRs: big}, fetched: time.Now()}}
	s.fastDNS.mu.Unlock()
	s.refreshGuardRemote(plan)
	if h := s.guardRemoteHold(plan); len(h) != 0 {
		t.Fatalf("a list past the bound must be left out, got %d lists", len(h))
	}
	if n := s.guardRemoteCount(plan); n != ksGuardRemoteMax+1 {
		t.Fatalf("Review must count the remote prefixes: %d", n)
	}
}

// Two lists that fit one by one and not together: the guard leaves the second out, and Review refuses
// that list instead of saying the kill switch holds a copy of both.
func TestReviewRefusesARemoteListTheGuardLeavesOut(t *testing.T) {
	bootGuardPaths(t)
	const a, b = "https://example.com/a.srs", "https://example.com/b.srs"
	plan := remoteKSPlan(a)
	plan.Zones = append(plan.Zones, pbr.Zone{Name: "list_second", EgressTag: "wg1", Mark: 0x20000, RemoteList: "second", RemoteSource: b})
	s, _ := openwrtServer(t, refrouterProfile(), &fakeTables{})
	load := func(n int) {
		cidrs := make([]string, n)
		for i := range cidrs {
			cidrs[i] = "10.0.0.1/32"
		}
		s.fastDNS.mu.Lock()
		s.fastDNS.remote = map[string]fastRemoteEntry{
			"feed":   {set: pbr.RemoteSet{Source: a, CIDRs: cidrs}, fetched: time.Now()},
			"second": {set: pbr.RemoteSet{Source: b, CIDRs: cidrs}, fetched: time.Now()}}
		s.fastDNS.mu.Unlock()
		s.refreshGuardRemote(plan)
	}
	refused := func() (ids []string) {
		for _, f := range guardRemoteOverFindings(s.guardRemoteOver(plan)) {
			if _, _, detail, _ := findingTemplate(f); f.Blocks == platform.BlocksApply && strings.Contains(detail, fmt.Sprintf(" %d addresses", ksGuardRemoteMax)) {
				ids = append(ids, f.Item)
			}
		}
		return ids
	}
	load(ksGuardRemoteMax / 2)
	if h := s.guardRemoteHold(plan); len(h) != 2 || len(refused()) != 0 {
		t.Fatalf("both lists fit: the guard holds %d, refused %v", len(h), refused())
	}
	load(ksGuardRemoteMax/2 + 1)
	if _, ok := s.guardRemoteHold(plan)["second"]; ok || !slices.Equal(refused(), []string{"second"}) {
		t.Fatalf("the guard leaves %q out: refused %v", "second", refused())
	}
}
