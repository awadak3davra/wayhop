package pbr

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// remoteGuardPlan is a fast-mode plan with one kill-switched list fed from a remote rule-set.
func remoteGuardPlan() *Plan {
	return &Plan{Table: "wayhop_pbr", Mask: 0x00ff0000, FastDNS: true,
		Egresses: []Egress{{Tag: "direct", Kind: EgressWAN, Mark: 0x10000, Table: 254},
			{Tag: "wg1", Kind: EgressInterface, Iface: "wr_wg1", Mark: 0x20000, Table: 151, FailClosed: true}},
		Zones: []Zone{{Name: "list_feed", EgressTag: "wg1", Mark: 0x20000, RemoteList: "feed", RemoteSource: "https://example.com/feed.srs"}},
	}
}

// A kill-switched remote list's prefixes are in the guard (and so in its boot copy): before, the
// zone had no address set the guard could match and the table held only the private accepts.
func TestGuardHoldsRemoteListPrefixes(t *testing.T) {
	pl := remoteGuardPlan()
	if strings.Contains(pl.RenderNftGuard(), "jump ks_") {
		t.Fatalf("no content told: no remote match expected:\n%s", pl.RenderNftGuard())
	}
	src := GuardSourceSum("https://example.com/feed.srs")
	hold := NamesHold{Remote: map[string]GuardRemote{"feed": {Source: src,
		CIDRs: []string{"203.0.113.0/24", "203.0.113.7/32", "198.51.100.1", "2001:db8::/32"}}}}
	g := pl.RenderNftGuardWith(hold)
	for _, want := range []string{
		"\t# wayhop remote zone list_feed list \"feed\" source " + src + "\n",
		"\tset list_feed_r4 { type ipv4_addr; flags interval; elements = { 198.51.100.1/32, 203.0.113.0/24 } }\n",
		"\tset list_feed_r6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 } }\n",
		"\t\tip daddr @list_feed_r4 jump ks_0\n",
		"\t\tip6 daddr @list_feed_r6 jump ks_0\n",
		"\tchain ks_0 {\n\t\toifname { \"wr_wg1\" } accept\n",
	} {
		if !strings.Contains(g, want) {
			t.Fatalf("guard lacks %q:\n%s", want, g)
		}
	}
	// Read back from the boot copy as the daemon does at start.
	back := GuardRemoteFromProgram(g)
	if r, ok := back["feed"]; !ok || r.Source != src || strings.Join(r.CIDRs, ",") != "198.51.100.1/32,203.0.113.0/24,2001:db8::/32" {
		t.Fatalf("read back %+v", back)
	}
	if again := pl.RenderNftGuardWith(NamesHold{Remote: back}); again != g {
		t.Fatalf("the guard rendered from its own boot copy differs:\n%s\nvs\n%s", again, g)
	}
	// Content of another source is not the list's.
	hold.Remote["feed"] = GuardRemote{Source: GuardSourceSum("https://other.example/x.srs"), CIDRs: []string{"192.0.2.0/24"}}
	if g := pl.RenderNftGuardWith(hold); strings.Contains(g, "_r4") {
		t.Fatalf("content of another source rendered:\n%s", g)
	}
	// A block list's remote prefixes are dropped outright.
	pl.Egresses = append(pl.Egresses, Egress{Tag: "blk", Kind: EgressBlackhole, Mark: 0x30000, Table: 152})
	pl.Zones[0].EgressTag = "blk"
	hold.Remote["feed"] = GuardRemote{Source: src, CIDRs: []string{"192.0.2.0/24"}}
	if g := pl.RenderNftGuardWith(hold); !strings.Contains(g, "\t\tip daddr @list_feed_r4 counter drop\n") {
		t.Fatalf("block list's remote prefixes not dropped:\n%s", g)
	}
}

// A source-scoped list matches its remote prefixes with the same source match as the marking chain.
func TestGuardRemoteFollowsSourceScope(t *testing.T) {
	pl := remoteGuardPlan()
	pl.Zones[0].SrcV4, pl.Zones[0].SrcScoped = []string{"192.168.1.50/32"}, true
	src := GuardSourceSum(pl.Zones[0].RemoteSource)
	g := pl.RenderNftGuardWith(NamesHold{Remote: map[string]GuardRemote{"feed": {Source: src, CIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}}}})
	if !strings.Contains(g, "\t\tip saddr @list_feed_s4 ip daddr @list_feed_r4 jump ks_0\n") || strings.Contains(g, "@list_feed_r6 jump") {
		t.Fatalf("scoped remote match wrong:\n%s", g)
	}
	if mark := pl.RenderNft(); !strings.Contains(mark, "ip saddr @list_feed_s4 ip daddr @"+RlistSet("list_feed", 4)) {
		t.Fatalf("the marking chain's rlist line changed shape; keep remoteMatches with it:\n%s", mark)
	}
}

// The program parses with the real nft when one can be run unprivileged (a user namespace).
func TestGuardRemoteProgramParses(t *testing.T) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("no nft")
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("no unshare")
	}
	pl := remoteGuardPlan()
	src := GuardSourceSum(pl.Zones[0].RemoteSource)
	g := pl.RenderNftGuardWith(NamesHold{Remote: map[string]GuardRemote{"feed": {Source: src, CIDRs: []string{"203.0.113.0/24", "2001:db8::/32"}}}})
	f := filepath.Join(t.TempDir(), "g.nft")
	if err := os.WriteFile(f, []byte(g+GuardProofProgram(g)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("unshare", "-rn", nft, "-c", "-f", f).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "Operation not permitted") || strings.Contains(string(out), "unshare") {
			t.Skipf("no user namespace: %s", out)
		}
		t.Fatalf("nft -c refused the guard: %v\n%s\n%s", err, out, g)
	}
}
