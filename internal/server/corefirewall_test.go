package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// fakeFirewallNFT is a router's nft: fw4's listing, and whether WayHop's table is loaded.
type fakeFirewallNFT struct {
	fw4     string
	loaded  string
	refuse  string // a program with this text is refused
	stuck   bool   // the table cannot be deleted
	listErr error
	lists   int
	calls   []string
}

func (f *fakeFirewallNFT) run(_ context.Context, stdin string, args ...string) (string, error) {
	line := strings.Join(args, " ")
	switch {
	case stdin != "":
		if f.refuse != "" && strings.Contains(stdin, f.refuse) {
			f.calls = append(f.calls, "refused")
			return "Error: syntax error", errors.New("exit status 1")
		}
		if strings.HasPrefix(stdin, "table inet "+pbr.FirewallTable) {
			f.loaded = stdin
			f.calls = append(f.calls, "load")
			return "", nil
		}
		f.calls = append(f.calls, strings.TrimSpace(stdin))
	case strings.HasSuffix(line, "list table inet fw4"):
		f.lists++
		return f.fw4, f.listErr
	case strings.HasPrefix(line, "list chain inet "+pbr.FirewallTable):
		if f.loaded == "" {
			return "", errors.New("exit status 1")
		}
	case strings.HasPrefix(line, "list table inet "+pbr.FirewallTable):
		if f.loaded == "" {
			return "", errors.New("exit status 1")
		}
	case strings.HasPrefix(line, "delete table"):
		if f.stuck || f.loaded == "" {
			f.calls = append(f.calls, "delete failed")
			return "", errors.New("exit status 1")
		}
		f.loaded = ""
		f.calls = append(f.calls, "delete")
	}
	return "", nil
}

func (f *fakeFirewallNFT) took() string {
	out := strings.Join(f.calls, "; ")
	f.calls = nil
	return out
}

const kidFirewall = `table inet fw4 {
	chain forward {
		iifname "br-lan" jump forward_lan comment "!fw4: Handle lan"
		iifname "br-guest" jump forward_guest comment "!fw4: Handle guest"
	}
	chain input_lan {
		jump accept_from_lan
	}
	chain forward_lan {
		ip saddr 192.0.2.7 counter jump reject_to_wan comment "!fw4: Kid"
		jump accept_to_wan
	}
	chain input_guest {
		jump reject_from_guest
	}
	chain forward_guest {
		jump accept_to_wan
	}
}
`

const guestOpenRule = `insert rule inet fw4 input_guest meta l4proto tcp ct status dnat counter accept comment "` + pbr.FirewallOpenComment + `"`

func firewallServer(t *testing.T) (*Server, *fakeFirewallNFT) {
	t.Helper()
	oldState, oldRoutes := fw4StateFile, ksReadLocalRoutes
	fw4StateFile = filepath.Join(t.TempDir(), "fw4.state")
	ksReadLocalRoutes = func() ksReading { return ksReading{Uplink: map[string]bool{"eth1": true}} }
	t.Cleanup(func() { fw4StateFile, ksReadLocalRoutes = oldState, oldRoutes })
	f := &fakeFirewallNFT{fw4: kidFirewall}
	s := &Server{cfg: config.Default(), uciReader: func() (string, string, error) {
		return "network.wan=interface\nnetwork.wan.device='eth1'\nnetwork.wan.proto='dhcp'\nnetwork.lan=interface\nnetwork.lan.device='br-lan'\n",
			"firewall.a=zone\nfirewall.a.name='lan'\nfirewall.a.network='lan'\nfirewall.a.input='ACCEPT'\nfirewall.b=zone\nfirewall.b.name='wan'\nfirewall.b.network='wan'\nfirewall.b.input='REJECT'\n", nil
	}}
	s.coreFW.nft = f.run
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	return s, f
}

// TestKeepFirewallFollowsTheRouter: loaded before the core, kept over a firewall reload that threw the
// accept rule away, rebuilt when a rule changes, and removed with the core.
func TestKeepFirewallFollowsTheRouter(t *testing.T) {
	s, f := firewallServer(t)
	core := []byte(`{"inbounds":[{"type":"tun","auto_redirect":true}]}`)
	ctx := context.Background()
	s.keepFirewall(ctx, core, true)
	if got, want := f.took(), "load; "+guestOpenRule; got != want {
		t.Fatalf("before the core starts: %q, want %q", got, want)
	}
	if !strings.Contains(f.loaded, "ip saddr 192.0.2.7 ct mark set 0x00002024 return") {
		t.Fatalf("the table:\n%s", f.loaded)
	}
	f.fw4 = strings.Replace(kidFirewall, "chain input_guest {\n", "chain input_guest {\n\t\tct status dnat accept comment \""+pbr.FirewallOpenComment+"\"\n", 1)
	for range coreFirewallSettle + 3 {
		s.keepFirewall(ctx, core, false)
	}
	if got := f.took(); got != "" {
		t.Fatalf("nothing changed, and it did %q", got)
	}
	seen := f.lists
	s.keepFirewall(ctx, core, false)
	if f.lists != seen {
		t.Fatal("the kernel is read at every tick though the firewall did not change")
	}
	// fw4 reloads: its state file changes, the rule is gone, another device is blocked.
	if err := os.WriteFile(fw4StateFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.fw4 = strings.Replace(kidFirewall, "192.0.2.7", "192.0.2.8", 1)
	s.keepFirewall(ctx, core, false)
	if got, want := f.took(), "load; "+guestOpenRule; got != want || !strings.Contains(f.loaded, "192.0.2.8") {
		t.Fatalf("after a reload: %q, want %q\n%s", got, want, f.loaded)
	}
	// fw4's table is away for a moment: what stands, stands.
	f.listErr = errors.New("exit status 1")
	s.keepFirewall(ctx, core, false)
	if got := f.took(); got != "" || f.loaded == "" {
		t.Fatalf("while the firewall reloads it did %q", got)
	}
	f.listErr = nil
	// A core that takes no traffic from the LAN, then none at all.
	s.keepFirewall(ctx, []byte(`{"inbounds":[{"type":"mixed"}]}`), false)
	if got := f.took(); got != "delete" || f.loaded != "" {
		t.Fatalf("without a capture: %q", got)
	}
	s.keepFirewall(ctx, nil, false)
	if got := f.took(); got != "" {
		t.Fatalf("nothing to remove, and it did %q", got)
	}
}

// TestKeepFirewallWhenARuleIsRefused: an nft that will not load a copied rule still gets the networks with
// no way out, and a program that is refused three times is left alone.
func TestKeepFirewallWhenARuleIsRefused(t *testing.T) {
	s, f := firewallServer(t)
	f.refuse = "192.0.2.7"
	f.fw4 = strings.Replace(kidFirewall, "chain forward_guest {\n\t\tjump accept_to_wan\n", "chain forward_guest {\n\t\tjump reject_to_guest\n", 1)
	core := []byte(`{"inbounds":[{"type":"tun","auto_redirect":true}]}`)
	s.keepFirewall(context.Background(), core, true)
	if got := f.took(); got != "refused; load" || !strings.Contains(f.loaded, "wz_guest") {
		t.Fatalf("%q\n%s", got, f.loaded)
	}
	for range 6 {
		s.keepFirewall(context.Background(), core, true)
	}
	if got := f.took(); got != "refused; load; refused; load" {
		t.Fatalf("the same program: %q, want it tried twice more and left", got)
	}
}

// TestFirewallFindings: Review names a block the core does not follow, and a trusted network that leaves by
// the provider though the firewall forwards it nowhere.
func TestFirewallFindings(t *testing.T) {
	got := firewallKeepFindings(pbr.FirewallKeep{Uncopied: []string{"By set"}, Unforwarded: []string{"lan"}})
	if len(got) != 2 || got[0].ID != findingFirewallUncopied || got[0].Item != "By set" || got[1].ID != findingFirewallNoWay || got[1].Item != "lan" {
		t.Fatalf("%+v", got)
	}
	for _, f := range got {
		if code, title, text, remedy := findingTemplate(f); code == "" || title == "" || text == "" || remedy == "" {
			t.Errorf("%s has no words: %q %q %q %q", f.ID, code, title, text, remedy)
		}
	}
}

func firewallBaseline(t *testing.T, s *Server, mat executionMaterializationV1) {
	t.Helper()
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	s.applyState.loaded = true
	s.applyState.rec = applyStateRecord{Committed: &appliedRevision{Rev: "r1", Materialization: mat}}
}

// TestCoreFirewallPassAndTheLock: a new blocking rule takes effect while something holds the Apply lock for
// long, and a tick between "the core is up" and "routing is on" does not take the table away.
func TestCoreFirewallPassAndTheLock(t *testing.T) {
	s, f := firewallServer(t)
	core := []byte(`{"inbounds":[{"type":"tun","auto_redirect":true}]}`)
	mat := executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1}
	mat.Core = executionCoreArtifactV1{Action: ExecutionEnsurePresent, Config: core}
	firewallBaseline(t, s, mat)
	ctx := context.Background()
	s.applyMu.Lock()
	s.coreFirewallPass(ctx)
	if got := f.took(); !strings.HasPrefix(got, "load") {
		t.Fatalf("with the lock held: %q, want the table loaded", got)
	}
	mat.Core = executionCoreArtifactV1{Action: ExecutionEnsureAbsent}
	firewallBaseline(t, s, mat)
	s.coreFirewallPass(ctx)
	if got := f.took(); strings.Contains(got, "delete") {
		t.Fatalf("with the lock held it did %q", got)
	}
	s.applyMu.Unlock()
	s.coreFirewallPass(ctx)
	if got := f.took(); !strings.Contains(got, "delete") {
		t.Fatalf("no core should run: %q, want the table removed", got)
	}
}

// TestAFailedFirstApplyLeavesNoFirewallTable: the table went in with the Apply's core, the Apply was rolled
// back, and with nothing applied before it no tick ever took the table away. It wrote connection marks for
// as long as the router ran.
func TestAFailedFirstApplyLeavesNoFirewallTable(t *testing.T) {
	s, f := firewallServer(t)
	s.keepFirewall(context.Background(), []byte(`{"inbounds":[{"type":"tun","auto_redirect":true}]}`), true)
	if f.loaded == "" {
		t.Fatal("the fixture loaded no table")
	}
	f.took()
	s.coreFirewallPass(context.Background())
	if got := f.took(); !strings.Contains(got, "delete") || f.loaded != "" {
		t.Fatalf("nothing is applied and no core runs: %q, want the table removed", got)
	}
}

// TestKeepFirewallTriesAgain: a table the router did not let go is removed at a later tick, whether the
// core is gone or the firewall blocks nothing any more, and one that is not there is not asked for again.
func TestKeepFirewallTriesAgain(t *testing.T) {
	s, f := firewallServer(t)
	core := []byte(`{"inbounds":[{"type":"tun","auto_redirect":true}]}`)
	ctx := context.Background()
	s.keepFirewall(ctx, nil, false)
	s.keepFirewall(ctx, nil, false)
	if got := f.took(); got != "delete failed" {
		t.Fatalf("no table at the start: %q, want one look", got)
	}
	f.refuse = "192.0.2.7"
	s.keepFirewall(ctx, core, true)
	f.refuse = ""
	f.took()
	s.keepFirewall(ctx, core, true)
	if got := f.took(); !strings.HasPrefix(got, "load") || !strings.Contains(f.loaded, "192.0.2.7") {
		t.Fatalf("after one refusal: %q\n%s", got, f.loaded)
	}
	f.stuck, f.fw4 = true, strings.Replace(kidFirewall, "		ip saddr 192.0.2.7 counter jump reject_to_wan comment \"!fw4: Kid\"\n", "", 1)
	s.keepFirewall(ctx, core, true)
	f.stuck = false
	s.keepFirewall(ctx, core, true)
	if got := f.took(); !strings.Contains(got, "delete failed") || f.loaded != "" {
		t.Fatalf("nothing is blocked any more: %q\n%s", got, f.loaded)
	}
	f.fw4 = kidFirewall
	s.keepFirewall(ctx, core, true)
	f.stuck = true
	s.keepFirewall(ctx, nil, false)
	f.stuck = false
	s.keepFirewall(ctx, nil, false)
	if f.loaded != "" {
		t.Fatalf("the core is gone and the table stands: %q", f.took())
	}
}
