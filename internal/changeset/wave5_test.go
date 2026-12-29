package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// Review cycle 2, B-D1: with no DNS plane in the applied baseline, the review showed one "DNS plane
// added" row, so a later FakeIP switch was neither listed nor counted and could only be undone by
// throwing the whole plane away. Each setting of a first-time plane is its own row now.
func TestDiff_FirstDNSPlaneListsEverySetting(t *testing.T) {
	desired := model.Profile{DNS: &model.DNSSettings{
		Enabled: true, LeakProof: true, Strategy: "ipv4_only",
		Servers: []model.DNSServer{{Tag: "s", Type: "https", Server: "1.1.1.1", Enabled: true}}, Final: "s",
	}}
	before := Diff("", "", model.Profile{}, desired, config.Config{}, config.Config{})
	if hasField(before, "FakeIP") {
		t.Fatalf("setup: FakeIP must not be pending yet: %+v", before.Changes)
	}
	withFake := desired
	d := *desired.DNS
	d.FakeIP, d.IndependentCache = true, true
	withFake.DNS = &d
	after := Diff("", "", model.Profile{}, withFake, config.Config{}, config.Config{})
	if !hasField(after, "FakeIP") {
		t.Fatalf("the FakeIP switch must be its own review row, got %+v", after.Changes)
	}
	if after.Count() <= before.Count() {
		t.Errorf("switching FakeIP on must raise the pending count: %d -> %d", before.Count(), after.Count())
	}

	// Its own Undo reverts FakeIP alone; the rest of the new plane stays pending.
	gotP, _, err := Undo(model.Profile{}, withFake, config.Config{}, config.Config{},
		UndoRequest{Scope: ScopeField, ID: "dns", ObjectType: "dns", Field: "FakeIP"})
	if err != nil {
		t.Fatal(err)
	}
	if gotP.DNS == nil || gotP.DNS.FakeIP || !gotP.DNS.Enabled || gotP.DNS.Final != "s" {
		t.Fatalf("FakeIP undo must keep the rest of the plane, got %+v", gotP.DNS)
	}

	// The independent cache FakeIP needs cannot go back alone, and the row says so before a press.
	var cache *Change
	for i := range after.Changes {
		if after.Changes[i].Field == "Independent cache" {
			cache = &after.Changes[i]
		}
	}
	if cache == nil || cache.UndoBlocked != UndoBlockedDNSCache {
		t.Fatalf("the Independent cache row must carry %q, got %+v", UndoBlockedDNSCache, cache)
	}
	if _, _, err := Undo(model.Profile{}, withFake, config.Config{}, config.Config{},
		UndoRequest{Scope: ScopeField, ID: "dns", ObjectType: "dns", Field: "Independent cache"}); err == nil {
		t.Error("undoing the independent cache while FakeIP stays on must be refused")
	}

	// Undoing every row leaves no plane at all, as the baseline had it (not an empty one that
	// would keep the revision pending with nothing to show).
	p := withFake
	for i := 0; i < 20; i++ {
		cs := Diff("", "", model.Profile{}, p, config.Config{}, config.Config{})
		if cs.Count() == 0 {
			break
		}
		var next model.Profile
		done := false
		for _, ch := range cs.Changes {
			if ch.UndoBlocked != "" {
				continue
			}
			np, _, err := Undo(model.Profile{}, p, config.Config{}, config.Config{}, reqFor(ch))
			if err != nil {
				t.Fatalf("row %q: %v", ch.Field, err)
			}
			next, done = np, true
			break
		}
		if !done {
			t.Fatalf("only blocked rows left: %+v", cs.Changes)
		}
		p = next
	}
	if p.DNS != nil {
		t.Errorf("undoing every row of a first-time plane must remove it, got %+v", p.DNS)
	}
}

func hasField(cs ChangeSet, field string) bool {
	for _, c := range cs.Changes {
		if c.Field == field {
			return true
		}
	}
	return false
}

// Every setting the desired revision hashes has a review row with a working Undo (the native
// resolver row had none, and the ports, fail-safe and gateway settings had no row at all).
func TestDiff_EverySettingRowIsUndoable(t *testing.T) {
	off := false
	mutate := map[string]func(c *config.Config){
		"Routing mode":                     func(c *config.Config) { c.RoutingMode = "hybrid" },
		"Flow offload":                     func(c *config.Config) { c.Offload = "sw" },
		"Offload devices":                  func(c *config.Config) { c.OffloadDevices = []string{"eth0", "br-lan"} },
		"Rule-set download route":          func(c *config.Config) { c.RuleSetDetour = "a" },
		"Block QUIC through tunnels":       func(c *config.Config) { c.BlockQUIC = true },
		"Native DNS resolver":              func(c *config.Config) { c.NativeResolver = &off },
		"Core override":                    func(c *config.Config) { c.CoreOverride = `{"log":{"level":"debug"}}` },
		"Gateway MTU":                      func(c *config.Config) { c.GatewayMTU = 1280 },
		"Gateway address":                  func(c *config.Config) { c.GatewayAddr = "172.21.0.1/30" },
		"Who runs WireGuard and AmneziaWG": func(c *config.Config) { c.NativeFirewallZone = "vpn" },
		"Proxy port":                       func(c *config.Config) { c.Ports.Mixed = 7891 },
		"DNS port":                         func(c *config.Config) { c.Ports.DNS = 5354 },
		"Core API port":                    func(c *config.Config) { c.Ports.Clash = 9091 },
		"Core API secret":                  func(c *config.Config) { c.Clash.Secret = "s3cret" },
		"sing-box binary":                  func(c *config.Config) { c.SingBox.Bin = "/opt/bin/sing-box" },
		"sing-box config file":             func(c *config.Config) { c.SingBox.Config = "/tmp/sb.json" },
		"Data folder":                      func(c *config.Config) { c.DataDir = "/opt/var/wh2" },
		"Fail-safe check target":           func(c *config.Config) { c.FailSafe.Target = "9.9.9.9" },
		"Fail-safe reboot":                 func(c *config.Config) { c.FailSafe.AutoReboot = true },
	}
	if len(mutate) != len(settingSpecs) {
		t.Fatalf("every setting row needs a case here: %d cases for %d settings", len(mutate), len(settingSpecs))
	}
	serving := model.Profile{DNS: &model.DNSSettings{Enabled: true, ServeClients: true}}
	for _, sp := range settingSpecs {
		t.Run(sp.label, func(t *testing.T) {
			mut := mutate[sp.label]
			if mut == nil {
				t.Fatalf("no case for %q", sp.label)
			}
			baseCfg := config.Config{Ports: config.Ports{Mixed: 7890, DNS: 5353, Clash: 9090}, Clash: config.Clash{Secret: "old"}}
			desCfg := baseCfg
			mut(&desCfg)
			cs := Diff("", "", serving, serving, baseCfg, desCfg)
			if cs.Count() != 1 || cs.Changes[0].Field != sp.label {
				t.Fatalf("want exactly the %q row, got %+v", sp.label, cs.Changes)
			}
			ch := cs.Changes[0]
			if sp.secret && (ch.Before == "old" || ch.After == "s3cret") {
				t.Errorf("a secret's value must not appear in its row: %+v", ch)
			}
			if (ch.Restarts != "") != ch.RequiresServiceRestart {
				t.Errorf("restarts %q disagrees with requires_service_restart %v", ch.Restarts, ch.RequiresServiceRestart)
			}
			_, gotC, err := Undo(serving, serving, baseCfg, desCfg, reqFor(ch))
			if err != nil {
				t.Fatalf("undo refused: %v", err)
			}
			if left := Diff("", "", serving, serving, baseCfg, gotC); left.Count() != 0 {
				t.Errorf("row still pending after its own undo: %+v", left.Changes)
			}
			_, gotC, err = Undo(serving, serving, baseCfg, desCfg, UndoRequest{Scope: ScopeAll})
			if err != nil || Diff("", "", serving, serving, baseCfg, gotC).Count() != 0 {
				t.Errorf("discard all left the row pending (err %v)", err)
			}
		})
	}
}

// The DNS port reaches the configuration only while the plane answers clients, so it is no row
// otherwise (the revision ignores it then, and a row would be a change nobody can apply).
func TestDiff_DNSPortOnlyWhileServing(t *testing.T) {
	b := config.Config{Ports: config.Ports{DNS: 5353}}
	d := config.Config{Ports: config.Ports{DNS: 5354}}
	if n := Diff("", "", model.Profile{}, model.Profile{}, b, d).Count(); n != 0 {
		t.Errorf("DNS port with no plane answering clients: %d rows, want 0", n)
	}
}

// Restarts names the plane a row restarts, which the review states once at the top.
func TestDiff_RestartsNamesThePlane(t *testing.T) {
	cs := Diff("", "", model.Profile{}, model.Profile{}, config.Config{}, config.Config{RoutingMode: "hybrid", FailSafe: config.FailSafe{Target: "9.9.9.9"}})
	got := map[string]string{}
	for _, c := range cs.Changes {
		got[c.Field] = c.Restarts
	}
	if got["Routing mode"] != RestartsDatapath || got["Fail-safe check target"] != "" {
		t.Errorf("restarts = %v, want datapath for the routing mode and nothing for the fail-safe target", got)
	}
}
