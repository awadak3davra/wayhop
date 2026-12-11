package changeset

import (
	"encoding/json"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// noneOf fails when any of the secrets stands anywhere in the change set as it is sent to the panel.
func noneOf(t *testing.T, cs ChangeSet, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(cs)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("the review carries %q: %s", s, raw)
		}
	}
}

// The AmneziaWG 3 header protection key is a shared secret; the review printed the old and the new one.
func TestDiff_TheHeaderProtectionKeyIsNeverShown(t *testing.T) {
	const oldKey, newKey = "old-header-protection-key", "new-header-protection-key" // not key-shaped: the publish gate looks for those
	b := ep("a", "A", func(e *model.Endpoint) { e.Params["header_protection_key"] = oldKey })
	d := ep("a", "A", func(e *model.Endpoint) { e.Params["header_protection_key"] = newKey })
	cs := Diff("", "", model.Profile{Endpoints: []model.Endpoint{b}}, model.Profile{Endpoints: []model.Endpoint{d}}, config.Config{}, config.Config{})
	if cs.Count() != 1 || !cs.Changes[0].Secret {
		t.Fatalf("changes %+v, want one row marked secret", cs.Changes)
	}
	noneOf(t, cs, oldKey, newKey)
	if !IsSecretField("header_protection_key") {
		t.Error("header_protection_key is not in the secret list")
	}
}

// A feed, probe or plugin setting can hold a provider's token: in the URL's userinfo or query, or in
// a plugin's path. The rows printed them in full. The change is still a row, and it still says that
// something changed when the token is all that did.
func TestDiff_URLsAndPluginOptionsAreShownWithoutTheirCredentials(t *testing.T) {
	list := func(src, cidr, dom string) model.RoutingList {
		return model.RoutingList{ID: "r", Name: "R", Enabled: true, Outbound: "direct", Source: src, CIDRSource: cidr, DomainSource: dom}
	}
	endpoint := func(health, opts string) model.Endpoint {
		return ep("a", "A", func(e *model.Endpoint) {
			e.Health = &model.Health{URL: health, Interval: 30}
			e.Params["plugin_opts"] = opts
		})
	}
	base := model.Profile{
		RoutingLists: []model.RoutingList{list("https://u:OLDTOK1@lists.example/a.srs", "https://lists.example/ip.txt?token=OLDTOK2", "https://lists.example/names.txt?key=OLDTOK3&v=1")},
		Endpoints:    []model.Endpoint{endpoint("https://probe.example/gen?key=OLDTOK4", "mode=websocket;path=/OLDTOK5;host=cdn.example")},
	}
	desired := model.Profile{
		RoutingLists: []model.RoutingList{list("https://u:NEWTOK1@lists.example/a.srs", "https://lists.example/ip.txt?token=NEWTOK2", "https://lists.example/names.txt?key=NEWTOK3&v=1")},
		Endpoints:    []model.Endpoint{endpoint("https://probe.example/gen?key=NEWTOK4", "mode=websocket;path=/NEWTOK5;host=cdn.example")},
	}
	cs := Diff("", "", base, desired, config.Config{}, config.Config{})
	noneOf(t, cs, "OLDTOK", "NEWTOK")
	for field, want := range map[string]string{
		"Source URL":       "https://lists.example/a.srs",
		"IP feed source":   "https://lists.example/ip.txt?token=…",
		"Name feed source": "https://lists.example/names.txt?key=…&v=…",
	} {
		c := find(t, cs, "r", field)
		if c.Before != want || c.After != want+" (edited)" {
			t.Errorf("%s: %q -> %q, want %q -> %q", field, c.Before, c.After, want, want+" (edited)")
		}
	}
	if c := find(t, cs, "a", "Health test"); !strings.HasPrefix(c.Before, "https://probe.example/gen?key=…") || !strings.HasSuffix(c.After, "(edited)") {
		t.Errorf("health test row: %q -> %q", c.Before, c.After)
	}
	var plugin *Change
	for i, c := range cs.Changes {
		if c.ID == "a" && strings.Contains(strings.ToLower(c.Field), "plugin") {
			plugin = &cs.Changes[i]
		}
	}
	if plugin == nil || plugin.Before != "mode=websocket;path=…;host=cdn.example" || plugin.After != plugin.Before+" (edited)" {
		t.Fatalf("plugin options row: %+v", plugin)
	}
	// What is not a credential still reads in full, and a real change of address shows both.
	if got := reviewURL("https://lists.example/a/b.txt"); got != "https://lists.example/a/b.txt" {
		t.Errorf("a plain URL was rewritten: %q", got)
	}
	if got := reviewURL("not a url"); got != "not a url" {
		t.Errorf("text that is not a URL was rewritten: %q", got)
	}
	// An address the URL parser refuses, or reads no userinfo from, is stored all the same: a password
	// with "#" or "/" in it, a bad escape in the path. Nothing of it is shown.
	for _, bad := range []string{
		"https://user:pa#SECRETPW@lists.example/a.srs",
		"https://user:pa/SECRETPW@lists.example/a.srs",
		"https://user:1234#SECRETPW@lists.example/a.srs",
		"https://lists.example/a%zz.srs?token=SECRETPW",
		"https://user:SECRETPW@[bad/a.srs",
	} {
		if got := reviewURL(bad); strings.Contains(got, "SECRETPW") || strings.Contains(got, "user") || !strings.HasPrefix(got, "https://…") {
			t.Errorf("reviewURL(%q) = %q, want nothing of it shown", bad, got)
		}
	}
	moved := Diff("", "", model.Profile{RoutingLists: []model.RoutingList{list("https://a.example/x.srs", "", "")}},
		model.Profile{RoutingLists: []model.RoutingList{list("https://b.example/x.srs", "", "")}}, config.Config{}, config.Config{})
	if c := find(t, moved, "r", "Source URL"); c.Before != "https://a.example/x.srs" || c.After != "https://b.example/x.srs" {
		t.Errorf("a moved feed: %q -> %q", c.Before, c.After)
	}
}

// With no routing mode chosen the legacy gateway switch picks it. Turning that switch on moves the
// router from mixed to tun: the revision moved and the review had no row, so nothing to read and
// nothing to undo.
func TestDiff_TheGatewaySwitchIsARoutingModeChange(t *testing.T) {
	bc, dc := config.Config{}, config.Config{Gateway: true}
	cs := Diff("", "", model.Profile{}, model.Profile{}, bc, dc)
	c := find(t, cs, "settings", "Routing mode")
	if c.Before != "default (mixed)" || c.After != "default (tun)" || !c.MayInterrupt {
		t.Fatalf("row %+v, want default (mixed) -> default (tun), marked as possibly interrupting", c)
	}
	_, got, err := Undo(model.Profile{}, model.Profile{}, bc, dc, UndoRequest{Scope: ScopeField, ID: "settings", ObjectType: "setting", Field: "Routing mode"})
	if err != nil || got.Gateway || got.RoutingMode != "" {
		t.Fatalf("undo: %v, gateway %v mode %q, want the baseline back", err, got.Gateway, got.RoutingMode)
	}
	if _, got, err := Undo(model.Profile{}, model.Profile{}, bc, dc, UndoRequest{Scope: ScopeAll}); err != nil || got.Gateway {
		t.Fatalf("discard all: %v, gateway %v", err, got.Gateway)
	}
	// The same mode spelled two ways is no change, and the switch under a chosen mode decides nothing.
	for _, pair := range [][2]config.Config{
		{{}, {RoutingMode: "mixed"}},
		{{Gateway: true}, {RoutingMode: "tun"}},
		{{RoutingMode: "fast"}, {RoutingMode: "fast", Gateway: true}},
	} {
		if cs := Diff("", "", model.Profile{}, model.Profile{}, pair[0], pair[1]); cs.Count() != 0 {
			t.Errorf("%+v -> %+v: %+v, want no row (the effective mode is the same)", pair[0], pair[1], cs.Changes)
		}
	}
	if c := find(t, Diff("", "", model.Profile{}, model.Profile{}, config.Config{}, config.Config{RoutingMode: "fast"}), "settings", "Routing mode"); c.Before != "default (mixed)" || c.After != "fast" {
		t.Errorf("choosing a mode: %q -> %q", c.Before, c.After)
	}
}

// Rules are matched in order. Two overlapping rules swapped changed where traffic goes, moved the
// revision, and showed nothing; Undo had nothing to act on.
func TestDiff_AReorderOfRulesIsShownAndCanBeUndone(t *testing.T) {
	rule := func(id, out string) model.Rule {
		return model.Rule{ID: id, Outbound: out, Domain: []string{"x.example"}}
	}
	ids := func(p model.Profile) string { return strings.Join(idsOf(p.Rules, ruleID), " ") }
	base := model.Profile{Rules: []model.Rule{rule("ra", "direct"), rule("rb", "block"), rule("rc", "direct")}}
	desired := model.Profile{Rules: []model.Rule{rule("rb", "block"), rule("ra", "direct"), rule("rc", "direct")}}
	cs := Diff("", "", base, desired, config.Config{}, config.Config{})
	if cs.Count() != 2 {
		t.Fatalf("changes %+v, want a Position row for each of the two rules that changed places", cs.Changes)
	}
	c := find(t, cs, "rb", "Position")
	if c.Action != ActionReordered || c.Before != "#2" || c.After != "#1" || c.ObjectType != "rule" || !c.RequiresApply {
		t.Fatalf("row %+v", c)
	}
	// One row's undo puts the order back; the other row goes with it.
	p, _, err := Undo(base, desired, config.Config{}, config.Config{}, UndoRequest{Scope: ScopeField, ID: "rb", ObjectType: "rule", Field: "Position"})
	if err != nil || ids(p) != "ra rb rc" {
		t.Fatalf("undo of the Position row: %v, order %q", err, ids(p))
	}
	if left := Diff("", "", base, p, config.Config{}, config.Config{}); left.Count() != 0 {
		t.Fatalf("rows left after the undo: %+v", left.Changes)
	}
	if ids(desired) != "rb ra rc" {
		t.Fatalf("the undo wrote into the profile it was given: %q", ids(desired))
	}
	for _, req := range []UndoRequest{{Scope: ScopeAll}, {Scope: ScopeObject, ID: "ra", ObjectType: "rule"}, {Scope: ScopeSubsystem, Subsystem: SubDeviceRules}} {
		p, _, err := Undo(base, desired, config.Config{}, config.Config{}, req)
		if err != nil || ids(p) != "ra rb rc" {
			t.Errorf("%+v: %v, order %q, want the baseline order", req, err, ids(p))
		}
	}
	// An added or a removed rule moves nothing, and an edit of what a rule says is undone in place.
	added := model.Profile{Rules: []model.Rule{rule("new", "direct"), rule("ra", "direct"), rule("rc", "direct")}}
	for _, c := range Diff("", "", base, added, config.Config{}, config.Config{}).Changes {
		if c.Field == "Position" {
			t.Errorf("an add and a removal made a Position row: %+v", c)
		}
	}
	edited := model.Profile{Rules: []model.Rule{rule("rb", "direct"), rule("ra", "direct"), rule("rc", "direct")}}
	p, _, err = Undo(base, edited, config.Config{}, config.Config{}, UndoRequest{Scope: ScopeField, ID: "rb", ObjectType: "rule", Field: "Rule definition"})
	if err != nil || ids(p) != "rb ra rc" || p.Rules[0].Outbound != "block" {
		t.Fatalf("undo of the definition row: %v, order %q, rb -> %q; want rb reset where it stands", err, ids(p), p.Rules[0].Outbound)
	}
}

// The refresh interval of a list with a rule-set URL of its own is written into the core's
// configuration, so Apply restarts the core; of a list without one it is the daemon's own timer.
func TestDiff_AutoUpdateOfARemoteRuleSetRestartsTheCore(t *testing.T) {
	list := func(src string, hours int) model.RoutingList {
		return model.RoutingList{ID: "r", Name: "R", Enabled: true, Outbound: "direct", Source: src, RefreshHours: hours}
	}
	for _, tt := range []struct {
		src  string
		want bool
	}{{"https://lists.example/a.srs", true}, {"", false}} {
		cs := Diff("", "", model.Profile{RoutingLists: []model.RoutingList{list(tt.src, 24)}},
			model.Profile{RoutingLists: []model.RoutingList{list(tt.src, 6)}}, config.Config{}, config.Config{})
		if c := find(t, cs, "r", "Auto-update"); c.RequiresServiceRestart != tt.want {
			t.Errorf("source %q: restart = %v, want %v", tt.src, c.RequiresServiceRestart, tt.want)
		}
	}
}

// CarrySettings is how an undo's result reaches the live configuration: every reviewable setting the
// undo changed, and no other.
func TestCarrySettings_WritesEveryReviewableSettingTheUndoChanged(t *testing.T) {
	from := config.Config{GatewayMTU: 1280, GatewayAddr: "10.9.0.1/30", Offload: "hw", Gateway: true}
	from.Ports.Mixed, from.Ports.DNS = 7001, 5354
	to := from
	to.GatewayMTU, to.GatewayAddr, to.Gateway = 0, "", false
	to.Ports.Mixed = 0
	live := from
	live.Offload = "sw" // saved from the panel while the undo ran: not the undo's to touch
	live.Listen = "192.168.50.7:8088"
	if !CarrySettings(&live, from, to) {
		t.Fatal("four settings differ, none carried")
	}
	if live.GatewayMTU != 0 || live.GatewayAddr != "" || live.Gateway || live.Ports.Mixed != 0 {
		t.Errorf("not carried: mtu %d addr %q gateway %v proxy port %d", live.GatewayMTU, live.GatewayAddr, live.Gateway, live.Ports.Mixed)
	}
	if live.Offload != "sw" || live.Ports.DNS != 5354 || live.Listen != "192.168.50.7:8088" {
		t.Errorf("touched what the undo did not change: offload %q dns port %d listen %q", live.Offload, live.Ports.DNS, live.Listen)
	}
	if CarrySettings(&live, to, to) || !SettingsEqual(to, to) || SettingsEqual(from, to) {
		t.Error("equal settings carried something, or the comparison is off")
	}
	// Every row of the table can be carried: each spec's own value comes out equal after it.
	for _, sp := range settingSpecs {
		var a config.Config
		b := richSettings()
		if sp.value(a) == sp.value(b) {
			t.Errorf("%s: richSettings does not set it, so the test covers nothing for it", sp.label)
			continue
		}
		CarrySettings(&a, a, b)
		if sp.value(a) != sp.value(b) {
			t.Errorf("%s: not carried (%q, want %q)", sp.label, sp.value(a), sp.value(b))
		}
	}
}

// richSettings sets every reviewable setting away from the zero configuration's value.
func richSettings() config.Config {
	off := false
	c := config.Config{RoutingMode: "fast", Offload: "hw", OffloadDevices: []string{"eth0", "wlan0"}, RuleSetDetour: "exit-1",
		BlockQUIC: true, NativeResolver: &off, CoreOverride: `{"log":{"level":"debug"}}`, GatewayMTU: 1280,
		GatewayAddr: "10.9.0.1/30", NativeFirewallZone: "vpn", DataDir: "/opt/var/wayhop"}
	c.Ports.Mixed, c.Ports.DNS, c.Ports.Clash = 7001, 5354, 9191
	c.Clash.Secret = "s3cr3t"
	c.SingBox.Bin, c.SingBox.Config = "/opt/bin/sing-box", "/opt/etc/sing-box.json"
	c.FailSafe.Target, c.FailSafe.AutoReboot = "9.9.9.9", true
	return c
}
