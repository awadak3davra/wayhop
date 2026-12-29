package server

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// On KeeneticOS a kill switch is held by the kernel plane. In a mode without it (mixed is the default)
// Review passed the profile with no word, and the list went by a plain route.
func TestPreflight_KeeneticKillSwitchWithoutThePlaneIsRefused(t *testing.T) {
	s, _ := backup_newServer(t)
	prof := model.Profile{
		Endpoints: []model.Endpoint{{ID: "nl", Engine: model.EngineExternal, Protocol: model.ProtoWireGuard, Enabled: true,
			Server: "203.0.113.1", Params: map[string]any{"interface": "nwg1"}}},
		Groups: []model.Group{{ID: "held", Type: model.GroupURLTest, Members: []string{"nl"}, KillSwitch: true},
			{ID: "open", Type: model.GroupURLTest, Members: []string{"nl"}}},
	}
	list := func(out string, on bool) []model.RoutingList {
		return []model.RoutingList{{ID: "tg", Name: "Telegram", Enabled: on, Outbound: out, Manual: []string{"198.51.100.0/24"}}}
	}
	refused := func(p model.Profile, plat platform.Platform, mode string) string {
		var off platform.OffloadState
		cfg := config.Config{RoutingMode: mode}
		var items []string
		for _, f := range evaluatePlanFindings(platform.CapabilitySet{}, s.preflightFor(cfg, p, platform.Capabilities{Platform: string(plat)}, off)) {
			if f.ID == findingKillSwitchNoPlane { // one card, which names every list
				if f.Severity != platform.SeverityBlocked || f.Blocks != platform.BlocksApply {
					t.Errorf("%s: severity %q, blocks %q", mode, f.Severity, f.Blocks)
				}
				items = append(items, f.Item)
			}
		}
		sort.Strings(items)
		return strings.Join(items, " ")
	}
	for _, mode := range []string{"", "mixed", "tun"} {
		p := prof
		p.RoutingLists = list("held", true)
		p.Rules = []model.Rule{{ID: "r1", Outbound: "held", IPCIDR: []string{"192.0.2.0/24"}}, {ID: "r2", Outbound: "held", Disabled: true}}
		if got := refused(p, platform.Keenetic, mode); got != "rule_r1 tg" {
			t.Errorf("mode %q: refused for %q, want the list and the enabled rule", mode, got)
		}
		if got := refused(p, platform.OpenWrt, mode); got != "" {
			t.Errorf("mode %q: refused on OpenWrt, whose guard holds it: %q", mode, got)
		}
		p.Rules, p.RoutingLists = nil, list("open", true)
		if got := refused(p, platform.Keenetic, mode); got != "" {
			t.Errorf("mode %q: refused without a kill switch: %q", mode, got)
		}
		p.RoutingLists = list("held", false)
		if got := refused(p, platform.Keenetic, mode); got != "" {
			t.Errorf("mode %q: refused for a list that is off: %q", mode, got)
		}
	}
	code, _, _, remedy := findingTemplate(PlanFinding{ID: findingKillSwitchNoPlane})
	if code != "KILLSWITCH_NO_PLANE" || !strings.Contains(remedy, "hybrid") {
		t.Errorf("explained as %q, %q", code, remedy)
	}
	// Settings renames hybrid on KeeneticOS; the advice named the OpenWrt words, which that list never shows.
	page, err := os.ReadFile("../../web/dist/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, named, _ := strings.Cut(remedy, "«")
	named, _, _ = strings.Cut(named, "»")
	if named == "" || !regexp.MustCompile(`replace\(modeHybrid, t\("`+regexp.QuoteMeta(named)+`[^"]*\(hybrid\)"\)\)`).Match(page) {
		t.Errorf("the advice names the mode %q, which Settings does not show on KeeneticOS", named)
	}
}
