package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/util"
)

func kimiD12CoreFreeFixture(t *testing.T, mutate func(*config.Config, *model.Profile)) openwrtCoreFreeFixture {
	t.Helper()
	return openwrtCoreFreeTestFixture(t, func(cfg *config.Config, profile *model.Profile) {
		var keep []model.RoutingList
		for _, rl := range profile.RoutingLists {
			if rl.Source == "" {
				keep = append(keep, rl)
			}
		}
		profile.RoutingLists = keep
		if mutate != nil {
			mutate(cfg, profile)
		}
	})
}

func TestKIMID12CoreFreeAWGDiagnosticsUseKernelIface(t *testing.T) {
	f := kimiD12CoreFreeFixture(t, nil)
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("test setup: core action = %v", m.Core.Action)
	}
	prof := f.desired.Profile
	if got, want := derivedEgressIface(&prof, "awg", 0), util.AWGIface("awg"); got != want {
		t.Fatalf("derivedEgressIface(awg) = %q, want kernel device %q", got, want)
	}
}

func TestKIMID12CoreFreeExitIPProbesKernelIface(t *testing.T) {
	f := kimiD12CoreFreeFixture(t, nil)
	m := f.materialize(t)
	f.server.applyStateDir = f.desired.Config.DataDir
	f.server.recordApplied(true, &appliedRevision{
		Rev: "core-free", Desired: &appliedDesired{Profile: f.desired.Profile, Config: f.desired.Config}, Materialization: m,
	})
	// No Clash probe, including loopback, is needed or allowed in this test.
	f.server.cfg.Clash.Controller = ""
	calls := fakeProbe(t, func(iface string, _ int) string {
		if iface == "awg-existing" {
			return "198.51.100.250"
		}
		return ""
	})
	e := f.desired.Profile.EndpointByID("external")
	if e == nil {
		t.Fatal("test setup: external endpoint missing")
	}
	ip, probed := f.server.resolveExitIP(context.Background(), e, exitips_facts(f.server))
	if ip != "198.51.100.250" || !probed || len(*calls) == 0 {
		t.Fatalf("resolveExitIP = (%q, %v), probes %v; want the measured tunnel exit", ip, probed, *calls)
	}
}

func TestKIMID12CoreFreeReviewSkipsCoreInlineWarning(t *testing.T) {
	f := kimiD12CoreFreeFixture(t, func(_ *config.Config, profile *model.Profile) {
		names := make([]string, 0, coreInlineWarnEntries+1)
		for i := 0; i <= coreInlineWarnEntries; i++ {
			names = append(names, fmt.Sprintf("host-%05d.example", i))
		}
		profile.RoutingLists[0].Manual = names
	})
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("test setup: core action = %v", m.Core.Action)
	}
	// Review adds the inline-size finding only while the core runs (applyplan.go, coreRuns).
	if f.server.datapathRequiresCore(f.desired.Config, f.desired.Profile) {
		t.Fatal("Review would charge the names to a core this plane does not start")
	}
}

func TestKIMID12CoreFreeSpeedtestBindsGroupRoute(t *testing.T) {
	f := kimiD12CoreFreeFixture(t, func(_ *config.Config, profile *model.Profile) {
		profile.Groups = append(profile.Groups, model.Group{
			ID: "grouped", Name: "Grouped", Type: model.GroupSelector, Members: []string{"external"},
		})
		profile.RoutingLists[0].Outbound = "grouped"
		profile.RoutingLists[0].Manual = []string{speedHost}
	})
	m := f.materialize(t)
	if m.Core.Action != ExecutionEnsureAbsent {
		t.Fatalf("test setup: core action = %v", m.Core.Action)
	}
	stubSpeedLookup(t)
	previous := speedBindDial
	speedBindDial = func(link string) func(context.Context, string, string) (net.Conn, error) {
		if link != "awg-existing" {
			return nil
		}
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no dial in a test")
		}
	}
	t.Cleanup(func() { speedBindDial = previous })
	var seen speedRunSeen
	f.server.speedRunOf = fakeSpeedRun(&seen)
	answer := postSpeed(t, f.server, `{"bytes":20000}`)
	if seen.proxy || seen.link != "awg-existing" || answer.Via == "direct" {
		t.Fatalf("group route ran %+v and reported %q; want a direct socket bound to awg-existing", seen, answer.Via)
	}
}
