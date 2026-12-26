package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeRuledCore struct {
	pid, reloads int
	started      time.Time
	stopped      bool
}

func (c *fakeRuledCore) Desired() bool        { return true }
func (c *fakeRuledCore) Running() bool        { return !c.stopped }
func (c *fakeRuledCore) PID() int             { return c.pid }
func (c *fakeRuledCore) StartedAt() time.Time { return c.started }
func (c *fakeRuledCore) Reload() error        { c.reloads++; c.pid++; c.started = time.Now(); return nil }

const (
	routerRules = "0:\tfrom all lookup local \n150:\tfrom all fwmark 0x20000/0xff0000 lookup 151 \n32766:\tfrom all lookup main \n"
	coreRules   = routerRules + "9000:\tfrom all fwmark 0x2024 lookup unspec local\n9001:\tfrom all fwmark 0x2023 lookup 2022 \n"
)

// `/etc/init.d/network restart` on OpenWrt drops every rule on the router. The plane's were put back; the
// core's were not, and the LAN had no UDP until someone restarted the core.
func TestCoreIsRestartedWhenItsRulesAreTakenAway(t *testing.T) {
	noReconcileSettle(t)
	s, _ := applytest_server(t)
	c := &fakeRuledCore{pid: 10, started: time.Now()}
	listing, failed := coreRules, error(nil)
	s.coreRules.core = c
	s.coreRules.rules = func(context.Context) (string, error) { return listing, failed }
	// No kernel plane: a configuration with proxies only loses the rules all the same.
	m := applyboot_kernelMaterialization()
	m.Kernel = executionKernelArtifactV1{Action: ExecutionEnsureAbsent}
	m.Core = executionCoreArtifactV1{Action: ExecutionEnsurePresent, Config: []byte(`{"inbounds":[{"type":"mixed"},{"type":"tun","auto_route":true}]}`)}
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: m})
	tick := func(want int, why string) {
		t.Helper()
		s.reconcileKernelPlane(context.Background())
		if c.reloads != want {
			t.Fatalf("%s: %d restarts, want %d", why, c.reloads, want)
		}
	}
	tick(0, "rules in place")
	listing, failed = "", errors.New("ip: not found")
	tick(0, "a listing that cannot be read")
	listing, failed = routerRules, nil
	tick(1, "rules gone")
	tick(1, "the new core has not added its rules yet")
	listing = coreRules
	tick(1, "the new core's rules are in")
	listing = routerRules
	tick(1, "taken away again at once: not another restart within the pause")
	s.coreRules.last = time.Now().Add(-coreRulesPause)
	tick(2, "and after the pause")
	// The restart did not help: the rules do not come back, and the core is not restarted for ever.
	s.coreRules.last, c.started = time.Now().Add(-time.Hour), time.Now().Add(-time.Hour)
	tick(2, "a restart that brought nothing back")

	// Never seen with this core (the daemon started after the loss): once, after its time to start.
	s.coreRules = coreRulesWatch{core: c, rules: s.coreRules.rules}
	c.started = time.Now()
	tick(2, "a core that is still starting")
	c.started = time.Now().Add(-coreRulesGrace)
	tick(3, "a core that has had its time")
	c.stopped = true
	s.coreRules = coreRulesWatch{core: c, rules: s.coreRules.rules}
	tick(3, "a stopped core")
}

func TestTunRuleTable(t *testing.T) {
	for config, want := range map[string]int{
		`{"inbounds":[{"type":"tun","auto_route":true}]}`:                             2022,
		`{"inbounds":[{"type":"tun","auto_route":true,"iproute2_table_index":3000}]}`: 3000,
		`{"inbounds":[{"type":"tun","auto_route":false}]}`:                            0,
		`{"inbounds":[{"type":"mixed"}]}`:                                             0,
		`{`:                                                                           0,
	} {
		if got := tunRuleTable([]byte(config)); got != want {
			t.Errorf("%s: table %d, want %d", config, got, want)
		}
	}
}
