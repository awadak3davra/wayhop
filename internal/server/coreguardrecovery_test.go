package server

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

func TestRecoveryNames(t *testing.T) {
	got := recoveryNames([]string{
		"0.openwrt.pool.ntp.org 1.openwrt.pool.ntp.org 192.0.2.123\n",
		"# distfeeds\nsrc/gz openwrt_core https://downloads.openwrt.org/releases/23.05.5/targets/x/y/packages\n" +
			"src/gz openwrt_base https://downloads.openwrt.org/releases/23.05.5/packages/z/base\n",
		"https://mirror.example.net/snapshots/packages/x86_64/base/packages.adb\n@local /root/pkgs\n",
		"ntp-single-label\n",
	})
	want := []string{"0.openwrt.pool.ntp.org", "1.openwrt.pool.ntp.org", "downloads.openwrt.org", "mirror.example.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("recovery names = %v, want %v", got, want)
	}
}

func TestGuardUpstreamAddrs(t *testing.T) {
	got := guardUpstreamAddrs([]string{"203.0.113.53", "127.0.0.1#5053", "127.0.0.1", "::1", "2001:db8::53@wan",
		"198.51.100.1#5353@eth1", "0.0.0.0", "dns.example", "203.0.113.53"})
	want := []string{"203.0.113.53:53", "127.0.0.1:5053", "[2001:db8::53]:53", "198.51.100.1:5353"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("upstreams = %v, want %v", got, want)
	}
}

// Gap D: while the guard's form refuses every name, WayHop's own lookups (the loopback resolver of
// resolv.conf) go to dnsmasq's upstreams; any other resolver is left alone, and the bypass ends with
// the guard.
func TestCoreGuardRefuseAllBypassesDnsmasqForWayHop(t *testing.T) {
	env := coreguardtest_server(t)
	s := env.s
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	prevUp := guardUpstreamsOf
	guardUpstreamsOf = func() []string { return []string{"127.0.0.1", "203.0.113.53"} }
	t.Cleanup(func() { guardUpstreamsOf = prevUp })
	build := s.coreGuardBuildOf
	refuseAll := true
	s.coreGuardBuildOf = func(ctx context.Context, c *appliedRevision) (*coreGuardForm, error) {
		f, err := build(ctx, c)
		if err == nil {
			f.Rev.Materialization.Kernel.Plan = &pbr.Plan{RefuseAllNames: refuseAll}
		}
		return f, err
	}
	ctx := context.Background()
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("no guard: %s", got)
	}
	env.set(coreObservation{Present: false})
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	for addr, want := range map[string]string{
		"127.0.0.1:53":   "203.0.113.53:53",
		"[::1]:53":       "203.0.113.53:53",
		"9.9.9.9:53":     "9.9.9.9:53",
		"127.0.0.1:5053": "127.0.0.1:5053",
	} {
		if got := s.routerResolverAddr(addr); got != want {
			t.Errorf("%s -> %s, want %s", addr, got, want)
		}
	}
	env.set(coreObservation{Present: true})
	s.coreGuardTick(ctx) // the binary is back: lifted
	if s.coreGuardRecordNow() != nil {
		t.Fatal("not lifted")
	}
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("after the lift: %s", got)
	}
	// A form that refuses only some names leaves WayHop's lookups to dnsmasq.
	refuseAll = false
	env.set(coreObservation{Present: false})
	s.coreGuard.mu.Lock()
	s.coreGuard.nextTry = s.coreGuard.nextTry.AddDate(-1, 0, 0)
	s.coreGuard.mu.Unlock()
	s.coreGuardTick(ctx)
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged again")
	}
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("partial refusal: %s", got)
	}
}

// The recovery exceptions are an OpenWrt matter: KeeneticOS's own programs resolve through NDM.
func TestGuardRecoveryOptionsOpenWrtOnly(t *testing.T) {
	prev := guardRecoveryNamesOf
	guardRecoveryNamesOf = func(context.Context) []string { return []string{"ntp.example"} }
	t.Cleanup(func() { guardRecoveryNamesOf = prev })
	env := coreguardtest_server(t)
	s := env.s
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	if got := s.guardRecoveryOptions(context.Background()); !reflect.DeepEqual(got, []string{"ntp.example"}) {
		t.Fatalf("OpenWrt: %v", got)
	}
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	if got := s.guardRecoveryOptions(context.Background()); got != nil {
		t.Fatalf("KeeneticOS: %v", got)
	}
}

// coreguardtest_refuseAll is a guard engaged on OpenWrt whose form refuses every name.
func coreguardtest_refuseAll(t *testing.T, upstreams func() []string) *coreguardtest_env {
	t.Helper()
	env := coreguardtest_server(t)
	s := env.s
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	prevUp := guardUpstreamsOf
	guardUpstreamsOf = upstreams
	t.Cleanup(func() { guardUpstreamsOf = prevUp })
	build := s.coreGuardBuildOf
	s.coreGuardBuildOf = func(ctx context.Context, c *appliedRevision) (*coreGuardForm, error) {
		f, err := build(ctx, c)
		if err == nil {
			f.Rev.Materialization.Kernel.Plan = &pbr.Plan{RefuseAllNames: true}
		}
		return f, err
	}
	env.set(coreObservation{Present: false})
	s.coreGuardTick(context.Background())
	if s.coreGuardRecordNow() == nil {
		t.Fatal("not engaged")
	}
	return env
}

// A Test over the refuse-all form runs a configuration whose DNS may go through the tunnel the form
// kill-switched: WayHop's own lookups stay with the router's resolver for the Test, and bypass
// dnsmasq again once the Test is rolled back to the form.
func TestCoreGuardBypassOffDuringATest(t *testing.T) {
	env := coreguardtest_refuseAll(t, func() []string { return []string{"203.0.113.53"} })
	s := env.s
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "203.0.113.53:53" {
		t.Fatalf("engaged: %s", got)
	}
	s.recordApplied(false, &appliedRevision{Rev: "test-rev", At: 2,
		Materialization: *applytest_materialization(ExecutionEnsurePresent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)})
	if s.coreGuardRecordNow() == nil {
		t.Fatal("the Test dropped the guard record")
	}
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("during the Test: %s", got)
	}
	s.recordRollback()
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "203.0.113.53:53" {
		t.Fatalf("rolled back to the form: %s", got)
	}
	// Routing switched off: the form is not what runs either.
	s.publishRoutingOff(&routingOffRecord{}, false)
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("routing off: %s", got)
	}
	s.publishRoutingOn()
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "203.0.113.53:53" {
		t.Fatalf("routing on again: %s", got)
	}
}

// dnsmasq's upstreams are read when WayHop looks a name up, not once at engage: the guard can engage
// at boot before the WAN's lease names any, and a PPPoE reconnect changes them. A read is kept for
// guardUpstreamsTTL (an empty one for guardUpstreamsRetry).
func TestCoreGuardBypassReadsUpstreamsLazily(t *testing.T) {
	var mu sync.Mutex
	var ups []string
	reads := 0
	now := time.Unix(1_000_000, 0)
	prevNow := guardNow
	guardNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	t.Cleanup(func() { guardNow = prevNow })
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	setUps := func(v ...string) { mu.Lock(); ups = v; mu.Unlock() }
	env := coreguardtest_refuseAll(t, func() []string { mu.Lock(); defer mu.Unlock(); reads++; return ups })
	s := env.s
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("no upstreams yet: %s", got)
	}
	setUps("203.0.113.53") // the WAN lease arrives
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "127.0.0.1:53" {
		t.Fatalf("within the retry wait: %s", got)
	}
	advance(guardUpstreamsRetry)
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "203.0.113.53:53" {
		t.Fatalf("after the lease: %s", got)
	}
	setUps("198.51.100.53") // PPPoE reconnected with other servers
	advance(guardUpstreamsTTL - time.Second)
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "203.0.113.53:53" {
		t.Fatalf("within the TTL: %s", got)
	}
	advance(time.Second)
	if got := s.routerResolverAddr("127.0.0.1:53"); got != "198.51.100.53:53" {
		t.Fatalf("after the TTL: %s", got)
	}
	mu.Lock()
	n := reads
	mu.Unlock()
	if n != 3 {
		t.Fatalf("upstreams read %d times, want 3", n)
	}
}

// The guard's message names the bypass of WayHop's own lookups only when setGuardBypass puts one in
// place for the form, and the recovery names only when the plan keeps some answered.
func TestGuardRecoveryLine(t *testing.T) {
	all := &pbr.Plan{RefuseAllNames: true, RefuseAllExcept: []string{"ntp.example"}}
	cases := []struct {
		plan   *pbr.Plan
		bypass bool
		has    []string
		hasNot []string
	}{
		{all, true, []string{"NTP servers", "WayHop's own downloads", "can recover"}, nil},
		{all, false, []string{"NTP servers", "can recover"}, []string{"WayHop's own"}},
		{&pbr.Plan{RefuseAllNames: true}, true, []string{"WayHop's own downloads"}, []string{"NTP"}},
		{&pbr.Plan{RefuseAllNames: true}, false, nil, nil},
		{&pbr.Plan{RefusedNames: []string{"a.example"}}, true, nil, nil},
		{nil, true, nil, nil},
	}
	for i, c := range cases {
		got := guardRecoveryLine(c.plan, c.bypass)
		if len(c.has) == 0 && got != "" {
			t.Errorf("%d: %q, want none", i, got)
		}
		for _, w := range c.has {
			if !strings.Contains(got, w) {
				t.Errorf("%d: %q lacks %q", i, got, w)
			}
		}
		for _, w := range c.hasNot {
			if strings.Contains(got, w) {
				t.Errorf("%d: %q has %q", i, got, w)
			}
		}
	}
	env := coreguardtest_server(t)
	if env.s.guardBypassApplies(all) {
		t.Error("the bypass applies off OpenWrt")
	}
	env.s.platformOf = func() platform.Platform { return platform.OpenWrt }
	if !env.s.guardBypassApplies(all) || env.s.guardBypassApplies(&pbr.Plan{}) {
		t.Error("OpenWrt: the bypass follows RefuseAllNames")
	}
}
