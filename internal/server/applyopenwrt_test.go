package server

import (
	"context"
	"errors"
	"strings"
	"testing"

	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

type exactOpenWrtRunner struct {
	network  string
	firewall string
	staged   []string
	calls    []string
}

func (runner *exactOpenWrtRunner) Run(_ context.Context, _ string, name string, args ...string) (string, error) {
	cmd := name
	if len(args) != 0 {
		cmd = args[len(args)-1]
	}
	runner.calls = append(runner.calls, cmd)
	if !validExactOpenWrtCommand(cmd) {
		return "", errExactOpenWrtPlan // the router's own runner never starts it
	}
	switch {
	case cmd == "uci changes", cmd == "uci changes network", cmd == "uci changes firewall":
		return "", nil
	case cmd == "uci show network":
		return runner.network + renderExactOpenWrtStaged(runner.staged), nil
	case cmd == "uci show firewall":
		return runner.firewallNow(), nil
	case strings.HasPrefix(cmd, "uci add_list firewall."):
		// The zone attach shows in the next read, as on the router: the apply reads it back.
		assignment := strings.TrimPrefix(cmd, "uci add_list ")
		key, value, _ := strings.Cut(assignment, "=")
		lines := strings.Split(strings.TrimRight(runner.firewallNow(), "\n"), "\n")
		merged := false
		for i := range lines {
			if strings.HasPrefix(lines[i], key+"=") {
				lines[i] += " " + value
				merged = true
			}
		}
		if !merged {
			lines = append(lines, assignment)
		}
		runner.firewall = strings.Join(lines, "\n") + "\n"
		return "", nil
	case strings.HasPrefix(cmd, "uci set network."), strings.HasPrefix(cmd, "uci add_list network."),
		strings.HasPrefix(cmd, "uci -q delete network."):
		runner.staged = append(runner.staged, cmd)
		return "", nil
	case cmd == "uci commit network":
		runner.network += renderExactOpenWrtStaged(runner.staged)
		runner.staged = nil
		return "", nil
	default:
		return "", nil
	}
}

func (runner *exactOpenWrtRunner) firewallNow() string {
	if runner.firewall != "" {
		return runner.firewall
	}
	return "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n"
}

func TestExactOpenWrtCommandEnvelopeRejectsShellEscape(t *testing.T) {
	valid := []string{
		"uci changes", "uci changes network", "uci changes firewall", "uci show network", "uci commit network",
		"/etc/init.d/network reload", "/etc/init.d/firewall reload",
		"ifdown wr_1a2b3c4d",
		"uci set network.wg0.description='safe; still quoted'",
		"uci del_list firewall.@zone[2].network='wr_1a2b3c4d'",
		`uci set network.wg0.description='it'"'"'s safe'`,
	}
	for _, command := range valid {
		if !validExactOpenWrtCommand(command) {
			t.Errorf("valid command rejected: %q", command)
		}
	}
	invalid := []string{
		"uci changes; reboot", "uci show network | cat", "uci commit network-now",
		"ifdown", "ifdown -a", "ifdown wr_good other",
		"uci set network.wg0=x && reboot", "uci set network.wg0='unterminated",
		`uci set network.wg0="$(reboot)"`, "sh -c reboot", "uci show network\nreboot",
	}
	for _, command := range invalid {
		if validExactOpenWrtCommand(command) {
			t.Errorf("unsafe command accepted: %q", command)
		}
	}
}

func renderExactOpenWrtStaged(commands []string) string {
	var lines []string
	for _, command := range commands {
		var assignment string
		switch {
		case strings.HasPrefix(command, "uci set network."):
			assignment = strings.TrimPrefix(command, "uci set ")
		case strings.HasPrefix(command, "uci add_list network."):
			assignment = strings.TrimPrefix(command, "uci add_list ")
		default:
			continue
		}
		eq := strings.IndexByte(assignment, '=')
		if eq < 1 {
			continue
		}
		key := assignment[:eq]
		value := assignment[eq+1:]
		merged := false
		for i := range lines {
			if strings.HasPrefix(lines[i], key+"=") {
				if strings.HasPrefix(command, "uci add_list ") {
					lines[i] += " " + value
				} else {
					lines[i] = assignment
				}
				merged = true
				break
			}
		}
		if !merged {
			lines = append(lines, assignment)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func TestExactOpenWrtNativeAdapterConsumesCapturedPlan(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := &exactOpenWrtRunner{network: capture.NetworkUCI}
	adapter, err := newExactOpenWrtNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.prepare(context.Background(), artifact.Plan); err != nil {
		t.Fatal(err)
	}
	iface := artifact.Plan.OpenWrt[0].Iface
	if _, found := netvpn.ParseUCIShow(runner.network)[iface]; !found {
		t.Fatalf("exact target interface %q was not committed: %s", iface, runner.network)
	}
	joined := strings.Join(runner.calls, "\n")
	if strings.LastIndex(joined, "uci commit network") < strings.LastIndex(joined, "uci show network") {
		t.Fatalf("commit occurred before staged verification:\n%s", joined)
	}
}

func TestExactOpenWrtNativeAdapterReplayIsReadOnlyWhenTargetAlreadyConverged(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Plan.OpenWrt) != 1 {
		t.Fatalf("native plans = %d", len(artifact.Plan.OpenWrt))
	}
	plan := artifact.Plan.OpenWrt[0]
	runner := &exactOpenWrtRunner{
		network: capture.NetworkUCI + renderExactOpenWrtStaged(plan.Commands),
		firewall: "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n" +
			"firewall.@zone[0].network='" + plan.Iface + "'\n",
	}
	adapter, err := newExactOpenWrtNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.prepare(context.Background(), artifact.Plan); err != nil {
		t.Fatalf("converged replay = %v", err)
	}
	for _, call := range runner.calls {
		if strings.HasPrefix(call, "uci set ") || strings.HasPrefix(call, "uci add_list ") ||
			strings.HasPrefix(call, "uci -q delete ") || strings.Contains(call, " commit ") ||
			strings.Contains(call, " reload") {
			t.Fatalf("converged replay mutated OpenWrt: %q", call)
		}
	}
}

func TestExactOpenWrtNativeAdapterReplayAcceptsAuthenticatedRemovalAlreadyConverged(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	writePlan := artifact.Plan.OpenWrt[0]
	beforeNetwork := capture.NetworkUCI + renderExactOpenWrtStaged(writePlan.Commands)
	beforeFirewall := "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n" +
		"firewall.@zone[0].network='" + writePlan.Iface + "'\n"
	removal, err := netvpn.BuildRemovalPlan(writePlan.Iface, beforeNetwork, beforeFirewall)
	if err != nil {
		t.Fatal(err)
	}
	runner := &exactOpenWrtRunner{
		network:  capture.NetworkUCI,
		firewall: "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n",
	}
	adapter, err := newExactOpenWrtNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	reconcile := nativeplan.Reconciliation{
		Platform:        platform.OpenWrt,
		Target:          &nativeplan.Plan{Platform: platform.OpenWrt},
		OpenWrtRemovals: []netvpn.RemovalPlan{removal},
	}
	if err := adapter.commit(context.Background(), reconcile); err != nil {
		t.Fatalf("converged removal replay = %v", err)
	}
	for _, call := range runner.calls {
		if strings.HasPrefix(call, "uci set ") || strings.HasPrefix(call, "uci add_list ") ||
			strings.HasPrefix(call, "uci -q delete ") || strings.HasPrefix(call, "ifdown ") ||
			strings.Contains(call, " commit ") || strings.Contains(call, " reload") {
			t.Fatalf("converged removal replay mutated OpenWrt: %q", call)
		}
	}
}

func TestExactOpenWrtNativeAdapterReplayRefusesPartialStateWithoutMutation(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	writePlan := artifact.Plan.OpenWrt[0]
	attached := "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n" +
		"firewall.@zone[0].network='" + writePlan.Iface + "'\n"
	beforeNetwork := capture.NetworkUCI + renderExactOpenWrtStaged(writePlan.Commands)
	removal, err := netvpn.BuildRemovalPlan(writePlan.Iface, beforeNetwork, attached)
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func(*exactOpenWrtNativeAdapter) error{
		"created interface without zone attachment": func(adapter *exactOpenWrtNativeAdapter) error {
			return adapter.prepare(context.Background(), artifact.Plan)
		},
		"removed interface with dangling zone attachment": func(adapter *exactOpenWrtNativeAdapter) error {
			return adapter.commit(context.Background(), nativeplan.Reconciliation{
				Platform:        platform.OpenWrt,
				Target:          &nativeplan.Plan{Platform: platform.OpenWrt},
				OpenWrtRemovals: []netvpn.RemovalPlan{removal},
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			runner := &exactOpenWrtRunner{firewall: attached}
			if strings.HasPrefix(name, "created") {
				runner.network = beforeNetwork
				runner.firewall = "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n"
			} else {
				runner.network = capture.NetworkUCI
			}
			adapter, err := newExactOpenWrtNativeAdapter(runner)
			if err != nil {
				t.Fatal(err)
			}
			if err := run(adapter); err == nil {
				t.Fatal("partial replay reported success")
			}
			for _, call := range runner.calls {
				if strings.HasPrefix(call, "uci set ") || strings.HasPrefix(call, "uci add_list ") ||
					strings.HasPrefix(call, "uci del_list ") || strings.HasPrefix(call, "uci -q delete ") ||
					strings.HasPrefix(call, "ifdown ") || strings.Contains(call, " commit ") ||
					strings.Contains(call, " reload") {
					t.Fatalf("partial replay mutated OpenWrt: %q", call)
				}
			}
		})
	}
}

func TestExactOpenWrtCommandEnvelopeCoversGeneratedWriteAndRemovalPlans(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifact.Plan.OpenWrt) != 1 {
		t.Fatalf("native plans = %d", len(artifact.Plan.OpenWrt))
	}
	writePlan := artifact.Plan.OpenWrt[0]
	for _, command := range append(append([]string(nil), writePlan.Commands...), writePlan.Commit...) {
		if !validExactOpenWrtCommand(command) {
			t.Fatalf("generated write command is outside exact envelope: %q", command)
		}
	}

	runner := &exactOpenWrtRunner{network: capture.NetworkUCI}
	adapter, _ := newExactOpenWrtNativeAdapter(runner)
	if err := adapter.prepare(context.Background(), artifact.Plan); err != nil {
		t.Fatal(err)
	}
	removal, err := netvpn.BuildRemovalPlan(writePlan.Iface, runner.network,
		"firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range append(append([]string(nil), removal.Commands...), removal.Commit...) {
		if !validExactOpenWrtCommand(command) {
			t.Fatalf("generated removal command is outside exact envelope: %q", command)
		}
	}
}

func TestExactOpenWrtNativeAdapterFailsClosed(t *testing.T) {
	runner := &exactOpenWrtRunner{}
	adapter, err := newExactOpenWrtNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	if err := adapter.prepare(context.Background(), nativeplan.Plan{Platform: platform.Keenetic}); !errors.Is(err, errExactOpenWrtPlan) || len(runner.calls) != 0 {
		t.Fatalf("Keenetic target reached OpenWrt runner: %v, calls=%v", err, runner.calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := adapter.prepare(ctx, nativeplan.Plan{Platform: platform.OpenWrt}); !errors.Is(err, context.Canceled) || len(runner.calls) != 0 {
		t.Fatalf("cancelled prepare reached runner: %v, calls=%v", err, runner.calls)
	}
	removal := netvpn.RemovalPlan{
		Iface: "gone", Expected: netvpn.AWGInterface{Name: "gone"},
	}
	if err := adapter.commit(context.Background(), nativeplan.Reconciliation{
		Platform: platform.OpenWrt, Target: &nativeplan.Plan{Platform: platform.OpenWrt},
		OpenWrtRemovals: []netvpn.RemovalPlan{removal},
	}); err == nil {
		t.Fatal("stale removal was accepted")
	}
	for _, call := range runner.calls {
		if strings.HasPrefix(call, "uci set ") || strings.Contains(call, "commit") ||
			strings.Contains(call, "ifdown") {
			t.Fatalf("stale removal mutated router: %s", call)
		}
	}
}

func TestExactOpenWrtCompatibilityHasNoNativeInterfaceClaim(t *testing.T) {
	plan := nativeplan.Plan{Platform: platform.OpenWrt, Decisions: []nativeplan.EndpointDecision{{
		EndpointID: "proxy", Path: nativeplan.PathCompatibility,
	}}}
	if err := validateExactOpenWrtTarget(plan); err != nil {
		t.Fatalf("proxy-only OpenWrt plan was rejected: %v", err)
	}
	plan.Decisions[0].Interface = "wrtun0"
	if err := validateExactOpenWrtTarget(plan); !errors.Is(err, errExactOpenWrtPlan) {
		t.Fatalf("invented OpenWrt compatibility interface accepted: %v", err)
	}
}

// A plan that found the tunnel in its zone adds nothing to the firewall. The convergence check held
// it to the zone all the same: with the tunnel taken out of its zone in LuCI, or the zone deleted
// there, a plan the router already matched went to Plan.Apply at every boot, which refuses a router
// that is not as the plan found it, and the native step failed ahead of the core's start. A plan
// that does attach the tunnel is still held to it (the partial-state test above).
func TestExactOpenWrtNativeAdapterReplayOfAPlanThatNeverAttachedIsNotHeldToTheZone(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	first, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	created := first.Plan.OpenWrt[0]
	applied := capture.NetworkUCI + renderExactOpenWrtStaged(created.Commands)
	// The router as the stored plan found it: the tunnel there, in its zone, with an older peer key.
	capture.NetworkUCI = strings.Replace(applied, "PUBLIC-MARKER", "OLDER-PUBLIC-MARKER", 1)
	capture.FirewallUCI += "firewall.@zone[0].network='" + created.Iface + "'\n"
	if capture.NetworkUCI == applied {
		t.Fatal("the fixture's older key was not written")
	}
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, &first.Plan) // the earlier plan is what says the tunnel is WayHop's
	if err != nil {
		t.Fatal(err)
	}
	plan := artifact.Plan.OpenWrt[0]
	if plan.StagesFirewall() || plan.Zone != "vpn" {
		t.Fatalf("this test needs a plan with a zone that stages nothing on the firewall: zone %q, commands %q", plan.Zone, plan.Commands)
	}
	for name, firewall := range map[string]string{
		"taken out of the zone": "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\n",
		"the zone deleted":      "firewall.@zone[0]=zone\nfirewall.@zone[0].name='lan'\n",
	} {
		t.Run(name, func(t *testing.T) {
			runner := &exactOpenWrtRunner{network: applied, firewall: firewall}
			adapter, err := newExactOpenWrtNativeAdapter(runner)
			if err != nil {
				t.Fatal(err)
			}
			if err := adapter.prepare(context.Background(), artifact.Plan); err != nil {
				t.Fatalf("the replay of a plan the router already matches failed, as it would at every boot: %v", err)
			}
			for _, call := range runner.calls {
				if strings.HasPrefix(call, "uci set ") || strings.HasPrefix(call, "uci add_list ") ||
					strings.HasPrefix(call, "uci del_list ") || strings.HasPrefix(call, "uci -q delete ") ||
					strings.Contains(call, " commit ") || strings.Contains(call, " reload") {
					t.Fatalf("the replay mutated OpenWrt: %q", call)
				}
			}
		})
	}
}

// A plan that moves its tunnel out of another zone is converged only once that zone no longer lists
// it: in two zones, the old zone's fw4 rules still apply.
func TestExactOpenWrtTargetConvergedNeedsTheOldZoneLeft(t *testing.T) {
	desired, host, capture := executionNativeTestTuple(t)
	artifact, err := buildExecutionNativeArtifactV1(desired, host, capture, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan := artifact.Plan.OpenWrt[0]
	plan.Detach = []netvpn.Zone{{Ref: "@zone[1]", Name: "wan"}}
	both := "firewall.@zone[0]=zone\nfirewall.@zone[0].name='vpn'\nfirewall.@zone[0].network='" + plan.Iface + "'\n" +
		"firewall.@zone[1]=zone\nfirewall.@zone[1].name='wan'\nfirewall.@zone[1].network='wan' '" + plan.Iface + "'\n"
	runner := &exactOpenWrtRunner{network: capture.NetworkUCI + renderExactOpenWrtStaged(plan.Commands), firewall: both}
	adapter, err := newExactOpenWrtNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := adapter.targetConverged(context.Background(), plan); err != nil || ok {
		t.Fatalf("in both zones = converged %v, %v", ok, err)
	}
	runner.firewall = strings.Replace(both, "'wan' '"+plan.Iface+"'", "'wan'", 1)
	if ok, err := adapter.targetConverged(context.Background(), plan); err != nil || !ok {
		t.Fatalf("moved = converged %v, %v", ok, err)
	}
}
