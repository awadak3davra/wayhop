package server

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// NDM prints every non-ASCII byte of a string argument as \\xHH inside quotes, so an endpoint named in
// Cyrillic never passed the check that follows the creation of its interface: the interface was
// removed again, at every Apply and every boot.
func TestVerifyExactKeeneticInterfaceBlock_ADescriptionIsComparedAsItsText(t *testing.T) {
	shown := func(description string) string {
		return "interface Wireguard10\n    description " + description + "\n    up\n!\n"
	}
	for name, c := range map[string]struct {
		sent, shown string
		want        bool
	}{
		"plain":                   {"description EXIT_ONE", "EXIT_ONE", true},
		"cyrillic, one word":      {"description Нидерланды", `"\xd0\x9d\xd0\xb8\xd0\xb4\xd0\xb5\xd1\x80\xd0\xbb\xd0\xb0\xd0\xbd\xd0\xb4\xd1\x8b"`, true},
		"cyrillic, two words":     {`description "Мой дом"`, `"\xd0\x9c\xd0\xbe\xd0\xb9 \xd0\xb4\xd0\xbe\xd0\xbc"`, true},
		"quoted, ascii":           {`description "Office LAN"`, `"Office LAN"`, true},
		"shown raw":               {"description Нидерланды", "Нидерланды", true},
		"another name":            {"description Нидерланды", `"\xd0\x9d\xd0\xb8"`, false},
		"another name, plain":     {"description EXIT_ONE", "EXIT_TWO", false},
		"another name, two words": {`description "Мой дом"`, `"\xd0\x9c\xd0\xbe\xd0\xb9"`, false},
	} {
		block := []string{"interface Wireguard10", c.sent, "up"}
		if got := verifyExactKeeneticInterfaceBlock(block, shown(c.shown), false); got != c.want {
			t.Errorf("%s: sent %q, shown %q: verified %v, want %v", name, c.sent, c.shown, got, c.want)
		}
	}
	// Only a description is read this way: any other line is still compared as written.
	if verifyExactKeeneticInterfaceBlock([]string{"interface Wireguard10", "ip mtu 1420", "up"},
		"interface Wireguard10\n    ip mtu \"1420\"\n    up\n!\n", false) {
		t.Error("a line that is not a description was accepted in another spelling")
	}
}

// A route of the previous plan that the operator deleted in KeeneticOS is not on the router. NDM
// refuses a `no ip route` for a route it does not hold, the refusal ended the batch (the removals
// after it were never sent) and rolled the Apply back, and every later Apply computed the same
// removal and failed the same way.
func TestExactKeeneticCommit_ARouteAlreadyGoneIsNotRemovedAgain(t *testing.T) {
	target := exactKeeneticTestTarget()
	teardown := []string{
		"no ip route 198.51.100.0 255.255.255.0 Wireguard11", // deleted by hand: not in the running config
		"no ip route 192.0.2.0 255.255.255.0 Wireguard11",
		"no ipv6 route 2001:db8::/32 Wireguard11", // gone as well
		"no interface Wireguard11",
	}
	before := exactKeeneticTargetRunningConfig(target) + "\nip route 192.0.2.0 255.255.255.0 Wireguard11 auto !old"
	runner := &exactKeeneticRecordRunner{}
	adapter, err := newExactKeeneticNativeAdapter(runner)
	if err != nil {
		t.Fatal(err)
	}
	adapter.readConfig = exactKeeneticConfigReader(before, exactKeeneticTargetRunningConfig(target))
	if err := adapter.commit(context.Background(), exactKeeneticReconciliation(target, teardown)); err != nil {
		t.Fatal(err)
	}
	want := [][]string{target.Keenetic.Routes, {teardown[1], teardown[3]}}
	if !reflect.DeepEqual(runner.batches, want) {
		t.Fatalf("batches = %#v\nwant = %#v", runner.batches, want)
	}

	// With the running config unreadable before the removals, everything is sent, as it was.
	runner = &exactKeeneticRecordRunner{}
	adapter, _ = newExactKeeneticNativeAdapter(runner)
	reads := 0
	adapter.readConfig = func(context.Context) (string, error) {
		if reads++; reads == 1 {
			return "", errors.New("no answer")
		}
		return exactKeeneticTargetRunningConfig(target), nil
	}
	if err := adapter.commit(context.Background(), exactKeeneticReconciliation(target, teardown)); err != nil {
		t.Fatal(err)
	}
	if len(runner.batches) != 2 || !reflect.DeepEqual(runner.batches[1], teardown) {
		t.Fatalf("batches = %#v, want the whole teardown sent", runner.batches)
	}
	if got := exactKeeneticRouteRemovalsDue(teardown, strings.Repeat("!\n", 3)); !reflect.DeepEqual(got, []string{teardown[3]}) {
		t.Errorf("removals due on a router with no routes = %q", got)
	}
}

// The number a plan carries for a later restore is evidence of the capture, not something installed:
// it must not make an otherwise identical plan read as a change of the router's own tunnels.
func TestNativeTargetDiff_TheCarriedPriorityIsNotAChange(t *testing.T) {
	a, b := exactKeeneticTestTarget(), exactKeeneticTestTarget()
	a.Keenetic.GlobalPriority = map[string]int{"Wireguard3": 55122}
	b.Keenetic.GlobalPriority = map[string]int{"Wireguard3": 55122}
	b.Keenetic.GlobalPriorityOwn = map[string]int{"Wireguard3": 5461}
	if diff := nativeTargetDiff(&a, &b); len(diff) != 0 {
		t.Errorf("plans that install the same differ in %v", diff)
	}
	b.Keenetic.GlobalPriority["Wireguard3"] = 55634
	if diff := nativeTargetDiff(&a, &b); len(diff) == 0 {
		t.Error("a ladder that moved is not reported")
	}
}
