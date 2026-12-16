package server

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// KeeneticOS 5.x prints a /32 without its mask; WayHop writes it with one. Every read-back must see
// the printed form as the route WayHop wrote.
const (
	hostRouteWritten = "ip route 198.51.100.7 255.255.255.255 ISP !wr_bypass"
	hostRoutePrinted = "ip route 198.51.100.7 ISP !wr_bypass"
)

func hostRouteTarget() (target []string) {
	return []string{"ip route 203.0.113.0 255.255.255.0 Wireguard10 auto", hostRouteWritten}
}

func TestKeeneticHostRoutePrintedWithoutMaskVerifies(t *testing.T) {
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = hostRouteTarget()
	running := strings.Replace(exactKeeneticTargetRunningConfig(target), hostRouteWritten, hostRoutePrinted, 1)
	if !strings.Contains(running, hostRoutePrinted) {
		t.Fatal("fixture: the printed form is missing")
	}
	if !verifyExactKeeneticRunningConfig(target, nil, nil, running) {
		t.Fatal("a host route printed without its mask failed the commit/postcheck read-back")
	}
	// A teardown of the same route is still due, and a read-back after it holds the route as present.
	teardown := []string{"no ip route 198.51.100.7 255.255.255.255 ISP"}
	if due := exactKeeneticRouteRemovalsDue(teardown, hostRoutePrinted); !slices.Equal(due, teardown) {
		t.Fatalf("removals due = %q, want the removal of the printed route", due)
	}
	other := exactKeeneticTestTarget()
	if verifyExactKeeneticRunningConfig(other, teardown, nil, exactKeeneticTargetRunningConfig(other)+"\n"+hostRoutePrinted) {
		t.Fatal("a retired host route printed without its mask passed the read-back as removed")
	}
	if !keeneticPresentIdentities(hostRoutePrinted)["ip route 198.51.100.7 255.255.255.255 ISP"] {
		t.Fatal("the capture does not see the printed host route by its identity")
	}
	still := exactKeeneticStillPresent(target.Keenetic, hostRoutePrinted)
	if !slices.Contains(still.Routes, hostRouteWritten) {
		t.Fatalf("abort would skip the printed host route: %q", still.Routes)
	}
}

func TestKeeneticRoutingOffRemovesHostRoutePrintedWithoutMask(t *testing.T) {
	runner := &exactKeeneticRecordRunner{}
	adapter, _ := newExactKeeneticNativeAdapter(runner)
	target := exactKeeneticTestTarget()
	target.Keenetic.Routes = hostRouteTarget()
	running := strings.Replace(exactKeeneticTargetRunningConfig(target), hostRouteWritten, hostRoutePrinted, 1)
	after := strings.Join(keeneticOSPrinted(target.Keenetic.Interfaces...), "\n")
	adapter.readConfig = exactKeeneticConfigReader(running, after)
	if _, err := adapter.routingOff(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	var sent []string
	for _, b := range runner.batches {
		sent = append(sent, b...)
	}
	if !slices.Contains(sent, "no ip route 198.51.100.7 255.255.255.255 ISP") {
		t.Fatalf("routing off left the printed host route in force: sent %q", sent)
	}
	// And a read-back that still prints it is not taken for a removal.
	runner = &exactKeeneticRecordRunner{}
	adapter, _ = newExactKeeneticNativeAdapter(runner)
	adapter.readConfig = exactKeeneticConfigReader(running, after+"\n"+hostRoutePrinted)
	if _, err := adapter.routingOff(context.Background(), target); err == nil {
		t.Fatal("routing off reported the host route removed while the router still prints it")
	}
}
