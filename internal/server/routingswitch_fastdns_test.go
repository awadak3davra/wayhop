package server

import (
	"context"
	"testing"
)

// fastDNSOffServer is the Keenetic fast-mode fakes with a committed plane that has a policy file, and
// the policy file gone from disk, as the routing switch's teardown leaves it.
func fastDNSOffServer(t *testing.T) (*Server, *keeneticFastFakes) {
	t.Helper()
	s, f := useKeeneticFastFakes(t)
	s.applyStateDir = t.TempDir()
	oldGuarded, oldMembers := keeneticFastGuardedRestart, keeneticSetMembers
	t.Cleanup(func() { keeneticFastGuardedRestart, keeneticSetMembers = oldGuarded, oldMembers })
	keeneticFastGuardedRestart = func(context.Context, executionKernelIpsetArtifactV1, func() error, bool) error {
		f.mu.Lock()
		f.restarts++
		f.mu.Unlock()
		return nil
	}
	keeneticSetMembers = func(executionKernelIpsetArtifactV1) ksMembers { return nil }
	k := keeneticK1Artifact(t, false)
	m := applytest_materialization(ExecutionEnsureAbsent, ExecutionEnsurePresent, ExecutionEnsureAbsent, false)
	m.Kernel = *k
	m.Kernel.Action = ExecutionEnsurePresent
	s.recordApplied(true, &appliedRevision{Rev: "committed", At: 1, Materialization: *m})
	return s, f
}

// The fast DNS loop reads the committed plane, which the routing switch leaves on record. With routing
// on, a policy file missing from disk is a back-out the loop writes back; with routing off it is the
// switch's teardown, and the loop leaves the router's dnsmasq alone.
func TestFastDNSLoopLeavesDNSAloneWhileRoutingIsOff(t *testing.T) {
	s, f := fastDNSOffServer(t)
	var ls fastDNSLoopState
	s.fastDNSLoopTick(context.Background(), &ls) // adopts: the file on disk is not the installed one
	s.fastDNSLoopTick(context.Background(), &ls) // the guarded retry writes it back
	if len(f.written) == 0 {
		t.Fatal("control: with routing on the loop did not put the policy file back, so the test proves nothing")
	}
	s.stopBackground()

	s2, f2 := fastDNSOffServer(t)
	s2.publishRoutingOff(&routingOffRecord{At: 1, By: routingByPanel}, true)
	f2.suspended = true // a fail-open flag the teardown missed: the loop must not put enforcement back either
	ls = fastDNSLoopState{}
	for i := 0; i < 3; i++ {
		s2.fastDNSLoopTick(context.Background(), &ls)
	}
	if len(f2.written) != 0 || f2.restarts != 0 || len(f2.programs) != 0 {
		t.Fatalf("routing is off, yet the loop wrote %d policy files, restarted dnsmasq %d times and ran %d plane programs",
			len(f2.written), f2.restarts, len(f2.programs))
	}
	s2.fastDNS.mu.Lock()
	adopted := s2.fastDNS.keenetic.installed != nil || s2.fastDNS.backedOut
	s2.fastDNS.mu.Unlock()
	if adopted {
		t.Fatal("routing is off, yet the loop adopted the committed plane's policy file")
	}
}
