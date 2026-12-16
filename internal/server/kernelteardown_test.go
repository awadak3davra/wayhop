package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"wayhop/internal/pbr"
)

// Routing off with a teardown command that fails: the dnsmasq snippet (with its refusal), the boot
// copy of the guard and the running guard still go, and the error says the teardown was partial.
func TestKernelTeardownFinishesPastAFailedCommand(t *testing.T) {
	s, confDir, _ := fastSyncServer(t)
	bootGuardPaths(t)
	plan, _, err := pbr.Compile(fastReviewProfile(), pbr.Options{FastDNS: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.syncFastDNS(context.Background(), plan); err != nil {
		t.Fatal(err)
	}
	snippet := filepath.Join(confDir, fastDNSSnippetName)
	if _, err := os.Stat(snippet); err != nil {
		t.Fatalf("setup: no snippet: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(ksBootGuardFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ksBootGuardFile, []byte("table inet wayhop_ks {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	artifact := exactKernelTestArtifact()
	failing := "nft delete table inet " + artifact.Plan.Table
	runner := &exactKernelRecordRunner{fail: map[string]error{failing: errors.New("Error: Device or resource busy")}}
	old := kernelTeardownRunner
	kernelTeardownRunner = func(executionKernelArtifactV1) exactKernelRunner { return runner }
	t.Cleanup(func() { kernelTeardownRunner = old })

	err = s.kernelTeardown(context.Background(), artifact)
	if err == nil || !strings.Contains(err.Error(), "partial teardown") || !strings.Contains(err.Error(), "resource busy") {
		t.Fatalf("a failed teardown command must be reported as a partial teardown: %v", err)
	}
	if !slices.Contains(runner.calls, failing) {
		t.Fatalf("setup: the failing command did not run: %q", runner.calls)
	}
	if !slices.Contains(runner.calls, "nft delete table inet "+pbr.GuardTable) {
		t.Fatalf("the guard was left in place: %q", runner.calls)
	}
	if _, err := os.Stat(snippet); !os.IsNotExist(err) {
		t.Fatalf("the dnsmasq snippet was left in place: %v", err)
	}
	if _, err := os.Stat(ksBootGuardFile); !os.IsNotExist(err) {
		t.Fatalf("the boot copy of the guard was left on flash: %v", err)
	}

	// The guard's own removal failing as well is part of the same report.
	runner = &exactKernelRecordRunner{fail: map[string]error{
		failing: errors.New("Error: Device or resource busy"),
		"nft delete table inet " + pbr.GuardTable: errors.New("Error: Operation not permitted"),
	}}
	err = s.kernelTeardown(context.Background(), artifact)
	if err == nil || !strings.Contains(err.Error(), "partial teardown") || !strings.Contains(err.Error(), "kill switch guard") {
		t.Fatalf("both failures must be reported: %v", err)
	}
	// A clean teardown reports nothing.
	runner = &exactKernelRecordRunner{}
	if err := s.kernelTeardown(context.Background(), artifact); err != nil {
		t.Fatalf("clean teardown: %v", err)
	}
}

// The Keenetic plane's teardown program failing: the fast plane's DNS state is still forgotten (and
// the backstop cleared), and the error says the teardown was partial.
func TestKeeneticKernelTeardownFinishesPastAFailedProgram(t *testing.T) {
	s, _, _ := fastSyncServer(t)
	ipset := keeneticPBRTestTools()
	ipset.Script = []byte("iptables -t mangle -N WR_PREROUTING\n")
	ipset.Teardown = []byte("iptables -t mangle -X WR_PREROUTING\n")
	artifact := executionKernelArtifactV1{Action: ExecutionEnsurePresent, Ipset: &ipset}
	cleared := 0
	oldClear, oldRun := keeneticClearDNSOpen, keeneticTeardownRun
	keeneticClearDNSOpen = func() { cleared++ }
	fail := errors.New("iptables: Resource temporarily unavailable")
	keeneticTeardownRun = func(context.Context, *exactKeeneticKernelAdapter, executionKernelIpsetArtifactV1, []byte) error {
		return fail
	}
	t.Cleanup(func() { keeneticClearDNSOpen, keeneticTeardownRun = oldClear, oldRun })

	err := s.kernelTeardown(context.Background(), artifact)
	if err == nil || !errors.Is(err, fail) || !strings.Contains(err.Error(), "partial teardown") {
		t.Fatalf("a failed teardown program must be reported as a partial teardown: %v", err)
	}
	if cleared != 1 {
		t.Fatalf("the fast plane's DNS state was not forgotten past the failure (%d)", cleared)
	}
	keeneticTeardownRun = func(context.Context, *exactKeeneticKernelAdapter, executionKernelIpsetArtifactV1, []byte) error {
		return nil
	}
	if err := s.kernelTeardown(context.Background(), artifact); err != nil {
		t.Fatalf("clean teardown: %v", err)
	}
}

// Routing off restarts the resolver even when the kernel teardown failed: the Keenetic plane's
// dnsmasq file is removed before its program runs.
func TestRemoveRoutingReloadsTheResolverPastAFailedTeardown(t *testing.T) {
	ipset := keeneticPBRTestTools()
	reloads := 0
	ops := applyExecOps{
		core: func(context.Context, executionCoreArtifactV1) error { return nil },
		kernelTeardown: func(context.Context, executionKernelArtifactV1) error {
			return errors.New("partial teardown: the routing plane: boom")
		},
		resolverReload: func(context.Context, executionKernelArtifactV1) error { reloads++; return nil },
	}
	rev := &appliedRevision{Rev: "r1"}
	rev.Materialization.SchemaVersion = ExecutionSnapshotSchemaV1
	rev.Materialization.Kernel = executionKernelArtifactV1{Action: ExecutionEnsurePresent, Ipset: &ipset}
	_, err := removeRouting(context.Background(), ops, rev)
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("the teardown failure must be reported: %v", err)
	}
	if reloads != 1 {
		t.Fatalf("the resolver was not restarted after a failed teardown (%d)", reloads)
	}
}
