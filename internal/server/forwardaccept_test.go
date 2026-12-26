package server

import (
	"context"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// A proxy list's plane answers a rebuild of the filter table, and one whose FORWARD rule is gone is not
// in force: KeeneticOS then drops everything the list's mark sends to the core.
func TestKeeneticForwardAcceptIsKept(t *testing.T) {
	prof := &model.Profile{
		Endpoints:    []model.Endpoint{{ID: "p", Name: "p", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "192.0.2.10", Port: 443}},
		RoutingLists: []model.RoutingList{{ID: "l", Enabled: true, Outbound: "p", Manual: []string{"198.51.100.0/24"}}},
	}
	plan, _, err := pbr.Compile(prof, pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true})
	if err != nil || len(plan.CoreTuns) != 1 {
		t.Fatalf("plan %+v, %v", plan, err)
	}
	art, err := buildKeeneticKernelIpsetArtifact(plan, exactKernelOptions(), keeneticPBROptions("eth3"), keeneticPBRTestTools())
	if err != nil {
		t.Fatal(err)
	}
	if !validExactKernelPresentIpsetArtifact(executionKernelArtifactV1{Plan: plan, Ipset: art}) {
		t.Fatal("the recorded plane does not render again from its own fields")
	}
	hook, err := renderKeeneticPBRHook(art.Script)
	if err != nil || !strings.Contains(hook, "|filter:iptables") {
		t.Fatalf("the hook does not answer a filter rebuild (%v):\n%s", err, hook)
	}
	r := healthyKeeneticRouter(art)
	if err := keeneticPlanePostcheck(context.Background(), *art, r.run); err == nil || !strings.Contains(err.Error(), "-j ACCEPT") {
		t.Fatalf("a plane without its FORWARD rule passed: %v", err)
	}
	r.filterForward += "-A FORWARD -i br+ -o " + plan.CoreTuns[0].Iface + " -j ACCEPT\n"
	if err := keeneticPlanePostcheck(context.Background(), *art, r.run); err != nil {
		t.Fatal(err)
	}
}
