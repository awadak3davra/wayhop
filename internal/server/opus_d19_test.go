package server

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// OPUS-D19 #1: dnsPlaneFindings decides "interception is installed" from the platform and the routing
// mode alone (Keenetic && hybrid|fast). The redirect is rendered only into the Keenetic ipset plane,
// and that plane is built only when the compiled plan has zones (applymaterialize.go keeneticKernel:
// kernelPlan != nil && len(kernelPlan.Zones) != 0; interceptEnforced reads k.Ipset). A KeeneticOS router
// in fast mode with the default through a tunnel and no enabled routing list asks for interception,
// Review says nothing, Apply says "Applied & saved", and no :53 redirect or encrypted-DNS refusal exists.
func TestOpusD19InterceptOnKeeneticWithoutZonesIsNotInstalled(t *testing.T) {
	s := opshandlers_server(t)
	s.cfg.Demo = false
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	s.dnsRunnerOf = func(string, ...string) (string, error) { return "", nil }
	c := *config.Default()
	c.RoutingMode = "fast"
	prof := model.Profile{
		DNS: &model.DNSSettings{Enabled: true, ServeClients: true, Intercept: true, InterceptRejectEncrypted: true},
		// One list, switched off: the operator paused it; nothing else is kernel-routed.
		RoutingLists: []model.RoutingList{{ID: "l1", Name: "paused", Enabled: false, Outbound: "nwg3", Manual: []string{"example.com"}}},
	}
	plan, _, err := pbr.Compile(&prof, s.pbrCompileOptions(c))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if plan != nil && len(plan.Zones) != 0 {
		t.Fatalf("precondition: expected no zones, got %d", len(plan.Zones))
	}
	// No zones: keeneticKernel is false, the kernel artifact is ensure_absent and carries no Ipset, so
	// interceptEnforced (dnsbypass.go) is false on this very router.
	if interceptEnforced(prof, executionKernelArtifactV1{}, true, func() bool { return false }) {
		t.Fatalf("precondition: interceptEnforced says installed without a plane")
	}
	for _, f := range s.dnsPlaneFindings(c, prof) {
		if f.ID == "dns.intercept.not_installed" {
			return
		}
	}
	t.Fatalf("Review has no dns.intercept.not_installed although the plane that renders the redirect is not built")
}
