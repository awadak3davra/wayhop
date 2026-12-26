package server

import (
	"slices"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// corefree.go answers one question for the features that used to reach the network through the proxy
// core (the exit IP, service checks, the Apply fail-safe): does the applied plan run without one? Then
// they reach it directly, or bound to a tunnel's device, instead of reporting themselves unavailable.

// coreFreeDatapath reports an applied plan that runs no proxy core on purpose: its core artifact is
// ensure_absent, routing is on and this is not the demo. A plan that wants a core which is merely
// down is not core-free, so callers keep reporting that the core is missing.
func (s *Server) coreFreeDatapath() bool {
	if s.config().Demo || s.routingIsOff() {
		return false
	}
	return s.coreFreeBaseline()
}

// coreFreeBaseline is coreFreeDatapath with the routing switch left out: whether the plan switching
// routing on restores runs without a core.
func (s *Server) coreFreeBaseline() bool {
	// The plane the router actually runs (supervisedBaseline): after a rollback that failed past its
	// kernel step that is the committed plan, while the record's Live still names the tested one. Read
	// from Live, a revert from a Test with a core to a core-free committed plan left neither the core
	// (stopped by the revert) nor the native resolver (it saw a plan with a core) on the DNS port.
	base := s.supervisedBaseline()
	if base == nil || !base.Materialization.known() {
		return false
	}
	return base.Materialization.Core.Action == ExecutionEnsureAbsent
}

// appliedCoreRuns reports an applied plan that runs the proxy core.
func (s *Server) appliedCoreRuns() bool {
	base := s.appliedBaseline()
	return base != nil && base.Materialization.known() && base.Materialization.Core.Action == ExecutionEnsurePresent
}

// reviewPlatform is the platform the review speaks of: the demo stands in for an OpenWrt router.
func (s *Server) reviewPlatform(cfg config.Config) platform.Platform {
	if cfg.Demo {
		return platform.Platform(platform.DemoCapabilities().Platform)
	}
	return s.detectedPlatform()
}

const findingHomeLeftOut = "routing.home_left_out"

// homeLeftOutFinding is the note Review shows when this Apply moves an OpenWrt router to "mixed", where
// WayHop only offers a proxy: every list and the default route stop working for the devices at home, and
// nothing said so. KeeneticOS has its own note (keeneticModeReview). Not a change: no note.
func homeLeftOutFinding(applied, next config.Config, prof *model.Profile, plat platform.Platform) (PlanFinding, bool) {
	if plat != platform.OpenWrt || desiredRoutingMode(next) != "mixed" || desiredRoutingMode(applied) == "mixed" {
		return PlanFinding{}, false
	}
	loses := slices.ContainsFunc(prof.RoutingLists, func(l model.RoutingList) bool { return l.Enabled && l.Outbound != "direct" }) ||
		slices.ContainsFunc(prof.Rules, func(r model.Rule) bool { return r.Default && r.Outbound != "direct" && r.Outbound != "" })
	if !loses {
		return PlanFinding{}, false
	}
	return PlanFinding{
		ID: findingHomeLeftOut, Setting: findingHomeLeftOut,
		Requested: "mixed", Effective: "proxy only",
		Severity: platform.SeverityDegraded, Reason: platform.ReasonOperatorChoice, Blocks: platform.BlocksNothing,
		Detail: "In this mode devices at home do not use your lists and tunnels. Only apps set up to use the router's proxy do.",
		Remedy: "If you do not want that, choose another routing mode in Settings.",
	}, true
}

// coreStopsFinding is the note Review shows when this Apply stops a core the applied plan runs: the
// change is a whole process going away, and nothing else on the review names it.
func coreStopsFinding(planRunsCore, appliedRunsCore bool) (PlanFinding, bool) {
	if planRunsCore || !appliedRunsCore {
		return PlanFinding{}, false
	}
	return PlanFinding{
		ID: "core.stops", Setting: "core", Item: "sing-box",
		Requested: "running", Effective: "stopped",
		Severity: platform.SeverityDegraded, Reason: platform.ReasonOperatorChoice, Blocks: platform.BlocksNothing,
		Detail: "Nothing in this configuration needs the sing-box core any more: the kernel routes every connection and " +
			"list, and WayHop answers the DNS plane itself. This Apply stops it, which frees its memory.",
		Remedy: "Nothing to do. The Components page can remove the binary to free its storage; it is installed again " +
			"the day a connection needs it.",
	}, true
}
