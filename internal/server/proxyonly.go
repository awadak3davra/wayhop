package server

import (
	"context"
	"slices"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

const (
	findingProxyOnly = "routing_mode.proxy_only"
	// fixRoutingMode is the panel's one press that saves another routing mode, the fix's ID.
	fixRoutingMode = "set_routing_mode"
)

// modeHint says whether this routing mode only offers a proxy here (routingSwitchView.ProxyOnly), and the
// mode that takes every device along, with whether that one needs the core whatever the connections are.
func (s *Server) modeHint(cfg config.Config) (proxyOnly bool, suggest string, core bool) {
	mode := desiredRoutingMode(cfg)
	switch plat := s.detectedPlatform(); {
	case cfg.Demo:
	case plat == platform.OpenWrt && mode == "mixed":
		if s.dnsmasqNftset(context.Background()) > 0 {
			return true, "fast", false
		}
		return true, "hybrid", true
	case plat == platform.Keenetic && (mode == "mixed" || mode == "tun"):
		if prof := s.store.Profile(); s.keeneticListsMiss(cfg, &prof, mode) {
			return true, "hybrid", false
		}
	}
	return false, "", false
}

// proxyOnlyReview is Review's note that on OpenWrt the lists will reach no device while nobody has chosen a
// routing mode. A chosen one is left alone: Settings says beside it what it does.
func (s *Server) proxyOnlyReview(cfg config.Config, prof *model.Profile) []PlanFinding {
	if s == nil || prof == nil || cfg.RoutingMode != "" || s.detectedPlatform() != platform.OpenWrt || !leadsOut(prof) {
		return nil
	}
	proxyOnly, suggest, core := s.modeHint(cfg)
	if !proxyOnly {
		return nil
	}
	f := PlanFinding{ID: findingProxyOnly, Setting: findingProxyOnly,
		Severity: platform.SeverityDegraded, Reason: platform.ReasonOperatorChoice, Blocks: platform.BlocksNothing}
	if !core || s.singbox != nil && s.singbox.Available() {
		f.Fix = &FindingFix{Action: fixRoutingMode, ID: suggest}
	}
	return []PlanFinding{f}
}

// leadsOut says whether a list or a rule sends anything through a connection.
func leadsOut(prof *model.Profile) bool {
	out := func(tag string) bool { return tag != "" && tag != "direct" && tag != "block" }
	return slices.ContainsFunc(prof.RoutingLists, func(l model.RoutingList) bool { return l.Enabled && out(l.Outbound) }) ||
		slices.ContainsFunc(prof.Rules, func(r model.Rule) bool { return !r.Disabled && out(r.Outbound) })
}
