package server

import (
	"wayhop/internal/config"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/platform"
)

// keeneticnames.go says two things about KeeneticOS that Apply answered with silence or a raw refusal:
// a routing mode whose lists reach no device, and lists of names without the dnsmasq that carries them.

const (
	findingKeeneticListsMiss    = "routing.keenetic_lists_unrouted"
	findingKeeneticNamesNoTool  = "kernel_plane.keenetic_names_tool"
	findingKeeneticNamesNotRead = "kernel_plane.keenetic_names_dns"
)

// keeneticListsMiss reports that the lists and rules of prof reach no device at home in the KeeneticOS
// routing mode "mixed" or "tun". Only the router's own static routes carry them there, and one list they
// cannot express sends the whole policy to the core's TUN, which no device's traffic enters.
func (s *Server) keeneticListsMiss(cfg config.Config, prof *model.Profile, mode string) bool {
	planes := s.keeneticRoutePlanes(*prof)
	planes.DomainsViaDNSMasq, planes.ListsViaIpset = false, false
	cfg.RoutingMode = mode
	planes.NativeResolver = keeneticNativeResolver(cfg)
	return keenetic.ListsMissDevices(prof, planes)
}

// keeneticModeReview is Review's note that the saved mode leaves the lists without devices.
func (s *Server) keeneticModeReview(cfg config.Config, prof *model.Profile) []PlanFinding {
	mode := desiredRoutingMode(cfg)
	if s == nil || prof == nil || cfg.Demo || mode != "mixed" && mode != "tun" ||
		s.detectedPlatform() != platform.Keenetic || !s.keeneticListsMiss(cfg, prof, mode) {
		return nil
	}
	return []PlanFinding{{ID: findingKeeneticListsMiss, Setting: findingKeeneticListsMiss,
		Severity: platform.SeverityDegraded, Reason: platform.ReasonPlatformUnsupported, Blocks: platform.BlocksNothing,
		Fix: &FindingFix{Action: fixRoutingMode, ID: "hybrid"}}}
}

// keeneticNamesReview names the lists whose site names nothing on this router can resolve into the
// kernel plane's sets: dnsmasq is not installed (Apply refuses such a plane), or it is and the router's
// DNS does not go through it. The second is a refusal for a list under a kill switch, whose names would
// go to the provider. Fast mode's own check of the resolver is keeneticFastReview.
func (s *Server) keeneticNamesReview(cfg config.Config, prof *model.Profile) []PlanFinding {
	mode := desiredRoutingMode(cfg)
	if s == nil || prof == nil || cfg.Demo || s.detectedPlatform() != platform.Keenetic || !keeneticKernelPlaneCarriesLists(mode) {
		return nil
	}
	var named []*model.RoutingList
	for i := range prof.RoutingLists {
		if rl := &prof.RoutingLists[i]; rl.Enabled && rl.Source == "" && len(listNameEntries(*rl)) > 0 {
			named = append(named, rl)
		}
	}
	if len(named) == 0 {
		return nil
	}
	id := findingKeeneticNamesNoTool
	if keeneticDomainsViaDNSMasq() {
		if mode == "fast" {
			return nil
		}
		if p := keeneticResolverProbe(s); p == "" || p == keeneticResolverUnknown {
			return nil
		}
		id = findingKeeneticNamesNotRead
	}
	var out []PlanFinding
	for _, rl := range named {
		f := PlanFinding{ID: id, Setting: "routing", Item: listName(rl), Severity: platform.SeverityBlocked,
			Reason: platform.ReasonFeatureWouldBeDropped, Blocks: platform.BlocksApply}
		if id == findingKeeneticNamesNotRead && !model.ListFailsClosed(prof, *rl) {
			f.Severity, f.Blocks = platform.SeverityDegraded, platform.BlocksFeature
		}
		out = append(out, f)
	}
	return out
}
