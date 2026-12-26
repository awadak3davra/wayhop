package server

import (
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// coretunreview.go is what Review says about KeeneticOS's kernel plane. There is no TUN over all traffic
// underneath it, in hybrid as in fast: what the plane leaves out goes to the provider, and a sentence
// that the proxy core still carries it is false there (pbr/coretun.go).

const (
	findingKeeneticUncarried  = "kernel_plane.keenetic_uncarried"
	findingKeeneticProxyLimit = "kernel_plane.keenetic_proxy_limit"
	findingKeeneticFirst      = "kernel_plane.keenetic_first_tunnel"
	findingKeeneticMixed      = "kernel_plane.keenetic_mixed_group"
	findingKeeneticDefault    = "kernel_plane.keenetic_default"
)

const findingHeldExemption = "kill_switch.device_exemption"

// heldExemptionFindings names the lists that send chosen devices past the VPN and lose some of their
// addresses to a kill-switched list, on either platform: the page shows both and says nothing of the order.
func heldExemptionFindings(prof *model.Profile, plan *pbr.Plan) []PlanFinding {
	var out []PlanFinding
	for _, zone := range plan.HeldExemptions() {
		item := zone
		if o, ok := plan.ZoneOrigin(zone); ok {
			item = o.ID
			if rl := prof.RoutingListByID(o.ID); rl != nil {
				item = listName(rl)
			}
		}
		out = append(out, PlanFinding{ID: findingHeldExemption, Setting: "kill switch", Item: item,
			Severity: platform.SeverityDegraded, Reason: platform.ReasonOperatorChoice, Blocks: platform.BlocksNothing})
	}
	return out
}

// keeneticPlaneFindings names, per kind, the lists and rules the plan leaves out or routes otherwise than
// they read. The sentences are findingTemplate's. devices is pbr.Options.Devices.
func keeneticPlaneFindings(mode string, prof *model.Profile, plan *pbr.Plan, warns []pbr.Warning, devices map[string]string) []PlanFinding {
	var out []PlanFinding
	seen := map[string]bool{}
	name := func(id string) string {
		if rl := prof.RoutingListByID(id); rl != nil {
			return listName(rl)
		}
		return id
	}
	add := func(id, item, blocks string) {
		if item == "" || seen[id+"|"+item] {
			return
		}
		seen[id+"|"+item] = true
		out = append(out, PlanFinding{ID: id, Setting: "routing", Item: item, Severity: platform.SeverityDegraded,
			Reason: platform.ReasonPlatformUnsupported, Blocks: blocks})
	}
	// Asked about in fast mode only, as before: in hybrid the same configuration applied without a question.
	dropped := platform.BlocksNothing
	if mode == "fast" {
		dropped = platform.BlocksFeature
	}
	limited := map[string]bool{}
	if len(plan.CoreTuns) == pbr.MaxCoreTuns {
		for _, o := range append(plan.CoreOver(), plan.CoreBlocked()...) {
			limited[o.ID] = true
			add(findingKeeneticProxyLimit, name(o.ID), dropped)
		}
	}
	for _, w := range warns {
		switch {
		case w.Kind == pbr.WarnRouted, w.Kind == pbr.WarnNoExit && limited[w.Scope]:
		case w.Kind == pbr.WarnFirst:
			add(findingKeeneticFirst, name(w.Scope), platform.BlocksNothing)
		default:
			add(findingKeeneticUncarried, name(w.Scope), dropped)
		}
	}
	hasDevice := func(id string) bool {
		e := prof.EndpointByID(id)
		return e != nil && pbr.KernelDevice(e, devices) != ""
	}
	// proxiesIn: the group has both tunnels the kernel routes and proxies, and the plane uses the first.
	mixed := func(tag string) bool {
		g := prof.GroupByID(tag)
		if g == nil {
			return false
		}
		tunnel, proxy := false, false
		for _, id := range kernelGroupMembers(prof, g) {
			if e := prof.EndpointByID(id); e != nil && e.Enabled {
				tunnel, proxy = tunnel || hasDevice(id), proxy || !hasDevice(id)
			}
		}
		return tunnel && proxy
	}
	for _, z := range plan.Zones {
		if o, ok := plan.ZoneOrigin(z.Name); ok && mixed(z.EgressTag) {
			add(findingKeeneticMixed, name(o.ID), platform.BlocksNothing)
		}
	}
	for i := range prof.Rules {
		r := &prof.Rules[i]
		if r.Disabled || !r.Default || r.Outbound == model.OutboundDirect || r.Outbound == model.OutboundBlock || r.Outbound == "" {
			continue
		}
		carried := hasDevice(r.Outbound)
		if g := prof.GroupByID(r.Outbound); g != nil {
			for _, id := range kernelGroupMembers(prof, g) {
				carried = carried || hasDevice(id)
			}
		}
		if !carried {
			add(findingKeeneticDefault, r.ID, platform.BlocksNothing)
		}
	}
	return out
}
