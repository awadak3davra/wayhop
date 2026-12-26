package server

import (
	"context"
	"log"
	"slices"
	"strconv"
	"strings"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// listdns.go is the daemon's part of RoutingList.OwnDNS (internal/model/listdns.go): which lists the kernel
// moves between tunnels, keeping the core's lookups on the tunnel it chose, and what the panel is told.

// kernelNamedLists are the lists of p with lookups of their own whose names this plan routes, each with the
// exit the plan gives it. The others are the core's: their lookups take the outbound their traffic does.
func kernelNamedLists(p *model.Profile, plan *pbr.Plan) map[string]pbr.Egress {
	if p == nil || plan == nil {
		return nil
	}
	var out map[string]pbr.Egress
	for _, l := range p.WithListDNS().DNS.ListDNS() {
		name := pbr.ListZoneName(l.ListID)
		for _, z := range plan.Zones {
			if z.Name != name && !renamedZone(p, z.Name, name) || len(z.Domains) == 0 && z.RemoteList != l.ListID {
				continue
			}
			i := slices.IndexFunc(plan.Egresses, func(e pbr.Egress) bool { return e.Tag == z.EgressTag })
			if i < 0 || plan.Egresses[i].Kind != pbr.EgressInterface || plan.Egresses[i].Core {
				continue
			}
			if out == nil {
				out = map[string]pbr.Egress{}
			}
			out[l.ListID] = plan.Egresses[i]
			if z.Name == name {
				break
			}
		}
	}
	return out
}

// renamedZone reports that zone is name with the number a second list of the same set name gets ("_2"), and
// not the zone of another list whose id reads that way ("tv" and "tv_2", "tv" and "tv_kids").
func renamedZone(p *model.Profile, zone, name string) bool {
	n, ok := strings.CutPrefix(zone, name+"_")
	if _, err := strconv.ParseUint(n, 10, 16); !ok || err != nil {
		return false
	}
	return !slices.ContainsFunc(p.RoutingLists, func(rl model.RoutingList) bool { return pbr.ListZoneName(rl.ID) == zone })
}

// kernelLists is kernelNamedLists as the generator takes it (Options.KernelLists).
func kernelLists(p *model.Profile, plan *pbr.Plan) map[string]bool {
	var out map[string]bool
	for id := range kernelNamedLists(p, plan) {
		if out == nil {
			out = map[string]bool{}
		}
		out[id] = true
	}
	return out
}

// followListExits puts the lookups of each list the kernel routes on the tunnel its table holds now, or on
// the provider's link when the table is empty and the list may use it. Behind a kill switch that link is no
// member of the selector, so the names of a list with every tunnel down are asked nowhere. live is each
// table's device, plan and profile are what the router runs.
func (s *Server) followListExits(ctx context.Context, plan *pbr.Plan, profile *model.Profile, live map[int]string) {
	lists := kernelNamedLists(profile, plan)
	api := s.coreOrderAPI()
	if len(lists) == 0 || api == nil || s.applyInProgress.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, coreOrderTimeout)
	defer cancel()
	proxies, err := api.Proxies(ctx)
	if err != nil {
		return // no core, or not answering: the next pass asks again
	}
	ifaceOf := kernelIfaceByEndpoint(profile, s.appliedKernelDevices())
	for _, l := range profile.WithListDNS().DNS.ListDNS() {
		egress, ok := lists[l.ListID]
		sel, there := proxies[l.Tag]
		if !ok || !there {
			continue // one way out needs no selector
		}
		dev, want := live[egress.Table], ""
		for _, m := range sel.All {
			if dev == "" && m == model.OutboundDirect || dev != "" && ifaceOf[m] == dev {
				want = m
				break
			}
		}
		if want == "" || want == sel.Now {
			continue
		}
		if err := api.Select(ctx, l.Tag, want); err != nil {
			log.Printf("list %q: its names are still looked up through %s, not %s: %v", l.ListID, orNone(sel.Now), want, err)
			continue
		}
		log.Printf("list %q: its names are looked up through %s now", l.ListID, want)
	}
}

// listDNSNoCore joins the reasons of model.Profile.ListDNSProblem: only the core asks one resolver for some
// names through a tunnel of their own.
const listDNSNoCore = "no_core"

// listDNSProblem is why rl cannot look its names up through its exit on this router, "" when it can.
func (s *Server) listDNSProblem(ctx context.Context, p *model.Profile, rl *model.RoutingList) string {
	if why := p.ListDNSProblem(rl); why != "" {
		return why
	}
	if !s.capabilitySet(ctx, false).Usable(platform.CapEngineSingbox) {
		return listDNSNoCore
	}
	return ""
}

// listDNSRefusals is what a save that ticks the box and the panel are told; page-errors.js has the words of
// the panel's language for each.
var listDNSRefusals = map[string]string{
	model.ListDNSScoped:     "The router's resolver asks for all devices at once, so the names of a list for some devices only cannot be looked up through its exit. Set the list to all devices, or clear the tick.",
	model.ListDNSNoNames:    "This list holds addresses only, so it has no names to look up. Clear the tick.",
	model.ListDNSTextSource: "The names of this list are in a text file sing-box cannot read, so they cannot be looked up through the list's exit. Use a .srs or .json rule set, or clear the tick.",
	model.ListDNSOff:        "WayHop does not manage DNS yet, so it cannot look this list's names up through its exit. Turn DNS management on on the DNS page first.",
	model.ListDNSNotServing: "The home's devices do not ask WayHop's resolver yet, so it cannot look this list's names up through its exit. Turn on \"Answer clients through these encrypted resolvers\" on the DNS page first.",
	model.ListDNSNoResolver: "No resolver on the DNS page can be asked through this list's exit. Add an encrypted one (DoH or DoT) with a public address there first.",
	listDNSNoCore:           "Looking a list's names up through its exit needs sing-box, which cannot run here. Install it on the Components page first.",
}

// dnsListView is one ticked list as the DNS page shows it: read-only, made anew for each answer.
type dnsListView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Exit    string `json:"exit"`
	Server  string `json:"server,omitempty"`  // the resolver of the user's that is asked
	Problem string `json:"problem,omitempty"` // why the names are looked up like all others
}

// listDNSViews are the enabled lists that ask for lookups of their own.
func (s *Server) listDNSViews(ctx context.Context, p *model.Profile) []dnsListView {
	out := []dnsListView{}
	d := p.WithListDNS().DNS
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled || !rl.OwnDNS || !model.ListDNSApplies(rl) {
			continue
		}
		v := dnsListView{ID: rl.ID, Name: listName(rl), Exit: rl.Outbound, Problem: listDNSRefusals[s.listDNSProblem(ctx, p, rl)]}
		if own := d.ListDNSOf(rl.ID); own != nil && v.Problem == "" {
			v.Server = own.From
		}
		out = append(out, v)
	}
	return out
}

// dnsListExits answers the list editor before anything is saved: for each exit, why a list of names sent there
// could not look them up through it. "" stands for an exit not named (a KeeneticOS access policy).
func (s *Server) dnsListExits(ctx context.Context, p *model.Profile) map[string]string {
	out := map[string]string{}
	ask := func(id, exit string) {
		out[id] = listDNSRefusals[s.listDNSProblem(ctx, p, &model.RoutingList{Outbound: exit, Manual: []string{"example.com"}})]
	}
	ask("", "-")
	for i := range p.Endpoints {
		ask(p.Endpoints[i].ID, p.Endpoints[i].ID)
	}
	for i := range p.Groups {
		ask(p.Groups[i].ID, p.Groups[i].ID)
	}
	return out
}

// listDNSFindings names the ticked lists whose names are looked up like all others all the same.
func listDNSFindings(p *model.Profile) []PlanFinding {
	var out []PlanFinding
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if rl.Enabled && rl.OwnDNS && model.ListDNSApplies(rl) && p.ListDNSProblem(rl) != "" {
			out = append(out, dnsFinding("dns.list_own.idle", listName(rl), platform.SeverityDegraded, platform.BlocksFeature))
		}
	}
	return out
}
