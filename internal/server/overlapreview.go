package server

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/dnscheck"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// overlapreview.go is Review's account of lists that share addresses on the KeeneticOS kernel plane
// (FIXES.md "Kill switch audit / precedence").

const (
	findingOverlap       = "routing_list.overlap"
	findingOverridden    = "kill_switch.overridden"
	findingHandoff       = "routing_list.handoff"
	findingFakeIPOverlap = "routing_list.fakeip_overlap"
	findingSharedCDN     = "routing_list.shared_cdn"
)

// ipCheckDomains are address-echo services apps ask to learn the address they appear from (some
// apps' VPN detection asks the first three). A list of nothing else is one whose purpose
// is to show a Russian address.
var ipCheckDomains = map[string]bool{
	"api.ipify.org": true, "checkip.amazonaws.com": true, "ifconfig.me": true, "ifconfig.co": true,
	"icanhazip.com": true, "ipinfo.io": true, "ident.me": true, "api.myip.com": true,
}

// keeneticOverlapPreflight reports which list wins each static overlap, refuses a kill-switched list
// that would lose one, names the domain lists whose own names the sing-box hand-off keeps, and warns
// about direct domain lists whose names resolve into shared CDN anycast. members reads a live set
// (nil: not available).
func keeneticOverlapPreflight(prof model.Profile, carries bool, members func(set string) []netip.Prefix, devices map[string]string) []platform.Unsupported {
	if !carries {
		return nil
	}
	plan, _, err := pbr.Compile(&prof, pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true, Devices: devices})
	if err != nil || plan == nil {
		return nil
	}
	listOf := func(zone string) string {
		if ids := listIDsOfZones(plan, []string{zone}); len(ids) == 1 {
			return ids[0]
		}
		return strings.TrimPrefix(zone, "list_")
	}
	name := func(id string) string {
		if rl := prof.RoutingListByID(id); rl != nil {
			return listName(rl)
		}
		return id
	}
	var out []platform.Unsupported
	for _, o := range plan.Overlaps() {
		l, w := listOf(o.Loser), listOf(o.Winner)
		if o.Leaks() {
			out = append(out, platform.Unsupported{
				Setting: findingOverridden + ":" + l, Value: w, Severity: platform.SeverityPrivacy,
				Reason: fmt.Sprintf("%d address ranges of the kill-switched list %q are also in %q, which would take them past the kill switch", o.Count, l, w),
				Remedy: fmt.Sprintf("Remove the shared ranges from %q, or put it under the same kill switch.", w),
				Note: &platform.Note{Item: name(l), Args: []string{strconv.Itoa(o.Count), name(w), name(l)},
					Text: "Address ranges in both lists: {0}. «{1}» would take them past the kill switch of «{2}»."},
			})
			continue
		}
		out = append(out, platform.Unsupported{
			Setting: findingOverlap + ":" + l + ":" + w, Value: strconv.Itoa(o.Count), Severity: platform.SeverityDegraded,
			Reason: fmt.Sprintf("%d address ranges of %q are also in %q, which routes elsewhere; %q wins them (direct lists yield to tunnels, "+
				"tunnels to kill-switched tunnels, everything to a block; otherwise lists of names yield to lists of addresses, then by name)", o.Count, l, w, w),
			Remedy: "Nothing is required if that is the intended exit for the shared ranges; otherwise remove them from one list.",
			Note: &platform.Note{Item: name(l), Args: []string{strconv.Itoa(o.Count), name(w), name(l)},
				Text: "Address ranges in both lists: {0}. They go the way of «{1}», not of «{2}»: a tunnel outranks a direct list, a kill switch outranks a tunnel, a block outranks everything."},
		})
	}
	h := plan.Handoff()
	winners := map[string][]string{}
	for _, p := range h.Pairs {
		winners[p.Domain] = append(winners[p.Domain], listOf(p.Stronger))
	}
	fakeIP := map[string]bool{}
	for _, z := range plan.Zones {
		fakeIP[z.Name] = z.FakeIP
	}
	for _, r := range h.Routes {
		// A FakeIP list's names have addresses of their own: nothing else shares them.
		if fakeIP[r.Zone] {
			continue
		}
		x := listOf(r.Zone)
		others := strings.Join(winners[r.Zone], ", ")
		out = append(out, platform.Unsupported{
			Setting: findingHandoff + ":" + x, Value: others, Severity: platform.SeverityDegraded,
			Reason: fmt.Sprintf("the names of %q can resolve to addresses that %s also hold; those addresses follow that list, and the names of %q "+
				"are told apart from other sites on them by sing-box (SNI/Host) and keep their own exit. While the core is not running they "+
				"follow the other list too", x, others, x),
			Remedy: "Nothing is required.",
			Note:   &platform.Note{Item: name(x)},
		})
	}
	for _, o := range plan.FakeIPOverlaps() {
		x, f := listOf(o.Zone), listOf(o.FakeZone)
		note := &platform.Note{Item: name(x), Args: []string{o.Name, name(x)},
			Text: "The site {0} is in two lists, one of them with FakeIP. It goes the way of «{1}»."}
		reason := fmt.Sprintf("%q is a name of %q and falls under FakeIP list %q; it is resolved as usual and follows %q by its real addresses", o.Name, x, f, x)
		switch {
		case o.Same:
			reason = fmt.Sprintf("%q is in both %q and FakeIP list %q; only %q routes it", o.Name, x, f, f)
			note.Args[1] = name(f)
		case o.Covered:
			reason = fmt.Sprintf("FakeIP name %q of %q falls under a name of %q; its FakeIP address also enters %q, and if %q's mark wins the name stops working", o.Name, f, x, x, x)
			note.Args = []string{o.Name, name(f), name(x)}
			note.Text = "The site {0} of the FakeIP list «{1}» also matches «{2}», so it may stop opening."
		}
		out = append(out, platform.Unsupported{
			Setting: findingFakeIPOverlap + ":" + x + ":" + o.Name, Value: f, Severity: platform.SeverityDegraded,
			Reason: reason,
			Remedy: "Keep each name in one list, or turn FakeIP on for both.",
			Note:   note,
		})
	}
	cdn := dnscheck.CloudflareRanges()
	for _, z := range plan.Zones {
		if len(z.Domains) == 0 || z.SrcScoped || !zoneIsDirect(plan, z) {
			continue
		}
		x := listOf(z.Name)
		if members != nil {
			n := 0
			for _, p := range members(pbr.IpsetOptions{}.ZoneSetName(z.Name, "4")) {
				for _, c := range cdn {
					if c.Overlaps(p) {
						n++
						break
					}
				}
			}
			if n > 0 {
				out = append(out, platform.Unsupported{
					Setting: findingSharedCDN + ":" + x, Value: strconv.Itoa(n), Severity: platform.SeverityDegraded,
					Reason: fmt.Sprintf("%d of the addresses the names of %q resolved to are Cloudflare's shared anycast. A list sent direct acts on "+
						"addresses, so every other site on them would leave by the provider too; lists that route those addresses through a "+
						"tunnel keep them, and only this list's own names go direct", n, x),
					Remedy: "Send the list through a tunnel instead of direct if its names must not decide for other sites.",
					Note: &platform.Note{Item: name(x), Args: []string{name(x), strconv.Itoa(n)},
						Text: "Addresses of «{0}» that also serve many other sites (Cloudflare): {1}. A list sent direct works by address, so those sites go direct too unless another list sends them through a tunnel."},
				})
			}
		}
		onlyChecks := true
		for _, d := range z.Domains {
			onlyChecks = onlyChecks && ipCheckDomains[d]
		}
		if onlyChecks {
			out = append(out, platform.Unsupported{
				Setting: findingSharedCDN + ":ipcheck:" + x, Value: x, Severity: platform.SeverityDegraded,
				Reason: fmt.Sprintf("%q holds only address-check services, which apps ask to see where they connect from. Sent direct they show "+
					"the provider's address, and their shared anycast addresses pull other sites along", x),
				Remedy: "Send the list through a Russian exit (a tunnel or group with a Russian server) instead of direct: the checks still see " +
					"a Russian address, and nothing leaves by the provider.",
				Note: &platform.Note{Item: name(x), Args: []string{name(x)},
					Text: "«{0}» holds only sites that show your address. Sent direct, they show the provider's address, and other sites on the same addresses go direct too."},
			})
		}
	}
	return out
}

func zoneIsDirect(plan *pbr.Plan, z pbr.Zone) bool {
	for _, e := range plan.Egresses {
		if e.Tag == z.EgressTag {
			return e.Kind == pbr.EgressWAN
		}
	}
	return false
}

// liveSetMembers reads members of the applied Keenetic plane's sets, for Review; nil off that plane.
func (s *Server) liveSetMembers() func(set string) []netip.Prefix {
	base := s.appliedBaseline()
	if base == nil || base.Materialization.Kernel.Ipset == nil {
		return nil
	}
	adapter, err := newExactKeeneticKernelAdapter(*base.Materialization.Kernel.Ipset)
	if err != nil {
		return nil
	}
	read := withDynamicMembers(ipsetMembers(adapter), base.Materialization.Kernel.Plan, base.Materialization.Kernel.Ipset.DynamicDomainSets)
	return func(set string) []netip.Prefix {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		got, err := read(ctx, set)
		if err != nil {
			return nil
		}
		return got
	}
}
