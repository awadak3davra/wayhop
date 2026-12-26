package server

import (
	"net/netip"
	"slices"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// killswitchunheld.go is what Review says about traffic a kill switch covers in the profile and the
// router's kernel cannot hold: the default route, a list or rule only the proxy core carries on
// KeeneticOS, a routing mode without the kernel plane on OpenWrt, the IPv6 of a device known by its IPv4
// address alone, and a device known by its MAC address alone where the core carries the list (it has no
// matcher for one; on OpenWrt the guard drops what the addresses tell, pbr.Plan.GuardMissed). It also
// says that a direct member of a kill-switched group is left out.

const (
	findingDefaultUnheld = "kill_switch.default_unheld"
	findingCoreOnly      = "kill_switch.core_only"
	findingModeUnheld    = "kill_switch.mode_unheld"
	findingDeviceV4Only  = "kill_switch.device_v4_only"
	findingDirectMember  = "kill_switch.direct_member"
	findingDeviceMACOnly = "kill_switch.device_mac_only"
)

func (s *Server) killSwitchUnheldFindings(cfg config.Config, prof *model.Profile) []PlanFinding {
	if s == nil || prof == nil || cfg.Demo {
		return nil
	}
	var devices map[string]string
	if s.detectedPlatform() == platform.Keenetic {
		devices = s.reviewKeeneticDevices(prof)
	}
	return killSwitchUnheld(s.detectedPlatform(), s.routingMode(cfg), prof, devices)
}

func killSwitchUnheld(p platform.Platform, mode string, prof *model.Profile, devices map[string]string) []PlanFinding {
	if p != platform.OpenWrt && p != platform.Keenetic {
		return nil
	}
	var out []PlanFinding
	// The sentences are findingTemplate's, one for all the objects of a kind; Item names the object.
	// Told, not asked about: Review asks for no acknowledgement of a privacy finding (foldFindings), and
	// one here would stop the applies nobody watches on configurations that ran before.
	add := func(id, item string) {
		out = append(out, PlanFinding{ID: id, Setting: "kill switch", Item: item,
			Severity: platform.SeverityPrivacy, Reason: platform.ReasonPlatformUnsupported, Blocks: platform.BlocksFeature})
	}
	closedRule := func(r *model.Rule) bool {
		return !r.Disabled && model.ListKillSwitch(prof, model.RoutingList{Outbound: r.Outbound})
	}
	closedList := func(rl *model.RoutingList) bool { return model.ListFailsClosed(prof, *rl) }
	name := func(o pbr.ZoneOrigin) string {
		if rl := prof.RoutingListByID(o.ID); o.Kind == pbr.ZoneFromList && rl != nil {
			return listName(rl)
		}
		return o.ID
	}
	plane := mode == "hybrid" || mode == "fast"
	if !plane && p == platform.Keenetic {
		return nil // refused as a whole (keeneticKillSwitchNoPlane)
	}
	for i := range prof.Groups {
		g := &prof.Groups[i]
		if _, dropped := model.GroupMembersHeld(prof, g); dropped {
			label := g.Name
			if label == "" {
				label = g.ID
			}
			add(findingDirectMember, label)
		}
	}
	for i := range prof.Rules {
		if r := &prof.Rules[i]; r.Default && closedRule(r) {
			add(findingDefaultUnheld, r.ID)
		}
	}
	if !plane {
		for i := range prof.RoutingLists {
			if rl := &prof.RoutingLists[i]; closedList(rl) {
				add(findingModeUnheld, listName(rl))
			}
		}
		for i := range prof.Rules {
			if r := &prof.Rules[i]; !r.Default && closedRule(r) {
				add(findingModeUnheld, r.ID)
			}
		}
		return out
	}
	macOnly := func(plan *pbr.Plan) {
		for _, o := range plan.KillSwitchCoreOnly() {
			if mode == "hybrid" && coreMissesDevice(prof, o) {
				add(findingDeviceMACOnly, name(o))
			}
		}
	}
	if p == platform.Keenetic {
		// A device-scoped zone is refused there (findingBackstopScoped), so only the core's part is left.
		plan, _, err := pbr.Compile(prof, pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true, Devices: devices})
		if err != nil {
			return out // reported by the Apply that runs it
		}
		// Nothing in the router holds these, whether the core runs or not, so they are refused rather than
		// told: a kill switch that lets everything out is no kill switch.
		refuse := func(item string) {
			add(findingCoreOnly, item)
			out[len(out)-1].Blocks = platform.BlocksApply
		}
		for _, o := range plan.KillSwitchCoreOnly() {
			refuse(name(o))
		}
		for i := range prof.RoutingLists {
			if rl := &prof.RoutingLists[i]; rl.Source != "" && closedList(rl) {
				refuse(listName(rl))
			}
		}
		return out
	}
	if plan, _, err := pbr.Compile(prof, pbr.Options{ListEgresses: true, Devices: devices}); err == nil {
		macOnly(plan)
	}
	for i := range prof.RoutingLists {
		rl := &prof.RoutingLists[i]
		if !closedList(rl) || rl.ScopeMode != "only" || !reachesIPv6(append(append(append([]string(nil), rl.Manual...), rl.CIDRCache...), rl.DomainCache...), rl.Source != "") {
			continue
		}
		v4Only := false
		for _, id := range rl.ScopeGroups {
			for _, g := range prof.DeviceGroups {
				for _, m := range g.Members {
					if g.ID == id && strings.TrimSpace(m.MAC) == "" && !strings.Contains(m.IP, ":") {
						v4Only = true
					}
				}
			}
		}
		if v4Only {
			add(findingDeviceV4Only, listName(rl))
		}
	}
	for i := range prof.Rules {
		r := &prof.Rules[i]
		dest := append(append(append([]string(nil), r.IPCIDR...), r.Domain...), r.DomainSuffix...)
		if r.Default || !closedRule(r) || len(r.SourceIPCIDR) == 0 || len(r.SourceMAC)+len(r.SourceIface) > 0 ||
			!reachesIPv6(dest, len(dest) == 0) || strings.Contains(strings.Join(r.SourceIPCIDR, " "), ":") {
			continue
		}
		add(findingDeviceV4Only, r.ID)
	}
	return out
}

// coreMissesDevice reports a list for a device its group knows by the MAC address alone, or a rule that
// names nothing but a MAC address or an interface: the generator has no rule to write for them.
func coreMissesDevice(prof *model.Profile, o pbr.ZoneOrigin) bool {
	if o.Kind == pbr.ZoneFromRule {
		for i := range prof.Rules {
			if r := &prof.Rules[i]; r.ID == o.ID {
				return len(r.SourceMAC)+len(r.SourceIface) > 0 && len(r.SourceIPCIDR)+len(r.SourcePort)+len(r.IPCIDR)+
					len(r.Domain)+len(r.DomainSuffix)+len(r.GeoSite)+len(r.GeoIP)+len(r.Port) == 0
			}
		}
		return false
	}
	rl := prof.RoutingListByID(o.ID)
	if rl == nil || rl.ScopeMode != "only" {
		return false
	}
	for _, g := range prof.DeviceGroups {
		if !slices.Contains(rl.ScopeGroups, g.ID) {
			continue
		}
		for _, m := range g.Members {
			if strings.TrimSpace(m.MAC) != "" && strings.TrimSpace(m.IP) == "" {
				return true
			}
		}
	}
	return false
}

// reachesIPv6 reports entries an IPv6 packet can be meant by: an IPv6 prefix, or a name. all says the
// list or rule holds more than its entries (a rule-set, no destination at all).
func reachesIPv6(entries []string, all bool) bool {
	if all {
		return true
	}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if a, err := netip.ParseAddr(e); err == nil {
			if a.Is4() {
				continue
			}
		} else if p, err := netip.ParsePrefix(e); err == nil && p.Addr().Is4() || e == "" {
			continue
		}
		return true
	}
	return false
}
