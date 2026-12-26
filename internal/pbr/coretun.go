package pbr

import (
	"fmt"
	"hash/fnv"

	"wayhop/internal/model"
)

// coretun.go routes the lists of a proxy on KeeneticOS.
//
// The router's own interfaces carry WireGuard and AmneziaWG; VLESS, Hysteria2, Trojan and the rest live
// inside sing-box. On KeeneticOS the core takes no traffic by itself (auto_route off, NDM owns the
// routes), so a list sent to a proxy went out by the provider. With Options.CoreTuns every such exit gets
// a TUN of its own: the plane marks the list's destinations and routes the mark into that TUN exactly as
// it does for a tunnel, and the core sends all that enters there to that one exit (the server adds
// the TUNs to the core's config from Plan.CoreTuns).
//
// No loop: the plane marks forwarded traffic only (PREROUTING), and the core's own connections leave by
// OUTPUT. While the core is away the device is gone and its route with it: a kill-switched table then
// drops, any other falls through to the provider, as for a tunnel that is down.

// MaxCoreTuns bounds the core's TUNs: each is a network stack of its own in the core's memory.
const MaxCoreTuns = 8

// CoreTun is one TUN of the core's and the outbound everything that enters it leaves by.
type CoreTun struct {
	Outbound string `json:"outbound"` // endpoint or group id, the outbound's tag in the core's config
	Iface    string `json:"iface"`
	Addr     string `json:"addr"`
}

// coreTunPrefix begins the name of every TUN here: clear of wr_ (WayHop's AmneziaWG), wrtun
// (the compatibility TUNs) and wrho0.
const coreTunPrefix = "wrpx_"

// CoreTunIface names an outbound's TUN after the outbound, never by its place: a place that moved to another
// exit would, between two steps of an Apply, send one list's traffic to the other's exit.
func CoreTunIface(outbound string) string {
	h := fnv.New32a()
	h.Write([]byte(outbound))
	return fmt.Sprintf("%s%08x", coreTunPrefix, h.Sum32())
}

// CoreTunAddr is the address of the n-th TUN, a /30 each, clear of the compatibility TUNs (up from
// 172.19.8.0) and of the hand-off's.
func CoreTunAddr(n int) string { return fmt.Sprintf("172.19.254.%d/30", 4*n+1) }

// IsCoreTunIface reports a device name of this file's.
func IsCoreTunIface(name string) bool {
	return len(name) == len(coreTunPrefix)+8 && name[:len(coreTunPrefix)] == coreTunPrefix
}

// CoreBlocked names the kill-switched lists and rules the plan blocks because their exit got no TUN
// (MaxCoreTuns). Like KillSwitchCoreOnly, known only of a plan Compile made in this process.
func (pl *Plan) CoreBlocked() []ZoneOrigin {
	if pl == nil {
		return nil
	}
	return pl.coreBlocked
}

// CoreOver names the lists and rules without a kill switch that got no TUN: they leave by the provider.
func (pl *Plan) CoreOver() []ZoneOrigin {
	if pl == nil {
		return nil
	}
	return pl.coreOver
}

// coreOnlyExit reports an outbound no kernel device leads to: a proxy endpoint or plugin, or a group
// none of whose members, nested groups included, has a device.
func coreOnlyExit(p *model.Profile, device func(*model.Endpoint) string, tag string) bool {
	if _, ok := model.ListEgressID(tag); ok {
		return false
	}
	switch tag {
	case model.OutboundDirect, model.OutboundBlock, "":
		return false
	}
	if _, ok := model.NDMPolicyName(tag); ok {
		return false
	}
	if e := p.EndpointByID(tag); e != nil {
		return device(e) == ""
	}
	if g := p.GroupByID(tag); g != nil {
		return len(groupDevices(p, g, device, map[string]bool{})) == 0
	}
	return false
}

// coreTunsFor is the core's TUNs the plane needs: one per outbound only the core carries that a zone will
// be sent to, the kill-switched first (one past the limit would be blocked, not only slower), then in the profile's
// order. The conditions are Compile's own: what the plane cannot express gets no TUN.
func coreTunsFor(p *model.Profile, device func(*model.Endpoint) string) []CoreTun {
	var closed, open []string
	seen := map[string]bool{}
	add := func(tag string, failsClosed bool) {
		if seen[tag] || !coreOnlyExit(p, device, tag) || !leadsSomewhere(p, tag, map[string]bool{}) {
			return
		}
		seen[tag] = true
		if failsClosed {
			closed = append(closed, tag)
		} else {
			open = append(open, tag)
		}
	}
	for pass := 0; pass < 2; pass++ { // an exit one closed list uses is closed, whoever names it first
		for i := range p.Rules {
			r := &p.Rules[i]
			if r.Disabled || r.Default || len(r.Domain)+len(r.DomainSuffix)+len(r.GeoSite)+len(r.GeoIP)+len(r.Port) > 0 ||
				len(r.IPCIDR) == 0 && !r.HasSourceMatcher() {
				continue
			}
			if ks := model.ListKillSwitch(p, model.RoutingList{Outbound: r.Outbound}); ks || pass == 1 {
				add(r.Outbound, ks)
			}
		}
		for i := range p.RoutingLists {
			rl := &p.RoutingLists[i]
			if !rl.Enabled || len(rl.Manual)+len(rl.CIDRCache)+len(rl.DomainCache) == 0 {
				continue
			}
			if ks := model.ListFailsClosed(p, *rl); ks || pass == 1 {
				add(rl.Outbound, ks)
			}
		}
	}
	var out []CoreTun
	used := map[string]bool{}
	for _, tag := range append(closed, open...) {
		if len(out) == MaxCoreTuns {
			break
		}
		name := CoreTunIface(tag)
		if used[name] {
			continue // two ids with one hash: the second is treated as past the limit
		}
		used[name] = true
		out = append(out, CoreTun{Outbound: tag, Iface: name, Addr: CoreTunAddr(len(out))})
	}
	return out
}

// leadsSomewhere reports an enabled endpoint behind tag: without one the core has no such outbound.
func leadsSomewhere(p *model.Profile, tag string, seen map[string]bool) bool {
	if e := p.EndpointByID(tag); e != nil {
		return e.Enabled
	}
	g := p.GroupByID(tag)
	if g == nil || seen[tag] {
		return false
	}
	seen[tag] = true
	for _, m := range g.Members {
		if leadsSomewhere(p, m, seen) {
			return true
		}
	}
	return false
}

// exitServers is the server addresses of every endpoint outbound tag can lead to.
func exitServers(p *model.Profile, tag string, seen map[string]bool) []string {
	if seen[tag] {
		return nil
	}
	seen[tag] = true
	if e := p.EndpointByID(tag); e != nil {
		if !e.Enabled {
			return nil
		}
		return e.ServerAddresses()
	}
	var out []string
	if g := p.GroupByID(tag); g != nil {
		for _, m := range g.Members {
			out = append(out, exitServers(p, m, seen)...)
		}
	}
	return out
}
