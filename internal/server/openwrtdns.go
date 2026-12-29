package server

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// openwrtdns.go lets WayHop's own resolver (internal/dnsfwd) answer the DNS plane on OpenWrt, as it
// already did on KeeneticOS. Until now an OpenWrt profile whose DNS plane served clients ran sing-box
// for that alone, encrypted resolvers included, so removing sing-box from a router that routed only
// through WireGuard and AmneziaWG took its DNS with it. The forwarder speaks UDP, TCP, DoT and DoH,
// listens on 127.0.0.1 at ports.dns where the core's DNS inbound listened, and dnsmasq reaches it
// unchanged. What it cannot do (fakeip, DoQ/DoH3, a resolver named by hostname or reached through a
// proxy-only exit, a client subnet) still asks for the core: the decision is the
// KeeneticOS backend's own walk of the DNS block (keenetic.DNSPlaneCoreReasons), so the two
// platforms cannot disagree about what the forwarder carries.

// nativeResolverHere reports whether this router may run WayHop's own resolver for the DNS plane: the
// native_resolver setting (on unless set false) in a routing mode with a kernel datapath. KeeneticOS
// reads it in fast and mixed (keeneticNativeResolver); OpenWrt in fast only, the one mode it runs
// without a core.
func nativeResolverHere(plat platform.Platform, cfg config.Config) bool {
	switch plat {
	case platform.Keenetic:
		return keeneticNativeResolver(cfg)
	case platform.OpenWrt:
		return desiredRoutingMode(cfg) == "fast" && cfg.NativeResolverOn()
	}
	return false
}

// routerResolverAddrs is the router's private addresses, IPv4 and IPv6, on the networks of the home:
// where its devices ask dnsmasq. Sorted, so that the config made from them does not change by itself. The
// provider's own IPv6 addresses are not among them: they change, and the config would with them.
func routerResolverAddrs(ifaces []panelIface) []netip.Addr {
	lan := panelLANAddrs(ifaces)
	var out []netip.Addr
	for _, i := range ifaces {
		if !slices.ContainsFunc(i.addrs, func(a net.IP) bool { return slices.ContainsFunc(lan, a.Equal) }) {
			continue
		}
		for _, ip := range i.addrs {
			if a, ok := netip.AddrFromSlice(ip); ok && a.Unmap().IsPrivate() {
				out = append(out, a.Unmap())
			}
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out)
}

// openwrtNativeDNS reports an OpenWrt DNS plane WayHop's own resolver carries whole, so that serving
// clients is no reason to run the core. False on any other platform and whenever any part of the DNS
// block still needs the core. bindings is openwrtResolverBindings of the plan in question: a plane that
// serves clients is carried only when the forwarder built from those bindings has an upstream
// (nativeResolverUpstreams). The keenetic walk counts any enabled tunnel as routable, while the
// forwarder can bind only to a device the plan names; judged apart, an Apply stopped sing-box for a
// resolver the forwarder then could not reach, nothing listened on ports.dns and the LAN lost DNS.
// Apply, Review and the resolver's loop all ask this one question with the same bindings.
func openwrtNativeDNS(plat platform.Platform, cfg config.Config, prof model.Profile, bindings map[string]string) bool {
	ok, _ := openwrtNativeDNSWhy(plat, cfg, prof, bindings)
	return ok
}

// openwrtNativeDNSWhy is openwrtNativeDNS with, when the plane is otherwise the forwarder's and only
// the bindings fail it, what the forwarder is missing (the Apply says so, since the core then keeps
// answering the LAN's DNS).
func openwrtNativeDNSWhy(plat platform.Platform, cfg config.Config, prof model.Profile, bindings map[string]string) (bool, string) {
	if plat != platform.OpenWrt || !nativeResolverHere(plat, cfg) {
		return false, ""
	}
	if len(keenetic.DNSPlaneCoreReasons(&prof, keenetic.RoutePlanes{NativeResolver: true})) != 0 {
		return false, ""
	}
	if prof.DNS == nil || !prof.DNS.Enabled || !prof.DNS.ServeClients {
		return true, ""
	}
	ups, skipped := nativeResolverUpstreams(&prof, bindings)
	if len(ups) == 0 {
		return false, strings.Join(skipped, "; ")
	}
	return true, ""
}

// openwrtResolverBindings maps each enabled connection the OpenWrt plan gives a device to that device:
// a resolver whose detour is a WireGuard or AmneziaWG connection is dialled bound to it (dnsfwd binds
// with SO_BINDTODEVICE), as KeeneticOS does with its own devices. The source is the native plan's
// endpoint decisions, which bring every enabled tunnel up whether or not a list routes through it; the
// kernel plan names only the egresses lists use, and a group's egress by the group's id, so a detour
// through a tunnel no list used (or through a group) found no device. A group detour is expanded to its
// members by nativeResolverIfaces. Without a native plan (the generic path, or a Review before one is
// compiled) the device is the one the engine plugin or the adopted interface carries (pbr.KernelIface).
func openwrtResolverBindings(prof *model.Profile, native *nativeplan.Plan) map[string]string {
	out := make(map[string]string)
	if native != nil {
		for _, d := range native.Decisions {
			if d.EndpointID != "" && d.Interface != "" {
				out[d.EndpointID] = d.Interface
			}
		}
		return out
	}
	if prof == nil {
		return out
	}
	for i := range prof.Endpoints {
		e := &prof.Endpoints[i]
		if !e.Enabled {
			continue
		}
		if dev := pbr.KernelIface(e); dev != "" {
			out[e.ID] = dev
		}
	}
	return out
}

// openwrtReviewBindings is openwrtResolverBindings before a native plan is compiled, for who asks
// whether one will need the core at all: devices are the plain WireGuard connections the router will run
// itself (openwrtWireGuardDevices). Read as sing-box's, a resolver through one kept a router without
// sing-box from switching routing on.
func openwrtReviewBindings(prof *model.Profile, devices map[string]string) map[string]string {
	out := openwrtResolverBindings(prof, nil)
	for id, device := range devices {
		if out[id] == "" {
			out[id] = device
		}
	}
	return out
}

func plainWireGuard(e *model.Endpoint) bool {
	return e.Enabled && e.Engine == model.EngineSingBox && e.Protocol == model.ProtoWireGuard && !e.IsExternal()
}

// openwrtWireGuardDevices is, by connection, the interface OpenWrt runs each enabled plain WireGuard
// connection on once cfg is applied: what nativeKernelDevices reads from the compiled plan, for a review,
// which has none. A connection left out is sing-box's to carry.
func (s *Server) openwrtWireGuardDevices(cfg config.Config, prof *model.Profile) map[string]string {
	if prof == nil || cfg.Demo || cfg.NativeFirewallZone == "" || s.detectedPlatform() != platform.OpenWrt ||
		!slices.ContainsFunc(prof.Endpoints, func(e model.Endpoint) bool { return plainWireGuard(&e) }) || s.tunnelZoneGone(cfg.NativeFirewallZone) {
		return nil
	}
	set := s.capabilitySet(context.Background(), false)
	out := map[string]string{}
	for i := range prof.Endpoints {
		if e := &prof.Endpoints[i]; plainWireGuard(e) && nativeplan.OpenWrtMakesWireGuard(*e, set) {
			out[e.ID] = netvpn.InterfaceName(*e)
		}
	}
	return out
}

// openwrtCoreWireGuard names the enabled WireGuard connections sing-box has to run there. The generic
// predicates count WireGuard as the router's own: with no firewall zone named the review called such a
// configuration free of sing-box, and the Apply then failed for want of it.
func openwrtCoreWireGuard(prof *model.Profile, devices map[string]string) []string {
	var out []string
	for i := range prof.Endpoints {
		if e := &prof.Endpoints[i]; plainWireGuard(e) && devices[e.ID] == "" {
			out = append(out, endpointName(prof, e.ID))
		}
	}
	return out
}

// reviewKernelDevices is pbr.Options.Devices for a review of prof, on either platform.
func (s *Server) reviewKernelDevices(cfg config.Config, prof *model.Profile) map[string]string {
	if s.detectedPlatform() == platform.Keenetic {
		return s.reviewKeeneticDevices(prof)
	}
	return s.openwrtWireGuardDevices(cfg, prof)
}
