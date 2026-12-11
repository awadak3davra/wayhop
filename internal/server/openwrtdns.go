package server

import (
	"wayhop/internal/config"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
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

// openwrtNativeDNS reports an OpenWrt DNS plane WayHop's own resolver carries whole, so that serving
// clients is no reason to run the core. False on any other platform and whenever any part of the DNS
// block still needs the core.
func openwrtNativeDNS(plat platform.Platform, cfg config.Config, prof model.Profile) bool {
	if plat != platform.OpenWrt || !nativeResolverHere(plat, cfg) {
		return false
	}
	return len(keenetic.DNSPlaneCoreReasons(&prof, keenetic.RoutePlanes{NativeResolver: true})) == 0
}

// openwrtKernelBindings maps each endpoint the applied OpenWrt kernel plan routes through an interface
// to that interface: a resolver whose detour is a WireGuard or AmneziaWG connection is dialled bound
// to it (dnsfwd binds with SO_BINDTODEVICE), as KeeneticOS does with its own devices.
func openwrtKernelBindings(plan *pbr.Plan) (map[string]string, bool) {
	if plan == nil {
		return nil, false
	}
	out := make(map[string]string, len(plan.Egresses))
	for _, e := range plan.Egresses {
		if e.Kind == pbr.EgressInterface && e.Tag != "" && e.Iface != "" {
			out[e.Tag] = e.Iface
		}
	}
	return out, true
}
