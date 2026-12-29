// Package generator translates the protocol-agnostic model into a core-native
// config. singbox.go targets sing-box: endpoints become outbounds, groups
// become urltest/selector, rules become the route. Non-sing-box engines
// (AmneziaWG, OpenVPN) are emitted as chained SOCKS outbounds plus a Plugin
// record the daemon uses to spawn the engine. See docs/ARCHITECTURE.md (development repository).
package generator

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/util"
)

// isBlock reports whether a rule outbound names the builtin block target,
// case-insensitively (validation accepts "Block"/"BLOCK" too).
func isBlock(o string) bool { return strings.EqualFold(o, model.OutboundBlock) }

// canonicalOutbound lowercases the builtin direct/block tags to their canonical
// form (the generator only emits lowercase "direct"); endpoint/group IDs, which
// are case-sensitive, pass through unchanged.
func canonicalOutbound(o string) string {
	switch strings.ToLower(o) {
	case model.OutboundDirect:
		return model.OutboundDirect
	case model.OutboundBlock:
		return model.OutboundBlock
	}
	return o
}

const (
	defaultHealthURL = model.DefaultHealthURL
	basePluginPort   = 17900 // local SOCKS port block for engine plugins
)

// kernelEgress reports whether an outbound tag resolves to a kernel-plane egress in
// hybrid mode — an AmneziaWG/External endpoint, or a group with at least one such
// member. It uses pbr.KernelIface so the classification is BYTE-IDENTICAL to
// pbr.Compile (the two planes must partition the same outbound set; any drift would
// either dangle a sing-box reference or leave a CIDR routed by neither plane). direct/
// block/"" are never kernel (they stay in sing-box / become reject).
func kernelEgress(p *model.Profile, tag string) bool {
	switch tag {
	case model.OutboundDirect, model.OutboundBlock, "":
		return false
	}
	// A KeeneticOS access policy is a kernel destination by nature: pbr.Compile marks the list with
	// the policy's own mark and NDM routes it.
	if _, ok := model.NDMPolicyName(tag); ok {
		return true
	}
	if e := p.EndpointByID(tag); e != nil {
		return pbr.KernelIface(e) != ""
	}
	if g := p.GroupByID(tag); g != nil {
		for _, m := range g.Members {
			if me := p.EndpointByID(m); me != nil && pbr.KernelIface(me) != "" {
				return true
			}
		}
	}
	return false
}

// ipOnlyKernelRule reports whether a rule is routed IDENTICALLY by pbr, so it can be
// dropped from sing-box in hybrid mode: a pure IP-CIDR matcher with NO domain/geosite/
// geoip and NO port matcher. pbr routes a rule's whole IPCIDR set to its kernel egress
// verbatim; a domain/geo matcher (pbr ignores it → over-routes the whole IP set) or a
// port matcher (pbr has no port concept) would make pbr's routing diverge from sing-
// box's AND semantics, so such a rule is KEPT in sing-box (and its kernel outbound
// preserved). The caller checks the outbound is kernel-class via kernelEgress. A rule
// carrying ANY source matcher is likewise KEPT in sing-box — pbr has no source concept
// until taught one (Phase C), and a source rule's semantics differ from a pure kernel
// zone — so source rules are never dropped to the kernel plane by this predicate.
func ipOnlyKernelRule(r *model.Rule) bool {
	return len(r.IPCIDR) > 0 &&
		len(r.Domain) == 0 && len(r.DomainSuffix) == 0 &&
		len(r.GeoSite) == 0 && len(r.GeoIP) == 0 && len(r.Port) == 0 &&
		len(r.SourceIPCIDR) == 0 && len(r.SourceMAC) == 0 &&
		len(r.SourceIface) == 0 && len(r.SourcePort) == 0
}

// hybridKernelRoutedList reports whether hybrid mode leaves a routing list to pbr alone, so it emits
// nothing into sing-box: a pure-IP manual list (no remote Source, no domain entries) at a kernel
// egress, unless it is device-scoped. routingFrom, hybridReachable and dnsListTags share it so rule
// emission, outbound reachability and DNS rule_set references cannot disagree.
//
// A device-scoped list compiles into a SrcScoped zone, and the hybrid TUN does not exclude those
// (§6.4, server executionGeneratorOptions), so TCP to its prefixes is captured by auto_redirect and matched
// here. Dropping the list sent the scoped devices' TCP to route.final, out of the WAN when the final
// is direct. It stays with its source_ip_cidr, like a rule with a source matcher.
func hybridKernelRoutedList(p *model.Profile, rl *model.RoutingList) bool {
	return kernelRoutedList(p, rl, false)
}

// kernelRoutedList is hybridKernelRoutedList with the fast DNS plane (Options.FastDNS) taken into
// account: there the resolver puts a list's names, and a remote rule-set's content as the daemon
// decompiled it, into the kernel's sets, so a list at a kernel egress emits nothing into the core
// however its entries are written. A device-scoped list still stays (as above).
func kernelRoutedList(p *model.Profile, rl *model.RoutingList, fastDNS bool) bool {
	if !kernelEgress(p, rl.Outbound) || listKernelSourceScoped(p, rl) {
		return false
	}
	domains, ips := listEntries(rl)
	if fastDNS {
		return rl.Source != "" || len(domains) > 0 || len(ips) > 0
	}
	return rl.Source == "" && len(domains) == 0 && len(ips) > 0
}

// ListDeviceByAddress reports a device-scoped list that finds its devices by their stored IP address:
// the core carries it, or its names, and matches no MAC address. What the kernel carries in this
// routing mode it matches by either of the two.
func ListDeviceByAddress(p *model.Profile, rl *model.RoutingList, mode string) bool {
	if !rl.Enabled || !listKernelSourceScoped(p, rl) {
		return false
	}
	out := canonicalOutbound(rl.Outbound)
	if mode != "hybrid" && mode != "fast" || out != model.OutboundDirect && out != model.OutboundBlock && !kernelEgress(p, out) {
		return true
	}
	domains, _ := listEntries(rl)
	return mode == "hybrid" && (rl.Source != "" || len(domains) > 0)
}

// listKernelSourceScoped mirrors pbr.Compile: an "only" or "except" scope naming at least one device
// (by MAC or IP) becomes a source-scoped zone. "except nobody" routes for everyone there, so it is not
// scoped; "only nobody" is not kernel-routed at all, and routingFrom drops it on its own.
func listKernelSourceScoped(p *model.Profile, rl *model.RoutingList) bool {
	if rl.ScopeMode != "only" && rl.ScopeMode != "except" {
		return false
	}
	for _, gid := range rl.ScopeGroups {
		for i := range p.DeviceGroups {
			if p.DeviceGroups[i].ID != gid {
				continue
			}
			for _, m := range p.DeviceGroups[i].Members {
				if strings.TrimSpace(m.MAC) != "" || strings.TrimSpace(m.IP) != "" {
					return true
				}
			}
		}
	}
	return false
}

// hybridReachable returns the set of outbound tags reachable from the route references
// that SURVIVE into sing-box in hybrid mode — non-default rules pbr can't kernel-route,
// kept routing lists, and every rule's outbound that becomes route.final — following
// group membership TRANSITIVELY (so a kept group's members, including kernel endpoints
// and nested groups, are reached too). A kernel-class outbound (endpoint or group) is
// safe to OMIT only when it is NOT reachable: otherwise a surviving rule, the final, or
// a kept group's member list would reference a tag that no longer exists, and a dangling
// reference fails `sing-box check`, taking ALL routing down on apply. Keeping a still-
// referenced kernel outbound is always safe — it just routes via sing-box (bound to its
// interface) exactly as in non-hybrid mode. The set of DROPPED rules/lists here mirrors
// routeFrom/routingFrom's skip predicate exactly, so reachability and rule emission agree.
func hybridReachable(p *model.Profile) map[string]bool { return hybridReachableFor(p, false) }

// hybridReachableFor is hybridReachable with the fast DNS plane's list split (kernelRoutedList).
func hybridReachableFor(p *model.Profile, fastDNS bool) map[string]bool {
	roots := map[string]bool{}
	addRoot := func(tag string) {
		switch canonicalOutbound(tag) {
		case model.OutboundDirect, model.OutboundBlock, "":
			return // builtins are always present / become reject; never omitted
		}
		roots[tag] = true
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Disabled {
			continue // mirrors routeFrom: a disabled rule is never emitted, references nothing
		}
		// A non-default pure-IP rule pointed at a kernel egress is dropped from sing-box
		// (pbr routes it); its outbound is therefore not referenced by it. Every other
		// rule — including a default (its outbound becomes route.final) — keeps its ref.
		if !r.Default && kernelEgress(p, r.Outbound) && ipOnlyKernelRule(r) {
			continue
		}
		addRoot(r.Outbound)
	}
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled {
			continue
		}
		// A pure-IP manual list (no remote Source, no domains, no device scope) to a kernel
		// egress is dropped (pbr routes it); any other list stays and keeps its outbound referenced.
		if kernelRoutedList(p, rl, fastDNS) {
			if fastDNS && dnsRuleNames(p, rl.ID) {
				addRoot(rl.DownloadVia) // its rule-set is in the core for the DNS rule (dnsListTagsFor)
			}
			continue
		}
		addRoot(rl.Outbound)
		// A remote list's rule_set download_detour references a kernel-class outbound just like the
		// list's own Outbound. Seed it too, else a kernel endpoint/group kept alive SOLELY by a list's
		// DownloadVia is omitted from the outbounds while routingFrom still emits download_detour
		// pointing at it — a dangling outbound reference `sing-box check` FATALs on (the exact class the
		// DNS-detour seeding below prevents). addRoot no-ops on ""/direct/block.
		addRoot(rl.DownloadVia)
	}
	// A DNS server's detour references a kernel-class outbound exactly like a route rule does. Seeding
	// roots only from Rules/RoutingLists would omit a kernel endpoint/group kept alive SOLELY by a DNS
	// detour, and dnsFrom then emits a dangling detour (sing-box check FATAL). Gate to network servers
	// (local/fakeip carry no detour), matching dnsFrom's emission.
	if p.DNS != nil {
		for i := range p.DNS.Servers {
			s := &p.DNS.Servers[i]
			// A VPN's pushed resolvers carry no detour (dnsFrom emits none), so a stale one left from
			// the server's previous type keeps nothing alive.
			if s.Enabled && s.Detour != "" && s.Type != "local" && s.Type != "fakeip" && !model.IsVPNDNSType(s.Type) {
				addRoot(s.Detour)
			}
		}
	}
	reach := map[string]bool{}
	var visit func(tag string)
	visit = func(tag string) {
		if reach[tag] {
			return
		}
		reach[tag] = true
		if g := p.GroupByID(tag); g != nil {
			for _, m := range g.Members {
				visit(m)
			}
		}
	}
	for tag := range roots {
		visit(tag)
	}
	return reach
}

// Options carries generation knobs that originate from the daemon config.
type Options struct {
	MixedPort   int    // local mixed (socks+http) inbound port
	DNSPort     int    // loopback DNS inbound when DNSSettings.ServeClients is on; 0 = none
	ProbePort   int    // loopback probe inbound (probe.go); 0 = none
	ClashAddr   string // experimental.clash_api external_controller, e.g. 127.0.0.1:9090
	ClashSecret string
	TunEnabled  bool
	TunMTU      int    // TUN device MTU in gateway mode; 0 → 1500 default
	TunAddr     string // TUN host address/CIDR in gateway mode; "" → 172.31.3.1/30 default
	// TunName pins the TUN's device name ("" leaves it to the core, which takes the first free tunN).
	// The OpenWrt kill-switch guard lets traffic through by that device's name, and reads it back
	// from the generated config.
	TunName string
	// TunV6 gives a hybrid TUN an IPv6 address as well, so the core carries the LAN's IPv6 like
	// its IPv4. Set when a kill switch covers names: only the core can match those, and IPv6 that
	// passes beside it would take a kill-switched name's AAAA straight to the provider.
	TunV6 bool
	// RouterDNS leaves port 53 with the router's own resolver (routerdns.go). OpenWrt with a TUN.
	RouterDNS bool

	// RouterAddrs are the router's own private addresses on its home networks, for RouterDNS: they stay out
	// of the TUN even inside a private range the profile routes.
	RouterAddrs []netip.Addr
	CacheFile   string // experimental.cache_file path (caches remote rule-sets); "" = sing-box default
	// NamesFile is the hosts file the daemon keeps for WireGuard servers dialled by name (wgNamesFromFile);
	// "" leaves their names to the core.
	NamesFile string
	// RuleSetDetour is the DEFAULT outbound used to download remote rule-sets when a routing list
	// does not name its own DownloadVia. "" keeps the historical default of `direct`.
	//
	// Why this exists: on a CENSORED network (WayHop's core audience) the rule-set sources — GitHub
	// and friends — are blocked on the raw WAN, so a `direct` download either times out or returns a
	// block page that sing-box rejects as an "invalid rule-set file". Because ANY failing rule-set
	// aborts the whole core at startup (sing-box has no optional-rule-set flag), a blocked download
	// silently prevents the core from ever running. Pointing the download at a working tunnel fixes
	// it, and is NOT circular: the chosen outbound works independently of any rule-set.
	RuleSetDetour string

	// Hybrid (RoutingMode=="hybrid", docs/ARCHITECTURE_NATIVE_FIRST.md (development repository)): kernel PBR
	// handles WG/AmneziaWG/WAN/block + carve-outs, sing-box keeps only the obfuscation
	// (proxy) plane. When set, kernel-class outbounds + their pure-IP rules are dropped
	// and the kernel CIDRs are route_exclude'd from the TUN so they fall through to the
	// kernel where pbr's fwmark rules steer them. The exclude lists are the union of
	// pbr.Plan.Zones[].V4/V6 + Plan.Bypass{V4,V6} — the Plan is the SINGLE source of
	// truth, computed by the caller (server.genOptions) so generator and pbr never drift.
	Hybrid          bool
	KernelExcludeV4 []string
	KernelExcludeV6 []string
	// FastDNS is the fast DNS plane of routing mode "fast" (pbr.Options.FastDNS): a routing list at a
	// kernel egress is carried by the kernel whatever its entries (names through dnsmasq's nftset, a
	// remote rule-set through the daemon's decompiled copy), so it emits nothing into the core. The
	// TUN, when TunEnabled, is there only for the lists the core carries (pbr's wr_corepin lets only
	// their destinations through to it).
	FastDNS bool
	// KernelLists are the lists (by id) whose names the kernel plane routes. The kernel moves such a list between its tunnels by itself, so the lookups of a list with
	// OwnDNS go through a selector of their own there, which the daemon keeps on the tunnel the table
	// holds. Nil where the core routes the list: the lookups then take the very outbound its traffic does.
	KernelLists map[string]bool
	// ListNames are the names of the lists NamesNeeded asks for (sing-box 1.12), by list id.
	ListNames map[string][]string

	// NDMPolicies is KeeneticOS's access policies by name → mark, read from the router for this
	// generation. A routing list sent to "ndm-policy:<name>" needs its policy here (see
	// ndmPolicyOutbounds); empty off KeeneticOS.
	NDMPolicies map[string]uint32

	// CoreVersion is the sing-box the config is for: a bare version ("1.14.3") or the raw
	// `sing-box version` output. "" (unknown) keeps the 1.12.x schema, which 1.12-1.14 all accept.
	// 1.14 or newer switches to the replacements of the fields 1.15 refuses to start with (see
	// coreversion.go); those replacements are unknown fields to 1.12/1.13, hence the gate.
	CoreVersion string

	// BlockQUIC rejects QUIC (UDP to 443) on what the core routes to a tunnel (blockquic.go), so apps
	// fall back to TCP. false leaves the config byte-identical.
	BlockQUIC bool

	// CoreOverride is the operator's override of the finished config (config.Config.CoreOverride;
	// see override.go), applied after everything above. "" leaves the generated config as it is.
	CoreOverride string

	// RuleSetDir moves the downloaded part of each routing list (its CIDRCache and DomainCache) out of
	// the config into a local rule-set file in this directory (tag "rsf-<id>", Result.RuleSetFiles);
	// the typed entries stay in the inline "rsm-<id>" set. sing-box reloads a local rule-set when its
	// file changes (since 1.10), so a feed update is a file write, not a core restart, and the config
	// itself does not change with the feed. The directory belongs in RAM (no flash wear). "" keeps
	// the feeds inline, as before.
	RuleSetDir string
}

// RuleSetFile is one local rule-set the generated config names: its tag, the path the config reads it
// from and the source-format JSON that must be there before the core starts.
type RuleSetFile struct {
	Tag     string
	Path    string
	Content []byte
}

// ruleSetSourceVersion is the source-format version of the generated rule-set files: version 3
// (sing-box 1.11) is read by 1.12 and 1.13 alike, and the files use nothing newer.
const ruleSetSourceVersion = 3

// Plugin is an endpoint a non-sing-box engine must realize, plus the local
// SOCKS port sing-box chains into.
type Plugin struct {
	Endpoint  model.Endpoint
	SOCKSPort int
}

// Result is the generated config plus any external engine plugins required.
type Result struct {
	Config  map[string]any
	Plugins []Plugin
	// RuleSetFiles are the local rule-sets the config reads (Options.RuleSetDir), in list order;
	// empty without that option or without a downloaded feed.
	RuleSetFiles []RuleSetFile
}

// Generate builds a sing-box config from the profile.
func Generate(p *model.Profile, opts Options) (*Result, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p = listDNSExits(p.WithListDNS(), opts.KernelLists) // from here on p.DNS is what the router runs

	// Hybrid plane partition (computed once so every emission point agrees). In hybrid
	// mode pbr owns the kernel plane: a kernel-class outbound/group is OMITTED only when
	// it is unreachable from the route references that survive into sing-box. Omitting a
	// still-reachable one would dangle and fail `sing-box check`, taking all routing down.
	hybrid := opts.Hybrid
	var reachable map[string]bool
	if hybrid {
		reachable = hybridReachableFor(p, opts.FastDNS)
	}
	omitKernelOutbound := func(id string) bool { return hybrid && !reachable[id] }

	res := &Result{Config: map[string]any{}}
	// sing-box >=1.12 removed the legacy `block`/`dns` special outbounds; blocking
	// is now a route-rule action ("reject"). Keep only `direct` (still a valid
	// outbound) and translate any block-targeted rule into a reject action below.
	outbounds := []map[string]any{
		{"type": "direct", "tag": model.OutboundDirect},
	}
	// Native WireGuard is no longer an outbound. sing-box deprecated the
	// `wireguard` outbound in 1.11 and REMOVED it in 1.13; the replacement is a
	// top-level `endpoints` entry (see endpointFor). The endpoint form is the
	// only one that `sing-box check` accepts on BOTH the deployed 1.12.17 and
	// 1.13.x: 1.12.17 already rejects the legacy outbound as a FATAL deprecation
	// (it needs ENABLE_DEPRECATED_WIREGUARD_OUTBOUND=true to load), and 1.13.x
	// rejects it as an unknown field. Emitting endpoints is thus required today
	// and survives a sing-box upgrade. Endpoint tags are referenceable by route
	// rules/groups exactly like outbound tags, so no rule/group rewrite is needed.
	var endpoints []map[string]any

	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if !e.Enabled {
			continue
		}
		if e.Engine == model.EngineAmneziaWG {
			// AmneziaWG: the plugin brings up a kernel awg interface (ip link +
			// awg setconf — no awg-quick, no AllowedIPs default-route that would
			// hijack the host). sing-box egresses through it via bind_interface.
			// The ifname is derived from the endpoint ID; the plugin uses the same
			// util.AWGIface, so generator and plugin agree on one name.
			res.Plugins = append(res.Plugins, Plugin{Endpoint: *e})
			// Hybrid: pbr kernel-routes this interface via fwmark, so its sing-box
			// outbound is dead weight — drop it UNLESS a rule that stays in sing-box
			// (a domain/geo/port-matched rule pbr can't kernel-route) still references
			// it. The Plugin record is kept regardless so the daemon brings the awg
			// device up; pbr routes THROUGH that device.
			if !omitKernelOutbound(e.ID) {
				outbounds = append(outbounds, map[string]any{
					"type": "direct", "tag": e.ID, "bind_interface": util.AWGIface(e.ID),
				})
			}
			continue
		}
		if e.Engine == model.EngineExternal {
			// Route through an existing OS interface WayHop does NOT manage
			// (UCI/netifd owns it) — a direct outbound bound to it. No Plugin entry:
			// the daemon must not try to bring this interface up or tear it down.
			// Hybrid: same as AmneziaWG above, but there's no Plugin (netifd owns the
			// interface), so the kernel-omitted endpoint vanishes from sing-box entirely.
			if !omitKernelOutbound(e.ID) {
				iface, _ := e.Params["interface"].(string)
				outbounds = append(outbounds, map[string]any{
					"type": "direct", "tag": e.ID, "bind_interface": iface,
				})
			}
			continue
		}
		if e.Engine != model.EngineSingBox {
			// Any other engine is a chained-SOCKS plugin: sing-box reaches it through a local
			// SOCKS the plugin exposes. The daemon brings up the engine on this port.
			port := basePluginPort + len(res.Plugins)
			res.Plugins = append(res.Plugins, Plugin{Endpoint: *e, SOCKSPort: port})
			outbounds = append(outbounds, map[string]any{
				"type": "socks", "tag": e.ID, "server": "127.0.0.1",
				"server_port": port, "version": "5",
			})
			continue
		}
		if e.Protocol == model.ProtoOpenVPN || e.Protocol == model.ProtoOpenConnect {
			// sing-box 1.14's OpenVPN and OpenConnect clients are top-level endpoints too.
			render := openvpnEndpointFor
			if e.Protocol == model.ProtoOpenConnect {
				render = openconnectEndpointFor
			}
			ep, err := render(e, opts.CoreVersion)
			if err != nil {
				return nil, fmt.Errorf("endpoint %s: %w", e.ID, err)
			}
			endpoints = append(endpoints, ep)
			continue
		}
		if e.Protocol == model.ProtoWireGuard {
			// Native sing-box WireGuard → top-level endpoint, not an outbound.
			ep, err := endpointFor(e)
			if err != nil {
				return nil, fmt.Errorf("endpoint %s: %w", e.ID, err)
			}
			endpoints = append(endpoints, ep)
			continue
		}
		if e.Protocol == model.ProtoSnell && opts.CoreVersion != "" && coreMinor(opts.CoreVersion) < snellMinMinor {
			return nil, fmt.Errorf("endpoint %s: Snell needs sing-box 1.%d or newer; this core is %s", e.ID, snellMinMinor,
				strings.TrimSpace(strings.SplitN(opts.CoreVersion, "\n", 2)[0]))
		}
		ob, err := outboundFor(e)
		if err != nil {
			return nil, fmt.Errorf("endpoint %s: %w", e.ID, err)
		}
		if e.Protocol == model.ProtoHysteria2 {
			if err := hysteria2Extras(e, ob, opts.CoreVersion); err != nil {
				return nil, fmt.Errorf("endpoint %s: %w", e.ID, err)
			}
		}
		if e.Protocol == model.ProtoSSH {
			sshCoreExtras(e, ob, opts.CoreVersion)
		}
		xhttpTransport(e, ob, opts.CoreVersion)
		echCoreExtras(e, ob, opts.CoreVersion)
		quicTuning(e, ob, opts.CoreVersion)
		pinCoreExtras(e, ob, opts.CoreVersion)
		outbounds = append(outbounds, ob)
	}

	groupsEmitted := false
	for i := range p.Groups {
		g := &p.Groups[i]
		// Hybrid: a kernel-bearing group is routed by pbr (kernel primary — pbr picks
		// the first kernel member and warns that per-member failover is Phase 2), so drop
		// it from sing-box — BUT only when it is unreachable (referenced solely by the
		// pure-IP rules pbr now handles). A kernel group still reachable from a surviving
		// rule/final (e.g. a domain rule targets it) is KEPT, together with its members
		// (reachability includes them), so neither the reference nor a member dangles.
		if hybrid && kernelEgress(p, g.ID) && !reachable[g.ID] {
			continue
		}
		held := *g
		var dropped bool
		if held.Members, dropped = model.GroupMembersHeld(p, g); dropped && len(held.Members) == 0 {
			// Nothing is left for the group, and what is sent there must not leave by the provider. A proxy at a
			// closed port of the router itself never connects; refusing the config stopped every Apply, the
			// unattended ones too, over a group that nothing may even use.
			outbounds = append(outbounds, map[string]any{"type": "socks", "tag": g.ID, "server": "127.0.0.1", "server_port": 1})
			continue
		}
		if coreMeasures(p, &held) {
			outbounds = append(outbounds, urltestOutbound(&held))
		} else {
			outbounds = append(outbounds, groupOutbound(&held))
		}
		groupsEmitted = true
	}
	policyOutbounds, err := ndmPolicyOutbounds(p, opts.NDMPolicies)
	if err != nil {
		return nil, err
	}
	outbounds = append(outbounds, policyOutbounds...)

	res.Config["outbounds"] = outbounds
	if len(endpoints) > 0 {
		res.Config["endpoints"] = endpoints
	}

	serveClients := p.DNS != nil && p.DNS.Enabled && p.DNS.ServeClients && opts.DNSPort > 0
	inbounds := []map[string]any{
		{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": opts.MixedPort},
	}
	if serveClients {
		// dnsmasq forwards client lookups here; the guard below hijacks them into the DNS module.
		inbounds = append(inbounds, map[string]any{
			"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": opts.DNSPort,
		})
	}
	var tun map[string]any
	if opts.TunEnabled {
		// Gateway mode: capture LAN traffic. `address` gives the tun device its IP;
		// auto_route installs the route + auto_redirect the (eBPF/nftables) redirect
		// so LAN traffic enters sing-box's route engine. address/mtu are config-driven
		// (Config.GatewayMTU/GatewayAddr) so nothing arbitrary is hardcoded — the
		// defaults below are a /30 host net (NOT the LAN subnet, which auto_route
		// excludes) and a standard MTU; lower the MTU for a constrained tunnel exit.
		mtu := opts.TunMTU
		if mtu <= 0 {
			mtu = 1500
		}
		addr := opts.TunAddr
		if addr == "" {
			addr = DefaultTunAddr
		}
		addrs := []string{addr}
		if !hybrid || opts.TunV6 {
			// Pure-tun / gateway mode has NO kernel-PBR plane, so a v4-only TUN address makes
			// auto_route install only IPv4 default routes — a dual-stack LAN client's IPv6 traffic
			// is never captured and leaks straight out the WAN (the ISP/censor sees the AAAA dest).
			// Add an IPv6 ULA so auto_route ALSO installs the v6 defaults and captures v6 into the
			// route engine (fail-closed: v6 to a censored site goes through the proxy, or fails,
			// rather than leaking). This is the documented dual-stack TUN form. In HYBRID the kernel
			// plane owns v6 (fwmark rules + KernelExcludeV6 route_exclude), so the TUN stays v4-only
			// there to avoid double-routing what the kernel already steers, unless a kill switch
			// covers names (opts.TunV6): the kernel plane cannot match a name, so IPv6 beside the
			// core would carry a kill-switched name's AAAA to the provider. The kernel-routed IPv6
			// prefixes stay out of the TUN through route_exclude_address, as the IPv4 ones do.
			addrs = append(addrs, "fdfe:dcba:9876::1/126")
			mtu = max(mtu, 1280) // the kernel puts no IPv6 address on a smaller one, and the core did not start
		}
		tun = map[string]any{
			"type": "tun", "tag": "tun-in",
			"address": addrs, "mtu": mtu,
			"auto_route": true, "auto_redirect": true, "stack": "system",
			// The redirect's two marks, written out although they are sing-tun's defaults.
			// The daemon's own sockets carry the output mark to get past the redirect: the
			// kernel elector's handshakes, the exit-IP, DNS and speed probes. Left to the core's
			// default, a core that changed it would redirect every such probe into itself and answer
			// it over its own route: every tunnel would measure alive and alike, and a dead one would
			// never be left. Now both sides read one constant.
			"auto_redirect_input_mark":  redirectMark(AutoRedirectInputMark),
			"auto_redirect_output_mark": redirectMark(AutoRedirectOutputMark),
		}
		if opts.TunName != "" {
			tun["interface_name"] = opts.TunName
		}
		if hybrid {
			// Exclude the kernel-routed CIDRs so they fall through to kernel routing,
			// where pbr's fwmark rules steer them out the right interface (or blackhole
			// them). With auto_redirect ON the exclude lands in nftables (NOT the kernel
			// route aggregator), which sidesteps sing-box #3858. strict_route stays OFF
			// (it would redirect SO_BINDTODEVICE kernel-plane sockets and break the
			// return path). The set is pbr.Plan.Zones ∪ Plan.Bypass — single source of
			// truth, so it can never disagree with what pbr actually routes.
			ex := append(append([]string{}, opts.KernelExcludeV4...), opts.KernelExcludeV6...)
			if len(ex) > 0 {
				tun["route_exclude_address"] = ex
			}
		}
		for _, pl := range res.Plugins {
			if pl.Endpoint.Engine == model.EngineByeDPI {
				// ciadpi's own connections must leave by the WAN, not come back through the TUN
				// into sing-box (and, for a list sent to ByeDPI, into ciadpi): it runs as its own
				// uid (plugin.runAs), which the TUN skips. Matched by auto_route's uid rules and by
				// auto_redirect's nft output chain alike (sing-tun).
				tun["exclude_uid"] = []int{model.ByeDPIUID}
				break
			}
		}
		inbounds = append(inbounds, tun)
	}
	probeTags := probeExitTags(outbounds, endpoints)
	if opts.ProbePort >= basePluginPort && opts.ProbePort < basePluginPort+len(res.Plugins) {
		probeTags = nil // an engine plugin listens there; two listeners on one port stop the core
	}
	if in := probeInbound(opts, probeTags); in != nil {
		inbounds = append(inbounds, in)
	}
	res.Config["inbounds"] = inbounds

	if d := opts.RuleSetDetour; d != "" && p.EndpointByID(d) == nil && p.GroupByID(d) == nil {
		opts.RuleSetDetour = "" // a connection deleted since: the core does not start over a name it has not got
	}
	route, geoSets, blockDefault := routeFrom(p, hybrid)
	// Routing lists ("Routing" page) become route.rule_set entries (remote URL or
	// inline manual) plus referencing rules (reject lists first). Compose the final
	// rule order: user rules, then list rules, then — only now — the block-by-default
	// catch-all, so a block default never shadows the list rules.
	sets, listRules, files := routingFromDir(p, hybrid, opts.FastDNS, opts.RuleSetDetour, opts.RuleSetDir)
	res.RuleSetFiles = files
	// Prepend the rule-sets synthesised from geosite/geoip rule matchers (empty for a
	// profile without such rules, so the rule_set / cache_file below are unchanged).
	sets = append(geoSets, sets...)
	// DNS plane (the "DNS" section): emit the dns{} block, plus any geosite rule_sets its rules add
	// (deduped against the tags already collected). Only when the user configured DNS — a nil DNS
	// plane leaves dnsBlock nil, so the output (and the cache_file gate below) is byte-identical.
	var dnsBlock map[string]any
	if p.DNS != nil && p.DNS.Enabled {
		seen := map[string]bool{}
		for _, s := range sets {
			if t, _ := s["tag"].(string); t != "" {
				seen[t] = true
			}
		}
		var dnsSets []map[string]any
		dnsBlock, dnsSets = dnsFrom(p, opts, seen)
		sets = append(sets, dnsSets...)
		nameSets, nameFiles := dnsNameSets(p, dnsBlock, hybrid, opts.RuleSetDir)
		sets = append(append(append(sets, nameSets...), heldNameSets(p, dnsBlock, opts)...), kernelListSets(p, dnsBlock, opts)...)
		res.RuleSetFiles = append(res.RuleSetFiles, nameFiles...)
	}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	rules, _ := route["rules"].([]map[string]any)
	// WayHop's guard rules lead, in this order, and a core override's prepended route rules go right
	// after them (override.go): the probe users' rules, DNS hijack, sniff, then the endpoint bypass.
	guards := probeRules(opts, probeTags)
	if serveClients {
		guards = append(guards, map[string]any{"inbound": []string{"dns-in"}, "action": "hijack-dns"})
	}
	if tun != nil && opts.RouterDNS {
		if r := routerDNSRule(tun); r != nil {
			guards = append(guards, r)
		}
	}
	if opts.TunEnabled {
		// TUN captures raw IP packets, so the destination domain is unknown — sniff
		// TLS-SNI/HTTP-Host/QUIC first, or the domain-based rule_sets can't match
		// (in mixed mode the domain comes from the proxy CONNECT, so it isn't needed
		// there). First after the probe rules: sniff, then fall through to routing.
		guards = append(guards, map[string]any{"action": "sniff"})
	}
	if bp := endpointBypass(p); len(bp) > 0 {
		// A tunnel's own endpoint must never route through a tunnel (a geoip/ip
		// rule can match it → recursion). Bypass to direct, ahead of every routing rule.
		guards = append(guards, map[string]any{"ip_cidr": bp, "action": "route", "outbound": "direct"})
	}
	routeGuards := len(guards)
	rules = append(guards, rules...)
	rules = append(rules, listRules...)
	if blockDefault {
		rules = append(rules, blockAllRule())
	}
	if opts.BlockQUIC {
		final, _ := route["final"].(string)
		rules = withQUICRejects(rules, routeGuards, final, blockDefault)
	}
	if len(rules) > 0 {
		route["rules"] = rules
	}
	var names namesResolver
	if dnsBlock != nil {
		// sing-box ≥1.12 wants route.default_domain_resolver once a DNS system is present — it's how an
		// outbound SERVER's hostname is resolved at dial time. Missing it is a deprecation WARN on 1.12.x
		// but a startup FATAL on 1.13.x ("set ENABLE_DEPRECATED_MISSING_DOMAIN_RESOLVER=true"), i.e. the
		// whole config (not just DNS) fails to load. Point it at a resolver that dials DIRECT (a `local`
		// server, else a detour-less one) so an outbound's own hostname never needs its tunnel already up
		// — no bootstrap cycle. Verified via `sing-box check` on real 1.12.17 AND 1.13.3 binaries.
		if names = tunnelNamesResolver(p, dnsBlock, serveClients); names.tag != "" {
			route["default_domain_resolver"] = map[string]any{"server": names.tag}
		}
	}
	res.Config["route"] = route
	if tun != nil && opts.RouterDNS {
		keepRouterDNS(tun, route, dnsBlock, endpoints, res.RuleSetFiles, opts, blockDefault)
	}
	if dnsBlock != nil {
		res.Config["dns"] = dnsBlock
	}

	// `warn`, not `info`: on a router sing-box stdout is piped into the system log
	// (logread); info-level logs every connection and bloats it (a known incident
	// on the Keenetic). Warnings/errors still reach the diagnostics knowledgebase.
	res.Config["log"] = map[string]any{"level": "warn", "timestamp": true}

	exp := map[string]any{}
	if opts.ClashAddr != "" {
		exp["clash_api"] = map[string]any{"external_controller": opts.ClashAddr, "secret": opts.ClashSecret}
	}
	// cache_file persists sing-box state across reboots: remote rule-sets (so 10-40 lists don't
	// re-download every boot, auto-refreshing on their update_interval) AND the chosen member of each
	// selector/urltest group — so a manual exit pick (or the last-good failover choice) survives an
	// Apply/reboot instead of snapping back to the first member. Modern sing-box persists the
	// selection automatically whenever the cache is enabled; the old `store_selected` flag was
	// removed and is REJECTED by 1.12.x ("unknown field"), which would take ALL routing down on
	// apply — so it must NOT be emitted (verified on-device). Enabled when there are rule-sets OR
	// groups.
	// Also enable it when a DNS plane is present so its cache — and especially FakeIP's
	// synthetic-IP↔domain mappings — survive a reboot (a lost fakeip map breaks in-flight domain
	// routing). nil DNS ⇒ dnsBlock nil ⇒ this OR-term is false ⇒ byte-identical to before.
	if len(sets) > 0 || groupsEmitted || dnsBlock != nil {
		cf := map[string]any{"enabled": true}
		if opts.CacheFile != "" {
			cf["path"] = opts.CacheFile
		}
		if dnsBlock != nil {
			// cache_file.enabled alone persists rule-sets + the selected outbound, but NOT the
			// FakeIP synthetic-IP↔domain table — that needs the separate store_fakeip flag (default
			// false). Without it the DNS OR-term above enables the cache for nothing DNS-related: a
			// reboot loses the fakeip map and in-flight domain routing breaks until clients re-resolve.
			// store_fakeip is a valid 1.12.x/1.13.x field (unlike the removed store_selected); it is a
			// harmless no-op when no fakeip server is configured (an empty table is persisted).
			cf["store_fakeip"] = true
		}
		exp["cache_file"] = cf
	}
	if len(exp) > 0 {
		res.Config["experimental"] = exp
	}
	lookup := refuseRouterItself(res.Config, routeGuards, res.Plugins, blockDefault)
	if modernCore(opts.CoreVersion) {
		applyModernCoreSchema(res.Config)
	}
	FitTUNToCore(res.Config, opts.CoreVersion)
	// Last, so the operator's word is final: even a TUN `stack` the fit above removed comes back if the
	// override's own `inbounds` carry one. Its prepended route rules go after the guards above.
	if err := ApplyCoreOverride(res.Config, opts.CoreOverride, routeGuards); err != nil {
		return nil, err
	}
	names.settle(res.Config)
	settleRouterItself(res.Config, lookup)
	wgNamesFromFile(res.Config, opts)
	return res, nil
}

// listScopeIPs returns the IP/CIDR members of a routing list's scope groups — the only device-scope
// dimension sing-box can match (MAC/iface are kernel-only). Empty for an unscoped list or a MAC-only
// scope. Blank entries are dropped by the caller's addIf.
func listScopeIPs(p *model.Profile, rl *model.RoutingList) []string {
	if len(rl.ScopeGroups) == 0 {
		return nil
	}
	byID := make(map[string][]model.DeviceMember, len(p.DeviceGroups))
	for i := range p.DeviceGroups {
		byID[p.DeviceGroups[i].ID] = p.DeviceGroups[i].Members
	}
	var ips []string
	for _, gid := range rl.ScopeGroups {
		for _, m := range byID[gid] {
			if ip := strings.TrimSpace(m.IP); ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	return ips
}

// routingFrom turns the profile's RoutingLists into sing-box route.rule_set
// entries and the route rules that reference them. Reject (block) lists are
// emitted before route lists so a block always wins. A list contributes a remote
// rule-set (its URL, fetched via download_detour) and/or an inline rule-set (its
// manual domains/IPs).
// ruleSetDetour is the profile-wide default download outbound for remote rule-sets ("" = direct).
func routingFrom(p *model.Profile, hybrid bool, ruleSetDetour string) (sets []map[string]any, rules []map[string]any) {
	return routingFromFor(p, hybrid, false, ruleSetDetour)
}

// routingFromFor is routingFrom with the fast DNS plane's list split (kernelRoutedList).
func routingFromFor(p *model.Profile, hybrid, fastDNS bool, ruleSetDetour string) (sets []map[string]any, rules []map[string]any) {
	sets, rules, _ = routingFromDir(p, hybrid, fastDNS, ruleSetDetour, "")
	return sets, rules
}

// remoteRuleSet is the set the core downloads itself for a list's Source.
func remoteRuleSet(rl *model.RoutingList, ruleSetDetour string) map[string]any {
	set := map[string]any{"tag": "rs-" + rl.ID, "type": "remote", "url": rl.Source, "format": ruleSetFormat(rl)}
	// A remote rule-set is fetched over its download_detour. Honor an explicit
	// DownloadVia; otherwise default to direct so the list downloads over the WAN
	// even before any tunnel route exists AND can't be blocked from refreshing by
	// a down proxy that the list itself might route around (a chicken-and-egg
	// fetch-through-the-thing-being-configured trap). This mirrors the geosite/
	// geoip remote sets (geoRuleSets), which also fetch direct + cache via
	// cache_file. Omitting the field would make sing-box fetch via the route's
	// default outbound; defaulting it to direct is the safer, always-reachable
	// choice and keeps the auto-update self-healing.
	// Per-list DownloadVia wins; else the profile-wide default (opts.RuleSetDetour) when set;
	// else direct. On a censored WAN `direct` is what makes every remote rule-set fail (and a
	// failing rule-set aborts the whole core), so RuleSetDetour is the escape hatch.
	switch {
	case rl.DownloadVia != "":
		set["download_detour"] = canonicalOutbound(rl.DownloadVia)
	case ruleSetDetour != "":
		set["download_detour"] = canonicalOutbound(ruleSetDetour)
	default:
		set["download_detour"] = model.OutboundDirect
	}
	set["update_interval"] = refreshInterval(rl.RefreshHours)
	return set
}

// routingFromDir is routingFromFor with the downloaded feeds put in local rule-set files under
// ruleSetDir (Options.RuleSetDir); "" keeps them inline.
func routingFromDir(p *model.Profile, hybrid, fastDNS bool, ruleSetDetour, ruleSetDir string) (sets []map[string]any, rules []map[string]any, files []RuleSetFile) {
	var rejects, routes []map[string]any
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled {
			continue
		}
		// Device scoping on the sing-box plane: only source_ip_cidr is expressible (MAC/iface are
		// kernel-only). An "only" scope that resolves to MAC-only (no IP members) has no sing-box
		// source expression — a dest-only rule would over-match every in-TUN client hitting the dest,
		// so this list contributes nothing to sing-box (the kernel plane scopes it; MAC-in-TUN is a
		// documented limit; fast-mode LAN never reaches sing-box rules anyway). Compute early + skip
		// before building any rule_set so no orphan sets are left. "except" isn't source-negated on
		// the sing-box plane yet (P8), so its rule stays dest-only (routes for all — matches the pbr warn).
		var scopeIPs []string
		if rl.ScopeMode == "only" {
			scopeIPs = listScopeIPs(p, rl)
			if len(scopeIPs) == 0 {
				continue
			}
		}
		// Hybrid: a manual IP list pointed at a kernel egress is kernel-routed by pbr
		// (same CIDRs, same egress) — drop it from sing-box. Only when it is PURELY IPs
		// with no remote Source and no domain entries: pbr can't route a remote rule-set
		// or domains (Phase 2), so a list carrying either STAYS in sing-box (and keeps
		// the kernel outbound it references alive, see hybridReachable). A device-scoped
		// list stays too: its zone is not TUN-excluded (see hybridKernelRoutedList).
		if hybrid && kernelRoutedList(p, rl, fastDNS) {
			continue
		}
		var tags []string
		// A plain-text list source is NOT loadable by sing-box; emitting it would abort the whole core
		// at startup (see singboxConsumableSource). Skip the remote set — any Manual entries below still
		// produce an inline set, and the kernel/ipset plane consumes the text list separately.
		if rl.Source != "" && singboxConsumableSource(rl) {
			set := remoteRuleSet(rl, ruleSetDetour)
			sets = append(sets, set)
			tags = append(tags, "rs-"+rl.ID)
		}
		domains, ips, feedDomains, feedIPs := listCoreEntries(p, rl, hybrid, ruleSetDir != "")
		if len(domains) > 0 || len(ips) > 0 {
			// "rsm-" (not "rs-"+id+"-manual"): a manual tag can never collide with a
			// remote tag "rs-"+id, since "rs-…" and "rsm-…" differ at the 3rd char.
			// The old scheme collided when one list's id was "X-manual" and another's
			// was "X" — duplicate rule_set tags that sing-box rejects.
			tag := "rsm-" + rl.ID
			// domain_suffix and ip_cidr must go in SEPARATE headless rules. Within one
			// sing-box rule different matcher categories are AND-combined, so a single
			// {domain_suffix, ip_cidr} rule matches only a connection whose sniffed domain
			// is in the suffix list AND whose destination IP is in the CIDR list — which
			// essentially never co-occurs, so a manual list mixing domains and IPs would
			// silently route/block nothing. Rules WITHIN a rule_set are OR'd, so emitting
			// one rule per category makes the list match a domain OR an IP as intended.
			rules := []map[string]any{}
			if len(domains) > 0 {
				rules = append(rules, map[string]any{"domain_suffix": domains})
			}
			if len(ips) > 0 {
				rules = append(rules, map[string]any{"ip_cidr": ips})
			}
			sets = append(sets, map[string]any{"tag": tag, "type": "inline", "rules": rules})
			tags = append(tags, tag)
		}
		if len(feedDomains) > 0 || len(feedIPs) > 0 {
			// The downloaded part, in its own local rule-set file: sing-box reloads it when the file
			// changes, so a feed update never touches this config. Tags of one rule_set field are OR'd,
			// so the rule below matches the typed entries or the downloaded ones, as one inline set did.
			file := ruleSetFileFor(rl.ID, ruleSetDir, feedDomains, feedIPs)
			sets = append(sets, map[string]any{"tag": file.Tag, "type": "local", "format": "source", "path": file.Path})
			files = append(files, file)
			tags = append(tags, file.Tag)
		}
		if len(tags) == 0 {
			continue
		}
		rule := map[string]any{"rule_set": tags}
		addIf(rule, "source_ip_cidr", coreAddrs(scopeIPs)) // "only"-scope IP members; nil/empty for unscoped/except → no-op
		if isBlock(rl.Outbound) {
			rule["action"] = "reject"
			rejects = append(rejects, rule)
		} else {
			rule["action"] = "route"
			rule["outbound"] = canonicalOutbound(rl.Outbound)
			// The route action carries sing-box's route-options; fragmenting the ClientHello only means
			// something on a connection made from the router itself, not inside a tunnel.
			if rule["outbound"] == model.OutboundDirect {
				switch rl.TLSFragment {
				case model.TLSFragmentRecord:
					rule["tls_record_fragment"] = true
				case model.TLSFragmentHandshake:
					rule["tls_fragment"] = true
				}
			}
			routes = append(routes, rule)
		}
	}
	return sets, append(rejects, routes...), files
}

// dnsFrom builds the sing-box 1.12.x dns{} block from the profile's DNS plane, returning it plus any
// geosite rule_sets its rules reference (deduped via seen, merged into route.rule_set by Generate so
// DNS and traffic routing share tags). Called only when p.DNS != nil && p.DNS.Enabled.
//
// FAILOVER-AWARE by construction: a server's detour may be a failover GROUP ending in `direct`, so
// DNS rides the tunnel while a VPN tier is up (ISP blind) and falls to direct-DoH (still encrypted)
// when every tier is down — DNS never goes dark. FakeIP is DROPPED when the TUN plane is absent
// (opts.TunEnabled false): a synthetic fakeip answer would blackhole in the kernel-PBR/mixed plane,
// so its server AND every rule that targets it are dropped, degrading to DoH-only. Fields are limited
// to those valid on the deployed sing-box 1.12.17 (this generalizes the orphaned keenetic/dns.go);
// TLS SNI is emitted as tls.server_name for encrypted servers when configured, allowing IP upstreams
// to verify certificates whose SANs contain only names.
func dnsFrom(p *model.Profile, opts Options, seen map[string]bool) (map[string]any, []map[string]any) {
	d := p.DNS
	var extra []map[string]any
	dropped := map[string]bool{} // fakeip servers dropped this build (no TUN plane); their rules drop too
	fakeipUsed := false
	var servers []map[string]any
	for i := range d.Servers {
		s := &d.Servers[i]
		if !s.Enabled {
			// A disabled server is emitted nowhere, so any DNS rule or `final` that targets it would
			// be a dangling reference — `sing-box check` FATALs on it. Record it in `dropped` so the
			// rule guard (below) and the `final` guard drop those references too, like fakeip-no-TUN.
			dropped[s.Tag] = true
			continue
		}
		if s.Type == "fakeip" && !opts.TunEnabled {
			dropped[s.Tag] = true
			continue
		}
		if model.IsVPNDNSType(s.Type) && !VPNDNSCarried(opts.CoreVersion) {
			// A known core before 1.14 has no such type and refuses the whole config over it ("unknown
			// transport type"), so the server and its rules are left out like a fakeip server without
			// TUN. A guard only: the connection it needs is refused on those cores first.
			dropped[s.Tag] = true
			continue
		}
		sv := map[string]any{"tag": s.Tag, "type": s.Type}
		switch s.Type {
		case "local":
			// device resolver (127.0.0.1 https-dns-proxy behind the existing :53 hijack); no address
		case "openvpn", "openconnect":
			// The connection's pushed resolvers, asked through its tunnel. No server, port or detour:
			// sing-box's options for these types are the endpoint and the two switches, and an unknown
			// field is a decode error.
			sv["endpoint"] = strings.TrimSpace(s.Endpoint)
			if s.AcceptDefaultResolvers {
				sv["accept_default_resolvers"] = true
			}
			if s.AcceptSearchDomain {
				sv["accept_search_domain"] = true
			}
		case "fakeip":
			fakeipUsed = true
			if r := strings.TrimSpace(s.Inet4Range); r != "" {
				sv["inet4_range"] = r
			}
			if r := strings.TrimSpace(s.Inet6Range); r != "" {
				sv["inet6_range"] = r
			}
		default: // network resolver: https/tls/quic/h3/udp/tcp
			sv["server"] = model.DNSServerAddr(s.Server)
			if s.ServerPort > 0 {
				sv["server_port"] = s.ServerPort
			}
			// DoH path applies to BOTH https and h3 (DoH3 is DoH over HTTP/3 — same HTTP path,
			// default /dns-query). Emitting it only for https silently dropped a configured h3
			// path, so sing-box queried the default path over HTTP/3 and a provider serving DoH at
			// a custom path returned 404 for every lookup.
			if (s.Type == "https" || s.Type == "h3") && strings.TrimSpace(s.Path) != "" {
				sv["path"] = corePath(s.Path)
			}
			if (s.Type == "https" || s.Type == "tls" || s.Type == "quic" || s.Type == "h3") && strings.TrimSpace(s.SNI) != "" {
				sv["tls"] = map[string]any{"server_name": model.DNSServerAddr(s.SNI)}
			}
			if detour := canonicalOutbound(strings.TrimSpace(s.Detour)); detour != "" && detour != model.OutboundDirect {
				// An empty detour already means the direct dial path. Emitting the builtin
				// `direct` outbound explicitly looks equivalent and passes `sing-box check`
				// on 1.12.17, but `sing-box run` aborts at startup with:
				//   detour to an empty direct outbound makes no sense
				// That failure was reached on the reference OpenWrt router after Review and left the Apply
				// transaction requiring reboot recovery. Preserve endpoint/group detours,
				// but encode direct using the schema's native omission.
				sv["detour"] = detour
			}
			if strings.TrimSpace(s.DomainResolver) != "" {
				sv["domain_resolver"] = s.DomainResolver // bootstrap for a hostname upstream (no cleartext A-lookup)
			}
		}
		servers = append(servers, sv)
	}

	addGeoSet := func(tag, url string) {
		if !seen[tag] {
			seen[tag] = true
			extra = append(extra, map[string]any{
				"tag": tag, "type": "remote", "format": "binary",
				"url": url, "download_detour": model.OutboundDirect, "update_interval": "1d",
			})
		}
	}
	var rules []map[string]any
	for i := range d.Rules {
		r := &d.Rules[i]
		if r.Disabled {
			continue
		}
		if r.Server != "reject" && dropped[r.Server] {
			continue // targets a dropped fakeip server → drop with it
		}
		m := map[string]any{}
		var listTags, geoTags []string
		for _, listID := range r.RuleSets {
			listTags = append(listTags, dnsListTagsFor(p, listID, opts.Hybrid, opts.FastDNS, opts.RuleSetDir)...)
		}
		if own := listDNSRule(d, r.ID); own != nil {
			listTags = opts.heldNames(p, own.ListID, listTags)
		}
		if len(r.RuleSets) > 0 && len(listTags) == 0 {
			// Every list the rule names emits no names here (switched off, kernel-routed in hybrid, gone, only
			// prefixes).
			// Its other matchers would then stand alone and widen it: {lists, query_type: A} became
			// "every A query" to that server. A rule whose list matcher can never match is dropped.
			continue
		}
		for _, g := range r.GeoSite {
			if g = geoName(g); g != "" {
				tag := "geosite-" + g
				addGeoSet(tag, geositeSRSBase+g+".srs")
				geoTags = append(geoTags, tag)
			}
		}
		addIf(m, "domain_suffix", dnsNames(r.DomainSuffix))
		addIf(m, "domain", dnsNames(r.Domain))
		if q := coreQueryTypes(r.QueryType); len(q) > 0 {
			m["query_type"] = q
		}
		// RuleSets (routing lists) and GeoSite are distinct DNSRule fields and must AND
		// (per the model doc: entries within a field OR, different fields AND). But two
		// tags in ONE rule_set field are OR'd, so merging list tags and geosite tags into
		// a single rule_set silently over-matches (a query in the list but not the geosite
		// still hits the rule). When BOTH are present, wrap them in a logical AND rule —
		// mirroring routeFrom's geosite+geoip handling — so list-membership AND
		// geosite-membership are both required.
		switch {
		case len(listTags) > 0 && len(geoTags) > 0:
			sub := []map[string]any{}
			if len(m) > 0 {
				sub = append(sub, m) // the domain/query_type matchers join the AND set
			}
			sub = append(sub, map[string]any{"rule_set": listTags}, map[string]any{"rule_set": geoTags})
			m = map[string]any{"type": "logical", "mode": "and", "rules": sub}
		case len(listTags) > 0:
			m["rule_set"] = listTags
		case len(geoTags) > 0:
			m["rule_set"] = geoTags
		}
		if own := listDNSRule(d, r.ID); own != nil && slices.Contains(listTags, "rs-"+own.ListID) {
			// A downloaded list may hold addresses too, and a rule of addresses alone in it would make this one
			// take every name at home, or ask every name here and then weigh the answer (DNSRemoteLists). Read
			// as the asker's, addresses do neither; what makes the rule go by the set's names alone was measured
			// on 1.12.17, 1.13.13, 1.13.21 (a name of its own beside the set) and 1.14.3. An asker of its own goes
			// with it everywhere: from some 1.13 on, a rule with names AND addresses asks for one as well, and
			// without it such a list's names went to the default resolver. A set 1.12 cannot read is not here
			// (NamesNeeded).
			m["rule_set_ip_cidr_match_source"] = true
			m["source_ip_cidr"] = []string{"0.0.0.0/0", "::/0"}
			if !VPNDNSCarried(opts.CoreVersion) {
				m["domain"] = []string{listDNSNoName}
			}
		}
		if len(m) == 0 {
			continue // every matcher degraded away (e.g. all rule_sets dropped) — never emit a catch-all
		}
		if r.Server == "reject" {
			m["action"] = "reject"
		} else {
			m["server"] = r.Server
		}
		rules = append(rules, m)
	}

	block := map[string]any{}
	if len(servers) > 0 {
		block["servers"] = servers
	}
	if len(rules) > 0 {
		block["rules"] = rules
	}
	if d.Final != "" && !dropped[d.Final] {
		block["final"] = d.Final
	}
	// With no final, sing-box makes the first server it creates the default for every unmatched name
	// (1.14.4 dns/transport_manager.go). A VPN's pushed resolvers answer NXDOMAIN to all of those, and
	// to everything while the VPN is down, so one left first is never handed that role: the first
	// server that is not one becomes the final. Validation refuses the profiles that get here; this keeps
	// the core from inheriting the mistake if one does. Nothing changes when no VPN server leads.
	if _, set := block["final"]; !set && len(servers) > 0 && model.IsVPNDNSType(fmt.Sprint(servers[0]["type"])) {
		for _, s := range servers {
			if !model.IsVPNDNSType(fmt.Sprint(s["type"])) {
				block["final"] = s["tag"]
				break
			}
		}
	}
	if fakeipUsed {
		fakeIPDefault(block, servers)
	}
	if d.Strategy != "" {
		block["strategy"] = d.Strategy
	}
	if d.IndependentCache || fakeipUsed {
		block["independent_cache"] = true // FakeIP mappings must not share a cache namespace
	}
	if d.DisableCache {
		block["disable_cache"] = true
	}
	if cs := strings.TrimSpace(d.ClientSubnet); cs != "" {
		block["client_subnet"] = cs // trim so a trailing-space value can't reach sing-box (validated trimmed)
	}
	return block, extra
}

// dnsDefaultResolverTag picks the dns server tag for route.default_domain_resolver (required since
// sing-box 1.12, FATAL-if-missing on 1.13 once a dns plane exists). It prefers a resolver that dials
// DIRECT so an outbound server's hostname resolves without needing that tunnel already up (no bootstrap
// cycle): a `local` server first, then any detour-less network server, then the plane's `final`, then
// the first real server. fakeip servers are skipped (they synthesize, they don't resolve). "" when the
// plane emitted no usable server (then no field is added).
func dnsDefaultResolverTag(block map[string]any) string {
	servers, _ := block["servers"].([]map[string]any)
	if len(servers) == 0 {
		return ""
	}
	tagOf := func(m map[string]any) string { t, _ := m["tag"].(string); return t }
	typeOf := func(m map[string]any) string { t, _ := m["type"].(string); return t }
	// resolves: a server that answers an arbitrary hostname. Not fakeip (it synthesizes), and not a
	// VPN's pushed resolvers: they answer only the VPN's names and only while it is up, and they have
	// no detour key, so step 2 would otherwise take them for a direct resolver - and then an OpenVPN or
	// OpenConnect server's own hostname would be resolved through the tunnel it is needed to build.
	resolves := func(m map[string]any) bool { return typeOf(m) != "fakeip" && !model.IsVPNDNSType(typeOf(m)) }
	// 1: a local (device) resolver — direct, always reachable.
	for _, s := range servers {
		if typeOf(s) == "local" && tagOf(s) != "" {
			return tagOf(s)
		}
	}
	// 2: a detour-less network resolver (dials direct).
	for _, s := range servers {
		if _, hasDetour := s["detour"]; !hasDetour && resolves(s) && tagOf(s) != "" {
			return tagOf(s)
		}
	}
	// 3: the configured final — but only when it names a REAL (non-fakeip) server. A fakeip final
	// synthesizes addresses; picking it as default_domain_resolver can't resolve a bootstrap
	// hostname (the very thing this tag is for), so fall through to a real server instead.
	if f, _ := block["final"].(string); f != "" {
		for _, s := range servers {
			if tagOf(s) == f && resolves(s) {
				return f
			}
		}
	}
	// 4: first real (non-fakeip) server, else the first that is not a VPN's pushed resolvers (a fakeip
	// one, as before), else none: an outbound's hostname must never wait on a tunnel being up.
	for _, s := range servers {
		if resolves(s) && tagOf(s) != "" {
			return tagOf(s)
		}
	}
	for _, s := range servers {
		if !model.IsVPNDNSType(typeOf(s)) {
			return tagOf(s)
		}
	}
	return ""
}

// dnsListTags returns the route.rule_set tags holding an ENABLED RoutingList's names — "rs-<id>" for a
// remote source, "rsm-<id>" for manual entries — the SAME tags routingFrom emits, so a DNS rule
// referencing a list resolves via that list's already-emitted set, or, where that set holds prefixes
// too, those dnsNameSets emits. A disabled/absent list yields
// nothing (the reference silently drops), never a dangling tag that would fail `sing-box check`.
func dnsListTags(p *model.Profile, listID string, hybrid bool) []string {
	return dnsListTagsFor(p, listID, hybrid, false, "")
}

// dnsListTagsFor is dnsListTags with the fast DNS plane's list split (kernelRoutedList) and the
// downloaded feeds' own "rsf-<id>" set when they live in a file (Options.RuleSetDir).
func dnsListTagsFor(p *model.Profile, listID string, hybrid, fastDNS bool, ruleSetDir string) []string {
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if rl.ID != listID || !rl.Enabled {
			continue
		}
		// Mirror routingFrom's "only"-scope skip: an "only" scope resolving to MAC-only members (no IP
		// members) has no sing-box source expression, so routingFrom emits NO rule_set for the list. A
		// DNS rule referencing it must not emit the tag either, or it dangles (sing-box check FATAL).
		if rl.ScopeMode == "only" && len(listScopeIPs(p, rl)) == 0 {
			return nil
		}
		var tags []string
		// Mirror routingFrom: a plain-text Source emits no remote set there, so naming it here left the
		// DNS rule pointing at a rule_set that does not exist and `sing-box check` refused the config.
		if hybrid && fastDNS && kernelRoutedList(p, rl, true) {
			// The list routes nothing here (routingFromFor), but the core still answers the home's questions:
			// left out, "ask this list's names at the office's resolver" was dropped without a word. Its names
			// are emitted for the DNS rule alone (dnsNameSets, kernelListSets).
			if rl.Source != "" && singboxConsumableSource(rl) {
				tags = append(tags, "rs-"+rl.ID)
			}
			dom, _, feedDom, _ := listCoreEntries(p, rl, hybrid, ruleSetDir != "")
			if len(dom) > 0 {
				tags = append(tags, dnsNamesTag(rl.ID))
			}
			if len(feedDom) > 0 {
				tags = append(tags, ruleSetFileTag(dnsNamesFileID(rl.ID)))
			}
			return tags
		}
		if rl.Source != "" && singboxConsumableSource(rl) {
			tags = append(tags, "rs-"+rl.ID)
		}
		// Mirror routingFrom's hybrid skip: a PURE-IP manual list at a kernel egress is
		// kernel-routed by pbr and emits NO rsm-<id> set into sing-box, so a DNS rule
		// referencing it must not emit the tag either — that would be a dangling rule_set
		// (sing-box check FATAL). Only when it is purely IPs with no remote Source.
		if !hybrid || !hybridKernelRoutedList(p, rl) {
			// The same split routingFromDir makes, so each tag named here is a set emitted there.
			dom, ips, feedDom, feedIPs := listCoreEntries(p, rl, hybrid, ruleSetDir != "")
			// Names only (dnsnames.go).
			if len(dom) > 0 && len(ips) > 0 {
				tags = append(tags, dnsNamesTag(rl.ID))
			} else if len(dom) > 0 {
				tags = append(tags, "rsm-"+rl.ID)
			}
			if len(feedDom) > 0 && len(feedIPs) > 0 {
				tags = append(tags, ruleSetFileTag(dnsNamesFileID(rl.ID)))
			} else if len(feedDom) > 0 {
				tags = append(tags, ruleSetFileTag(rl.ID))
			}
		}
		return tags
	}
	return nil
}

// ruleSetFormat picks the rule-set format: explicit Format, else inferred from
// the URL (.json -> source, else binary .srs). The ?query / #fragment is stripped
// before the extension check — a token/versioned URL like "list.json?token=X" is
// still a JSON source, but a naive HasSuffix(".json") would miss it and mis-tag it
// binary, so sing-box would fail to parse the downloaded list at runtime.
func ruleSetFormat(rl *model.RoutingList) string {
	if rl.Format == "binary" || rl.Format == "source" {
		return rl.Format
	}
	// model.RuleSetURLKind is the one reading of a URL's extension (any case, ?query and #fragment
	// left out), shared with validation, the store and the panel: a second, case-sensitive reading
	// here called "list.JSON" binary.
	if model.RuleSetURLKind(rl.Source) == "source" {
		return "source"
	}
	return "binary"
}

// singboxConsumableSource reports whether a routing list's Source URL is a file sing-box can actually
// load as a remote rule_set: a compiled `.srs` (binary) or a rule-set `.json` (source).
//
// It exists because MANY community lists are PLAIN TEXT (one domain per line: v2fly
// domain-list-community entries, itdoginfo `.lst` files). Those are perfectly good inputs for the
// ipset/kernel plane, but sing-box cannot parse them — it reads the first ASCII bytes as a binary
// version and aborts with "unknown version: NN". Since ANY failing rule-set kills the WHOLE core at
// startup, emitting one silently prevents sing-box from ever running. So a non-consumable source is
// skipped for the sing-box plane instead of bricking it (an explicit Format on the list still wins,
// for a user who knows better).
func singboxConsumableSource(rl *model.RoutingList) bool {
	return rl.CoreReadsSource()
}

// SingboxConsumableSource is singboxConsumableSource for the apply plan: a list whose Source this
// reports false never reaches the core as a remote rule_set.
func SingboxConsumableSource(rl *model.RoutingList) bool { return singboxConsumableSource(rl) }

func refreshInterval(hours int) string {
	if hours <= 0 {
		return "1d"
	}
	return strconv.Itoa(min(hours, 365*24)) + "h" // the core refuses its config over a number too large for it
}

// listEntries is what a routing list matches on the sing-box plane: its typed entries plus the
// last-good fetch of its feeds, the same union pbr.Compile routes. Reading Manual alone left a list
// fed by a CIDRSource or DomainSource with no rule here at all, so on OpenWrt every domain-feed preset
// and every IP feed sent to a proxy (or routed in tun mode) applied cleanly and matched nothing.
// Every caller that decides a list's presence here goes through this, or the hybrid split,
// the DNS tags and the native-only verdict would disagree about which sets exist.
func listEntries(rl *model.RoutingList) (domains, ips []string) {
	entries := rl.Manual
	if len(rl.CIDRCache) > 0 || len(rl.DomainCache) > 0 {
		entries = make([]string, 0, len(rl.Manual)+len(rl.CIDRCache)+len(rl.DomainCache))
		entries = append(append(append(entries, rl.Manual...), rl.CIDRCache...), rl.DomainCache...)
	}
	return splitDomainsIPs(entries)
}

// listCoreEntries is what a list puts in the core: the entries of its inline "rsm-<id>" set and, when
// separateFeed (Options.RuleSetDir), the downloaded entries of its "rsf-<id>" file, which are then not
// in the inline set. Without separateFeed everything is inline, as listEntries reads it.
//
// In hybrid and fast mode a list at a kernel egress with a fetched IP feed stays in the core for its
// names, but pbr routes the IP feed and the TUN excludes those prefixes, so no packet to them reaches
// this set: a refilter-sized feed would only cost the core memory and check time. Typed IPs stay, as
// before the feed joined. Scoped lists keep everything: their zones are not excluded from the TUN.
func listCoreEntries(p *model.Profile, rl *model.RoutingList, hybrid, separateFeed bool) (domains, ips, feedDomains, feedIPs []string) {
	cidrFeed := rl.CIDRCache
	if hybrid && kernelEgress(p, rl.Outbound) && rl.Source == "" && len(rl.CIDRCache) > 0 &&
		(rl.ScopeMode == "" || rl.ScopeMode == "all") {
		cidrFeed = nil
	}
	feed := make([]string, 0, len(cidrFeed)+len(rl.DomainCache))
	feed = append(append(feed, cidrFeed...), rl.DomainCache...)
	if separateFeed {
		domains, ips = splitDomainsIPs(rl.Manual)
		feedDomains, feedIPs = splitDomainsIPs(feed)
		return domains, ips, feedDomains, feedIPs
	}
	if len(feed) == 0 {
		domains, ips = splitDomainsIPs(rl.Manual)
		return domains, ips, nil, nil
	}
	domains, ips = splitDomainsIPs(append(append(make([]string, 0, len(rl.Manual)+len(feed)), rl.Manual...), feed...))
	return domains, ips, nil, nil
}

// ruleSetFileTag is the tag of a list's downloaded-feed rule-set ("rsf-", distinct at the third
// character from "rs-" and "rsm-", like those two from each other).
func ruleSetFileTag(id string) string { return "rsf-" + id }

// ruleSetFileFor renders a list's downloaded entries as a source-format rule-set file in dir. Names and
// prefixes go in separate headless rules (OR'd within a set), as in the inline set.
func ruleSetFileFor(id, dir string, domains, ips []string) RuleSetFile {
	rules := []map[string]any{}
	if len(domains) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": domains})
	}
	if len(ips) > 0 {
		rules = append(rules, map[string]any{"ip_cidr": ips})
	}
	content, _ := json.Marshal(struct {
		Version int              `json:"version"`
		Rules   []map[string]any `json:"rules"`
	}{ruleSetSourceVersion, rules}) // strings only: Marshal cannot fail
	tag := ruleSetFileTag(id)
	return RuleSetFile{Tag: tag, Path: path.Join(dir, ruleSetFileName(id)), Content: content}
}

// ruleSetFileName is the file a list's feed rule-set is written to: its tag, with anything that is not
// a plain file-name character replaced and a short hash of the id added, so two ids never share a file
// and no id reaches outside the directory.
func ruleSetFileName(id string) string {
	safe := true
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			safe = false
			break
		}
	}
	if safe && id != "" {
		return ruleSetFileTag(id) + ".json"
	}
	var b strings.Builder
	for _, r := range id {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	sum := sha256.Sum256([]byte(id))
	return "rsf-" + b.String() + "-" + hex.EncodeToString(sum[:4]) + ".json"
}

// CoreInlineEntries counts the names and prefixes the core's inline list sets hold for this profile,
// exactly as routingFrom emits them: the measure of what fetched feeds add to the core's memory, its
// check time and the config's size on flash.
func CoreInlineEntries(p *model.Profile, hybrid bool) int {
	sets, _ := routingFrom(p, hybrid, "")
	n := 0
	for _, s := range sets {
		rules, _ := s["rules"].([]map[string]any)
		for _, r := range rules {
			for _, key := range []string{"domain_suffix", "ip_cidr"} {
				v, _ := r[key].([]string)
				n += len(v)
			}
		}
	}
	return n
}

// splitDomainsIPs partitions manual entries into domain_suffix vs ip_cidr,
// skipping blanks/comments and normalising a bare IP to a /32 or /128 CIDR. A name covers its
// subdomains with or without a dot in front, as in the kernel plane (pbr normalizeDomains): to the core
// ".example.com" is the subdomains alone, and the site itself went past the list.
func splitDomainsIPs(entries []string) (domains, ips []string) {
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || strings.HasPrefix(e, "#") {
			continue
		}
		if strings.Contains(e, "/") {
			if _, err := netip.ParsePrefix(e); err == nil { // net.ParseCIDR takes "/08", the core does not
				ips = append(ips, e)
			}
			// A "/" that is not a prefix ("10.0.0.0/99", a pasted URL) is not a name either: no name
			// holds one. Emitted, it would be a domain suffix nothing matches; it is left out, as the kernel plane leaves it out (pbr normalizeDomains). New ones are
			// refused where they are typed (model.MalformedManualPrefix).
			continue
		}
		if ip := net.ParseIP(e); ip != nil {
			if v4 := ip.To4(); v4 != nil { // "::ffff:192.0.2.1" is one too
				ips = append(ips, v4.String()+"/32")
			} else {
				ips = append(ips, e+"/128")
			}
			continue
		}
		// "*." is a list's of before it was read where it is typed (model.TypedEntries), or a feed's.
		if e = util.DNSName(strings.TrimPrefix(strings.TrimPrefix(e, "*."), ".")); e != "" { // "" would match every name
			domains = append(domains, e)
		}
	}
	return domains, ips
}

// endpointBypass returns /32|/128 CIDRs for every enabled endpoint's own server
// address (and an external endpoint's declared "endpoint_ip" param). Routing a
// tunnel's own endpoint THROUGH a tunnel recurses — a geoip/ip rule can match the
// endpoint, which lives at that IP — so these are routed straight to direct, ahead
// of all other rules. Only IP literals contribute (a hostname resolves at runtime).
func endpointBypass(p *model.Profile) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil {
			return
		}
		c := ip.String() + "/32"
		if ip.To4() == nil {
			c = ip.String() + "/128"
		}
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if !e.Enabled {
			continue
		}
		for _, s := range e.ServerAddresses() { // none for a Realm connection: a stale Server is not where it goes
			add(s)
		}
		if eip, ok := e.Params["endpoint_ip"].(string); ok {
			add(eip)
		}
	}
	return out
}

// coreMeasures reports a "fastest" group the core has to choose for: its members' delays, as the daemon
// has them, cannot be compared. A tunnel of the router is pinged, a proxy fetches a page through its
// server, so next to a proxy a tunnel would win at two or three times the real distance; and "direct"
// has no delay at all. Asked by the core, all of them fetch the same page.
func coreMeasures(p *model.Profile, g *model.Group) bool {
	if g.Type != model.GroupURLTest || g.Managed {
		return false
	}
	tunnels, proxies, other := false, false, false
	seen := map[string]bool{}
	var walk func(ids []string)
	walk = func(ids []string) {
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			if e := p.EndpointByID(id); e != nil {
				if e.Engine == model.EngineExternal || e.IsWGFamily() {
					tunnels = true
				} else {
					proxies = true
				}
			} else if sub := p.GroupByID(id); sub != nil {
				walk(sub.Members)
			} else {
				other = true
			}
		}
	}
	walk(g.Members)
	return other || tunnels && proxies
}

// urltestOutbound is a group the core measures and moves by itself (coreMeasures).
func urltestOutbound(g *model.Group) map[string]any {
	ob := map[string]any{"type": "urltest", "tag": g.ID, "outbounds": g.Members}
	url, interval, tol := defaultHealthURL, "1m", 50
	ivSec := 60 // effective interval in seconds, for the idle_timeout invariant below
	if g.Test != nil {
		if g.Test.URL != "" {
			url = g.Test.URL
		}
		if iv := g.Test.Interval; iv > 0 {
			// Floor the urltest interval: sub-5s probing re-handshakes the test URL
			// through EVERY member that often — a CPU/socket/log storm on a weak router.
			// A pathological value can arrive via the API, a hand-edited profile, or a
			// subscription, so bound it here (mirrors the WG-MTU clamp). The 60s default
			// and any deliberate >=5s choice are untouched.
			if iv < 5 {
				iv = 5
			}
			ivSec = iv
			interval = fmt.Sprintf("%ds", iv)
		}
		if g.Test.Tolerance > 0 {
			tol = g.Test.Tolerance
		}
	}
	ob["url"], ob["interval"], ob["tolerance"] = url, interval, tol
	// Emit idle_timeout explicitly. sing-box 1.12.x enforces interval <= idle_timeout (default
	// 30m) at LOAD and rejects the WHOLE shared singbox.json if violated — so a single group with
	// a pathological interval > 30m (reachable via a hand-edited profile or a subscription, since
	// the interval is only floored, never capped) would take the entire datapath down.
	idleSec := 1800
	if ivSec > idleSec {
		idleSec = ivSec
	}
	ob["idle_timeout"] = fmt.Sprintf("%ds", idleSec)
	if g.InterruptOnSwitch {
		ob["interrupt_exist_connections"] = true // see groupOutbound
	}
	return ob
}

func groupOutbound(g *model.Group) map[string]any {
	ob := map[string]any{"tag": g.ID, "outbounds": g.Members}
	// A MANAGED group is driven by the WayHop daemon control loop (internal/failover) via
	// clash.Select, so it is emitted as a plain `selector` — sing-box must NOT run its own urltest
	// prober on it, or the two would fight over the selection. The daemon supplies the policy
	// (urltest/fallback/selector semantics) the group's Type still records. Default (unmanaged)
	// groups keep their exact type mapping below.
	if g.Managed {
		// A managed group does NOT emit the static interrupt_exist_connections flag: the daemon
		// control loop interrupts DECISION-AWARE (F11 — hard-cut on an emergency switch off a dead
		// member, drain on a graceful failback), which a static "interrupt on every switch" flag
		// would break by killing connections on a graceful failback too.
		ob["type"] = "selector"
		return ob
	}
	switch g.Type {
	case model.GroupFallback, model.GroupURLTest:
		// Both are selectors the daemon moves (failover.CoreElector, server/coreorder.go). "In order": the
		// first member that works, the next on failure, back to an earlier one after the group's failback
		// time; sing-box has no strict-order outbound. "Fastest": the lowest delay that works. sing-box has
		// a type for that, urltest, but it asks every member itself, every minute and ten at a time, beside
		// the daemon's own checks, and stays on a dead one until a whole round is over: over a minute with
		// a subscription of 75. A group it has to measure stays one (coreMeasures). The members stay in the operator's order and the
		// first is the default, which is what a core with no cached selection starts on before the
		// daemon's first tick; the cache_file below keeps the daemon's choice across a core restart.
		ob["type"] = "selector"
		if len(g.Members) > 0 {
			ob["default"] = g.Members[0]
		}
	default:
		ob["type"] = "selector"
	}
	if g.InterruptOnSwitch {
		// Drop in-flight connections when this group switches members, so a failover (or a manual
		// selector change) actually moves existing connections off the old/dead exit onto the new
		// one rather than leaving them pinned to whatever was selected when they opened. sing-box
		// honors this on both urltest and selector outbounds; default-off elsewhere keeps the
		// long-lived-transfer-survives-a-switch behavior.
		ob["interrupt_exist_connections"] = true
	}
	return ob
}

// sing-box hard-rejects an unknown value for these enum fields ("unsupported
// flow" / "unknown congestion control algorithm" / "unknown obfs type" /
// "unknown uTLS fingerprint"), which fails the whole shared singbox.json and
// takes ALL routing down on apply. So an unknown value is DROPPED (degraded) at
// emission rather than passed through: the one endpoint loses an optional knob
// (falls back to sing-box's default) instead of bricking the router. The sets
// track sing-box 1.12.x; a stale entry (a NEW valid value not yet listed) only
// causes a graceful default, never a brick — the safe direction to err.
var (
	knownFlows     = map[string]bool{"xtls-rprx-vision": true}
	knownSSPlugins = map[string]bool{"obfs-local": true, "v2ray-plugin": true}
	knownTUICCC    = map[string]bool{"cubic": true, "new_reno": true, "bbr": true}
	knownTUICRelay = map[string]bool{"native": true, "quic": true}
	knownHy2Obfs   = map[string]bool{"salamander": true}
	knownVMessSec  = map[string]bool{"auto": true, "none": true, "zero": true, "aes-128-gcm": true, "chacha20-poly1305": true}
	knownPacketEnc = map[string]bool{"xudp": true, "packetaddr": true}
	// Only values sing-box's uTLS actually accepts. NOT Xray's "randomizedalpn" /
	// "randomizednoalpn" — sing-box REJECTS those ("unknown uTLS fingerprint"), and
	// since one bad outbound fails the shared singbox.json, letting them through would
	// brick all routing. They are normalized to "randomized" via utlsFingerAlias first.
	knownUTLSFinger = map[string]bool{
		"chrome": true, "firefox": true, "edge": true, "safari": true, "ios": true,
		"android": true, "360": true, "qq": true, "random": true, "randomized": true,
	}
	// Xray/v2rayN fingerprint names that sing-box doesn't have, mapped to the nearest
	// sing-box equivalent so an imported link keeps its anti-fingerprint intent (a
	// randomized uTLS hello) instead of degrading to Go's default TLS fingerprint.
	utlsFingerAlias = map[string]string{
		"randomizedalpn":   "randomized",
		"randomizednoalpn": "randomized",
	}
)

// safeEnum returns v only if it is an accepted sing-box value, else "" (drop).
func safeEnum(v string, allowed map[string]bool) string {
	if allowed[v] {
		return v
	}
	return ""
}

// normalizeUTLSFinger maps an Xray-only uTLS fingerprint name to its nearest
// sing-box equivalent (others pass through unchanged for safeEnum to validate).
func normalizeUTLSFinger(v string) string {
	if a, ok := utlsFingerAlias[v]; ok {
		return a
	}
	return v
}

// singBoxPortRange converts one hop-port entry to the sing-box server_ports form:
// "start-end" -> "start:end", a bare "443" -> "443", or "" if it isn't a valid
// port / port range (so a malformed mport is dropped, not emitted as a config
// sing-box rejects with "bad port range"). A reversed range ("50000-20000") is
// normalized to ascending so the intended span actually hops, regardless of how
// sing-box treats a descending range.
func singBoxPortRange(r string) string {
	r = strings.TrimSpace(r)
	if r == "" {
		return ""
	}
	parts := strings.SplitN(r, "-", 2)
	nums := make([]int, len(parts))
	for i, p := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return ""
		}
		nums[i] = n
	}
	if len(parts) == 2 {
		lo, hi := nums[0], nums[1]
		if lo > hi {
			lo, hi = hi, lo
		}
		return strconv.Itoa(lo) + ":" + strconv.Itoa(hi)
	}
	// sing-box server_ports entries must be ranges; a single port "443" is rejected
	// ("bad port range") and has to be expressed as the one-port range "443:443".
	p := strings.TrimSpace(parts[0])
	return p + ":" + p
}

// proxyAuth attaches upstream-proxy credentials to a socks/http outbound when the
// endpoint carries them. sing-box authenticates to the upstream proxy with these;
// the UI collects a username/password for socks/http endpoints, so dropping them
// here makes an authenticated proxy reject the connection (auth required).
func proxyAuth(ob map[string]any, e *model.Endpoint) {
	if u := str(e.Params, "username"); u != "" {
		ob["username"] = u
	}
	if pw := str(e.Params, "password"); pw != "" {
		ob["password"] = pw
	}
}

func outboundFor(e *model.Endpoint) (map[string]any, error) {
	ob := map[string]any{"tag": e.ID, "server": e.Server, "server_port": e.Port}
	switch e.Protocol {
	case model.ProtoVLESS:
		ob["type"] = "vless"
		ob["uuid"] = str(e.Params, "uuid")
		// xtls-rprx-vision operates on the raw TLS stream, so it works ONLY with a
		// TLS/reality layer AND no stream transport. sing-box accepts other pairings at
		// check time but then fails EVERY connection at runtime with "vision: not a
		// valid supported TLS connection" — over a transport the conn is a
		// *v2raywebsocket.WebsocketConn, and with no TLS it is a bare *net.TCPConn.
		// Both are plausible misconfigs (a reality flow copy-pasted onto a ws link, or
		// onto a plaintext one), so emit flow only when TLS is on and no transport is
		// set — the endpoint then works as plain vless instead of being silently dead.
		// (Reality/TLS-over-tcp endpoints keep their flow; the live config relies on it.)
		tlsOn := e.TLS != nil && e.TLS.Enabled
		hasTransport := e.Transport != nil && e.Transport.Type != ""
		if f := safeEnum(str(e.Params, "flow"), knownFlows); f != "" && tlsOn && !hasTransport {
			ob["flow"] = f
		}
		// Only emit a KNOWN packet_encoding — sing-box PANICS on an unknown value
		// ("unknown value"), which would take down the whole config; an unknown one
		// is dropped (UDP-over-VLESS falls back to the default).
		if pe := safeEnum(str(e.Params, "packet_encoding"), knownPacketEnc); pe != "" {
			ob["packet_encoding"] = pe
		}
	case model.ProtoVMess:
		ob["type"] = "vmess"
		ob["uuid"] = str(e.Params, "uuid")
		ob["alter_id"] = intp(e.Params, "alter_id")
		// vmess security has a default ("auto"); an UNKNOWN value bricks the whole
		// config ("unsupported security type"), so drop it back to auto rather than
		// pass it through (same optional-enum degrade as flow/cc/obfs/fp).
		if sec := safeEnum(str(e.Params, "security"), knownVMessSec); sec != "" {
			ob["security"] = sec
		} else {
			ob["security"] = "auto"
		}
	case model.ProtoTrojan:
		ob["type"] = "trojan"
		ob["password"] = str(e.Params, "password")
	case model.ProtoSnell:
		if err := snellOutbound(e, ob); err != nil {
			return nil, err
		}
	case model.ProtoSSH:
		if err := sshOutbound(e, ob); err != nil {
			return nil, err
		}
	case model.ProtoAnyTLS:
		// AnyTLS (sing-box 1.12+): a TLS-session-multiplexing anti-traffic-analysis protocol. Like
		// Trojan it is just password + TLS (the tls block comes from tlsCapable below); the optional
		// session-pool knobs (idle_session_*/min_idle_session) keep their sing-box defaults.
		ob["type"] = "anytls"
		ob["password"] = str(e.Params, "password")
	case model.ProtoShadowsocks:
		ob["type"] = "shadowsocks"
		ob["method"] = str(e.Params, "method")
		ob["password"] = str(e.Params, "password")
		if boolp(e.Params, "udp_over_tcp") {
			ob["udp_over_tcp"] = true
		}
		// sing-box implements obfs-local and v2ray-plugin natively. Emit only a KNOWN
		// plugin — an unknown name would make sing-box fail the (shared) config load,
		// so it is dropped (degrades to plain SS) rather than bricking all routing.
		if pl := safeEnum(str(e.Params, "plugin"), knownSSPlugins); pl != "" {
			ob["plugin"] = pl
			if po, err := model.SSPluginOpts(pl, str(e.Params, "plugin_opts")); err == nil && po != "" {
				ob["plugin_opts"] = po
			}
		}
	case model.ProtoHysteria2:
		ob["type"] = "hysteria2"
		ob["password"] = str(e.Params, "password")
		// A realm stands in for the server (model/hysteria2_realm.go), and sing-box refuses it beside
		// server, server_port or server_ports. hysteria2Extras adds the realm on a 1.14+ core; an
		// older core has none, and there this outbound stays without a server: it loads, and each
		// connection through it fails ("invalid address", measured on 1.13.21), so this one exit is
		// down and the rest of the shared config runs.
		realm := e.UsesRealm()
		if realm {
			delete(ob, "server")
			delete(ob, "server_port")
		}
		// Salamander obfs needs a password — sing-box rejects an obfs block without
		// one ("missing obfs password"), which fails the WHOLE config load (every
		// endpoint shares one singbox.json), so a partial/garbled obfs import would
		// take the router's routing down on apply. Emit obfs only when both are set;
		// a lone obfs type degrades to plain hysteria2 (valid) instead of breaking all.
		if o, pw := safeEnum(str(e.Params, "obfs"), knownHy2Obfs), str(e.Params, "obfs_password"); o != "" && pw != "" {
			ob["obfs"] = map[string]any{"type": o, "password": pw}
		}
		// Port hopping: convert the imported hop range ("20000-50000" / a comma list)
		// to sing-box server_ports ("20000:50000"). Skip any malformed range — sing-box
		// rejects a bad one ("bad port range") and would brick the whole config.
		if hp := str(e.Params, "hop_ports"); hp != "" && !realm {
			var ports []string
			for _, r := range strings.Split(hp, ",") {
				if sp := singBoxPortRange(r); sp != "" {
					ports = append(ports, sp)
				}
			}
			if len(ports) > 0 {
				ob["server_ports"] = ports
			}
		}
		// Bandwidth hints (Mbps): imported from Clash up/down (and exported by our clash writer),
		// they let hysteria2's BBR-style congestion control size its window. Emit only when set (>0);
		// they were parsed on import but never reached the generated config.
		if up := intp(e.Params, "up_mbps"); up > 0 {
			ob["up_mbps"] = up
		}
		if down := intp(e.Params, "down_mbps"); down > 0 {
			ob["down_mbps"] = down
		}
	case model.ProtoTUIC:
		ob["type"] = "tuic"
		ob["uuid"] = str(e.Params, "uuid")
		ob["password"] = str(e.Params, "password")
		if cc := safeEnum(str(e.Params, "congestion_control"), knownTUICCC); cc != "" {
			ob["congestion_control"] = cc
		}
		// udp_over_stream (UDP tunneled over a QUIC stream) and udp_relay_mode (native|quic) are
		// MUTUALLY EXCLUSIVE in sing-box — emitting BOTH is a FATAL "udp_over_stream is conflict with
		// udp_relay_mode" at config decode, which bricks the whole shared singbox.json. Emit exactly
		// one: udp_over_stream wins when set; otherwise honor udp_relay_mode, gated through safeEnum so
		// an unknown value (a typo or a hostile ?udp_relay_mode=foo) is dropped (drop-don't-brick).
		if boolp(e.Params, "udp_over_stream") {
			ob["udp_over_stream"] = true
		} else if m := safeEnum(str(e.Params, "udp_relay_mode"), knownTUICRelay); m != "" {
			ob["udp_relay_mode"] = m
		}
		// heartbeat is a duration STRING ("10s") — a bare number or garbage makes
		// sing-box fail config decode, so only emit a value that parses as a
		// duration (a malformed one is dropped rather than bricking the config).
		// ParseDuration also ACCEPTS non-positive durations ("0s", "-5s"), but
		// sing-box rejects "heartbeat must be > 0" at decode, so require >0 too
		// (drop-don't-brick rather than failing the whole apply).
		if hb := str(e.Params, "heartbeat"); hb != "" {
			if d, err := time.ParseDuration(hb); err == nil && d > 0 {
				ob["heartbeat"] = hb
			}
		}
		if boolp(e.Params, "zero_rtt_handshake") {
			ob["zero_rtt_handshake"] = true
		}
	// NOTE: native WireGuard is NOT handled here. It is no longer a sing-box
	// outbound (deprecated 1.11, removed 1.13); Generate routes ProtoWireGuard
	// to endpointFor instead. A WG endpoint never reaches this switch.
	case model.ProtoSOCKS:
		ob["type"] = "socks"
		ob["version"] = "5"
		proxyAuth(ob, e)
	case model.ProtoHTTP:
		ob["type"] = "http"
		proxyAuth(ob, e)
	default:
		return nil, fmt.Errorf("protocol %q not supported by the sing-box generator", e.Protocol)
	}
	// A v2ray-style transport (ws/grpc/http/httpupgrade) is valid ONLY on the
	// VLESS/VMess/Trojan outbounds. sing-box REJECTS a `transport` field on any
	// other protocol (hysteria2/tuic/shadowsocks/socks/http) as a FATAL config
	// decode error ("json: unknown field transport"), and because every endpoint
	// shares one singbox.json that failure takes ALL routing down on the next
	// apply. The importer and UI manual form only attach a transport to those
	// three, but a raw POST /api/endpoints carries an arbitrary endpoint and
	// model.Validate is protocol-agnostic, so a hand-crafted hysteria2+transport
	// would otherwise brick Apply. Drop the stray transport (degrade to a valid
	// plain outbound) rather than brick — same drop-don't-brick discipline as the
	// obfs / hop_ports / heartbeat / reality-key guards above.
	if t := transportJSON(e.Transport); t != nil && transportCapable(e.Protocol) {
		ob["transport"] = t
	}
	// A `tls` block is valid only on the outbounds that actually carry one in
	// sing-box 1.12.x: VLESS/VMess/Trojan (TCP+TLS) and Hysteria2/TUIC/HTTP. A
	// shadowsocks or socks outbound has NO tls container, so emitting one is a
	// FATAL decode error ("json: unknown field tls") that bricks the shared
	// singbox.json on the next apply — the exact twin of the transport guard
	// above. The importer attaches TLS only to the capable protocols and the UI
	// gates the TLS form, but a raw POST /api/endpoints carries an arbitrary
	// endpoint and model.Validate never inspects e.TLS, so a hand-crafted
	// shadowsocks/socks + tls.enabled would otherwise brick Apply. Drop the stray
	// tls (degrade to a valid plain outbound) rather than brick.
	if tl := tlsJSON(e.TLS); tl != nil && tlsCapable(e.Protocol) {
		ob["tls"] = tl
		fitECHToProtocol(e.Protocol, tl, e.TLS)
		// TUIC runs over QUIC, so only the h3 ALPN family is valid. sing-box does
		// NOT override tuic's alpn (unlike hysteria2, which forces h3 internally), so
		// a non-h3 alpn — e.g. a subscription that blanket-applies alpn=h2,http/1.1
		// to every endpoint, or a copy-paste from a TCP link — passes `sing-box
		// check` but fails every connection at runtime ("tls: no application
		// protocol"). Keep only the h3 family; default to ["h3"] when none was given
		// OR none survives (this subsumes the old default-when-absent).
		if e.Protocol == model.ProtoTUIC {
			var kept []string
			if a, ok := tl["alpn"].([]string); ok {
				for _, p := range a {
					if p == "h3" || strings.HasPrefix(p, "h3-") {
						kept = append(kept, p)
					}
				}
			}
			if len(kept) == 0 {
				kept = []string{"h3"}
			}
			tl["alpn"] = kept
		}
		// WebSocket and httpupgrade are HTTP/1.1 upgrade mechanisms; they CANNOT run
		// over an h2-negotiated TLS connection. A link carrying alpn=h2 on a ws/
		// httpupgrade endpoint (subscription generators often blanket-apply the same
		// alpn to every endpoint) passes sing-box check but fails EVERY connection at
		// runtime — the server negotiates h2 and the upgrade never completes. Strip h2
		// so the handshake settles on http/1.1; drop alpn entirely if nothing remains
		// (sing-box then defaults correctly).
		if transportCapable(e.Protocol) && e.Transport != nil && (e.Transport.Type == "ws" || e.Transport.Type == "httpupgrade") {
			if a, ok := tl["alpn"].([]string); ok {
				var kept []string
				for _, p := range a {
					if p != "h2" {
						kept = append(kept, p)
					}
				}
				if len(kept) > 0 {
					tl["alpn"] = kept
				} else {
					delete(tl, "alpn")
				}
			}
		}
		// The mirror of the ws case: grpc and the http/h2 transport REQUIRE an
		// h2-negotiated TLS connection. A non-h2 alpn (e.g. the blanket alpn=http/1.1)
		// makes the server settle on http/1.1 and the gRPC/h2 stream never establishes
		// — passes sing-box check, fails every connection at runtime. Keep only h2;
		// delete alpn if none remains, so sing-box defaults h2 for these transports.
		if transportCapable(e.Protocol) && e.Transport != nil && (e.Transport.Type == "grpc" || e.Transport.Type == "http") {
			if a, ok := tl["alpn"].([]string); ok {
				var kept []string
				for _, p := range a {
					if p == "h2" {
						kept = append(kept, p)
					}
				}
				if len(kept) > 0 {
					tl["alpn"] = kept
				} else {
					delete(tl, "alpn")
				}
			}
		}
		// h3 (HTTP/3) runs ONLY over QUIC (UDP), so it is a valid ALPN only for the
		// QUIC-native protocols (tuic / hysteria2). On any TCP-based TLS endpoint
		// (vless/vmess/trojan over tcp/ws/grpc/http/httpupgrade) an alpn of "h3" is
		// invalid — it reaches here from a blanket subscription alpn or a copy-paste
		// from a tuic/hy2 link — and an ALPN-enforcing server rejects the handshake
		// ("tls: no application protocol") at runtime while `sing-box check` passes.
		// Completes the ALPN<->transport matrix (ws/httpupgrade=http/1.1 c40,
		// grpc/http=h2 c43): strip h3 for non-QUIC protocols; drop alpn if nothing
		// remains (sing-box then negotiates h2/http-1.1). tuic keeps the h3 it
		// defaults/carries above; hysteria2 (QUIC) is left untouched.
		if e.Protocol != model.ProtoTUIC && e.Protocol != model.ProtoHysteria2 {
			if a, ok := tl["alpn"].([]string); ok {
				var kept []string
				for _, p := range a {
					if p != "h3" {
						kept = append(kept, p)
					}
				}
				if len(kept) > 0 {
					tl["alpn"] = kept
				} else {
					delete(tl, "alpn")
				}
			}
		}
	}
	// sing-mux (model.Multiplex), after tls like the outbound fields it sits beside. multiplexJSON
	// never emits what the core refuses at load: on another outbound the field itself is unknown, so
	// it would fail the whole shared config as a stray tls or transport would.
	if mx := multiplexJSON(e); mx != nil {
		ob["multiplex"] = mx
	}
	return ob, nil
}

// knownMuxProtocols are the multiplex protocols sing-box accepts (model.MuxProtocols); "" is h2mux.
var knownMuxProtocols = model.MuxProtocols

// multiplexCapable reports whether a protocol's sing-box outbound takes a `multiplex` block: VLESS,
// VMess, Trojan and Shadowsocks. Every other one fails `sing-box check` with `json: unknown field
// "multiplex"` (measured on 1.12.17 to 1.15.0-alpha.13), next to transportCapable and tlsCapable.
func multiplexCapable(p model.Protocol) bool { return model.MultiplexCapable(p) }

// multiplexJSON renders an endpoint's multiplex block, or nil when there is none to emit. Stored data
// can carry what the save refuses (model.muxProblem), so each refusal degrades here instead of failing
// the config: a protocol that cannot carry it or an unknown mux protocol (most likely an Xray server's
// mux.cool: h2mux in its place would only fail every connection) drops the block; out-of-range Brutal
// rates drop Brutal and keep the rest; Shadowsocks with UDP over TCP, where sing-box never builds the
// client, emits nothing. Of the pool it emits what sing-mux acts on: max_connections with min_streams,
// else max_streams, and none with Brutal, which holds one connection.
func multiplexJSON(e *model.Endpoint) map[string]any {
	m := e.Multiplex
	if m == nil || !m.Enabled || !multiplexCapable(e.Protocol) || model.MuxUoTIgnored(e) {
		return nil
	}
	if m.Protocol != "" && safeEnum(m.Protocol, knownMuxProtocols) == "" {
		return nil
	}
	out := map[string]any{"enabled": true}
	if m.Protocol != "" {
		out["protocol"] = m.Protocol
	}
	if b := m.Brutal; b != nil && b.Enabled && model.BrutalRateOK(b.UpMbps) && model.BrutalRateOK(b.DownMbps) {
		out["brutal"] = map[string]any{"enabled": true, "up_mbps": b.UpMbps, "down_mbps": b.DownMbps}
	} else if m.MaxConnections > 0 {
		out["max_connections"] = m.MaxConnections
		if m.MinStreams > 0 {
			out["min_streams"] = m.MinStreams
		}
	} else if m.MaxStreams > 0 {
		out["max_streams"] = m.MaxStreams
	}
	if m.Padding {
		out["padding"] = true
	}
	return out
}

// validWGKey reports whether s is a valid WireGuard base64 key (32 bytes,
// padded or raw). WireGuard keys are 32-byte values; standard base64 encodes
// them as 44 chars with one trailing '=' pad, raw (no-pad) base64 gives 43
// chars. Both encodings are accepted so a link-imported key (often padded) and
// a .conf key (often raw) are treated identically. An empty string or a string
// that does not decode to exactly 32 bytes returns false so callers can apply
// drop-don't-brick rather than passing garbage to sing-box.
func validWGKey(s string) bool {
	if s == "" {
		return false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return len(b) == 32
		}
	}
	return false
}

// ValidWGKey is validWGKey for the write handlers, so a key the generator would refuse is refused
// where it is typed.
func ValidWGKey(s string) bool { return validWGKey(s) }

// normalizeWGKey re-encodes a WireGuard key (any base64 variant validWGKey accepts)
// as standard base64 WITH padding — the only form sing-box's WireGuard key decoder
// accepts (it rejects url-safe `-`/`_` AND unpadded keys: "decode private/public key:
// illegal base64 data"). validWGKey deliberately accepts std/raw/url so a link-imported
// (padded) and a .conf (sometimes raw/url-safe) key both validate, but emitting either
// non-std form verbatim fatally fails the whole shared config on apply — so canonicalize
// here. A string that does not decode to 32 bytes (e.g. an unvalidated optional
// pre_shared_key) is returned unchanged.
func normalizeWGKey(s string) string {
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return base64.StdEncoding.EncodeToString(b)
		}
	}
	return s
}

// endpointFor renders a native WireGuard endpoint in sing-box's top-level
// `endpoints` schema (1.11+), the replacement for the removed `wireguard`
// outbound. The endpoint carries the interface address + private key; the single
// peer carries the server/port (peer address/port), public key, optional PSK and
// reserved bytes, and a full-tunnel allowed_ips so it routes everything sent to
// it — matching the old outbound, which had no allowed_ips and routed all traffic.
// The tag equals the endpoint id, so existing route rules/groups that reference
// it by tag keep working unchanged. AmneziaWG (EngineAmneziaWG) does NOT come
// here — it is a chained-SOCKS plugin, handled in Generate's external-engine path.
//
// Returns an error if the private key or the peer public key is not valid
// WireGuard base64 (32-byte key) — sing-box fatals on "decode private key" for
// an invalid key, which would block the whole config. Generate propagates this
// error, so handleApply aborts the apply (HTTP error, the offending endpoint
// named) with the live config left untouched by the apply-gate; the user corrects
// that endpoint. NB: this is fail-fast at the endpoint level, not endpoint-level
// drop-don't-brick — a bad peer WITHIN a multi-[Peer] config IS dropped (wgPeers),
// but one bad endpoint fails the apply rather than silently vanishing from it.
func endpointFor(e *model.Endpoint) (map[string]any, error) {
	privKey := str(e.Params, "private_key")
	if !validWGKey(privKey) {
		return nil, fmt.Errorf("wireguard endpoint %q: private_key is not valid 32-byte base64 (%q)", e.ID, privKey)
	}
	peerPubKey := str(e.Params, "peer_public_key")
	if !validWGKey(peerPubKey) {
		return nil, fmt.Errorf("wireguard endpoint %q: peer_public_key is not valid 32-byte base64 (%q)", e.ID, peerPubKey)
	}
	peer := map[string]any{
		"address":     e.Server,
		"port":        e.Port,
		"public_key":  normalizeWGKey(peerPubKey),
		"allowed_ips": []string{"0.0.0.0/0", "::/0"},
	}
	if psk := str(e.Params, "pre_shared_key"); psk != "" {
		peer["pre_shared_key"] = normalizeWGKey(psk)
	}
	// `reserved` (the 3 WARP reserved bytes) is a documented param; pass it
	// through so a WARP-style peer isn't silently stripped of it. sing-box
	// accepts a 3-element number array (now on the peer, not the outbound).
	if r, ok := e.Params["reserved"]; ok {
		peer["reserved"] = r
	}
	// Keep the NAT mapping alive on an idle tunnel (seconds). Without it sing-box
	// never sends keepalives and a peer behind NAT goes silent after the mapping
	// expires — emit it when the imported config/link carried one. The typed
	// per-tunnel control Endpoint.PersistentKeepalive (the Tunnels-page knob) wins
	// when set (>0); a legacy import that only populated Params["persistent_keepalive"]
	// still works as the fallback, so existing profiles are byte-identical.
	if ka := e.PersistentKeepalive; ka > 0 {
		peer["persistent_keepalive_interval"] = ka
	} else if ka := intp(e.Params, "persistent_keepalive"); ka > 0 {
		peer["persistent_keepalive_interval"] = ka
	}
	// A multi-[Peer] .conf (wg-quick mesh) is parsed into Params["peers"] — emit
	// EVERY peer when that list holds MORE than one. A single-peer (or absent) list
	// falls back to the single-peer entry built above, so the existing single-peer
	// emission (including its catch-all allowed_ips and WARP reserved) is unchanged.
	peerEntries := []map[string]any{peer}
	if multi := wgPeers(e.Params); len(multi) > 1 {
		peerEntries = multi
	}
	ep := map[string]any{
		"type":        "wireguard",
		"tag":         e.ID,
		"private_key": normalizeWGKey(privKey),
		"peers":       peerEntries,
	}
	// The endpoint interface address (was `local_address` on the outbound).
	// sing-box requires it for a working tunnel; emit it when present.
	if la := corePrefixes(util.LocalAddrs(e.Params)); len(la) > 0 {
		ep["address"] = la
	}
	// MTU caps the interface packet size; dropping it falls back to the kernel
	// default so large packets fragment/blackhole on a path that needs a smaller MTU
	// (e.g. WARP at 1280). sing-box takes it on the endpoint. The typed per-tunnel
	// control Endpoint.MTU (the Tunnels-page knob) wins when set (>0); a legacy
	// import that only populated Params["mtu"] still works as the fallback, so
	// existing profiles emit a byte-identical endpoint.
	if mtu := e.MTU; mtu > 0 {
		ep["mtu"] = mtu
	} else if mtu := intp(e.Params, "mtu"); mtu > 0 {
		ep["mtu"] = mtu
	}
	return ep, nil
}

// corePrefixes writes addresses the one way the core reads them, with a prefix length: a Clash
// subscription gives a WireGuard tunnel's as bare IPs ("ip: 10.7.0.2"), as wg-quick may, and the core
// refuses the whole config over one. What is no address at all is left out for the same reason.
func corePrefixes(in []string) []string {
	var out []string
	for _, s := range in {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
		} else if _, err := netip.ParsePrefix(s); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// wgPeers builds the sing-box endpoint `peers` array from a multi-[Peer]
// Params["peers"] list (a wg-quick mesh .conf, parsed by importer.parseConf). It
// tolerates both []map[string]any (the importer's shape) and []any of maps (the
// shape a JSON round-trip through the store produces). Each entry reuses the same
// field mapping as the single-peer path: address/port/public_key/pre_shared_key/
// allowed_ips/persistent_keepalive_interval. A peer with no address is skipped (it
// can't connect). Returns nil when no usable multi-peer list is present so the
// caller falls back to the single-peer entry unchanged.
func wgPeers(params map[string]any) []map[string]any {
	raw, ok := params["peers"]
	if !ok {
		return nil
	}
	var list []map[string]any
	switch v := raw.(type) {
	case []map[string]any:
		list = v
	case []any:
		for _, it := range v {
			if m, ok := it.(map[string]any); ok {
				list = append(list, m)
			}
		}
	default:
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, p := range list {
		addr := str(p, "server")
		if addr == "" {
			continue
		}
		// Skip peers whose public key is not a valid 32-byte WireGuard base64 key —
		// sing-box fatals on "decode public key" for a bad key, which would block the
		// entire apply for all other endpoints. Drop the peer rather than brick.
		pubKey := str(p, "public_key")
		if !validWGKey(pubKey) {
			continue
		}
		peer := map[string]any{
			"address":     addr,
			"port":        intp(p, "port"),
			"public_key":  normalizeWGKey(pubKey),
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		// Honor a per-peer AllowedIPs when the .conf scoped one (mesh peers usually
		// carry distinct subnets); otherwise keep the catch-all default above.
		if aips := corePrefixes(anyToStrings(p["allowed_ips"])); len(aips) > 0 {
			peer["allowed_ips"] = aips
		}
		if psk := str(p, "pre_shared_key"); psk != "" {
			peer["pre_shared_key"] = normalizeWGKey(psk)
		}
		if ka := intp(p, "persistent_keepalive"); ka > 0 {
			peer["persistent_keepalive_interval"] = ka
		}
		// `reserved` (WARP's 3 client-id bytes) is an endpoint-level param, not a
		// per-peer one. Propagate it onto each peer so a single-peer config routed
		// through this multi-peer path keeps its WARP bytes (parity with the legacy
		// single-peer emission in endpointFor).
		if r, ok := params["reserved"]; ok {
			peer["reserved"] = r
		}
		out = append(out, peer)
	}
	return out
}

// anyToStrings coerces a Params value into a []string, tolerating both the
// importer's native []string and the []any a JSON round-trip through the store
// produces. Non-string elements and empty/whitespace entries are dropped.
func anyToStrings(v any) []string {
	var raw []string
	switch t := v.(type) {
	case []string:
		raw = t
	case []any:
		for _, it := range t {
			if s, ok := it.(string); ok {
				raw = append(raw, s)
			}
		}
	default:
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// transportCapable reports whether a protocol's sing-box outbound accepts a
// v2ray-style `transport` block (ws/grpc/http/httpupgrade). Only the VLESS/
// VMess/Trojan families do; emitting one on any other outbound is a FATAL
// config-decode error in sing-box (guarded in outboundFor so a stray transport
// can never brick the shared singbox.json).
func transportCapable(p model.Protocol) bool {
	switch p {
	case model.ProtoVLESS, model.ProtoVMess, model.ProtoTrojan:
		return true
	default:
		return false
	}
}

// tlsCapable reports whether a protocol's sing-box outbound accepts a `tls`
// block. VLESS/VMess/Trojan (TCP+TLS), Hysteria2/TUIC (QUIC+TLS) and the HTTP
// (HTTPS) proxy do; shadowsocks and socks have NO tls container, so emitting one
// is a FATAL config-decode error in sing-box. WireGuard is a top-level endpoint
// (endpointFor), never reaching this outbound path. Guarded in outboundFor so a
// stray tls can never brick the shared singbox.json.
func tlsCapable(p model.Protocol) bool {
	switch p {
	case model.ProtoVLESS, model.ProtoVMess, model.ProtoTrojan,
		model.ProtoHysteria2, model.ProtoTUIC, model.ProtoHTTP, model.ProtoAnyTLS:
		return true
	default:
		return false
	}
}

func transportJSON(t *model.Transport) map[string]any {
	if t == nil || t.Type == "" {
		return nil
	}
	if strings.EqualFold(t.Type, model.TransportXHTTP) {
		// Only sing-box-extended has it, and upstream refuses the type: xhttpTransport writes it for
		// that core alone (xhttp.go).
		return nil
	}
	out := map[string]any{"type": t.Type}
	switch t.Type {
	case "ws":
		// A v2rayN/Xray ws share-link encodes early-data in the path as
		// "/path?ed=N" — N is the max_early_data byte cap, NOT part of the request
		// path. sing-box wants it as a separate transport field; leaving the literal
		// "?ed=N" in the path makes sing-box send it as the ws request path, and a
		// server that matches the bare path rejects the upgrade with a 404.
		path, med := splitEarlyDataHint(t.Path)
		if path != "" {
			out["path"] = corePath(path)
		}
		if med > 0 {
			out["max_early_data"] = med
			// Sec-WebSocket-Protocol = the Xray-compatible header carrier; a server
			// that doesn't use early data simply ignores the extra header and still
			// completes the (now bare-path) upgrade.
			out["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		if t.Host != "" {
			out["headers"] = map[string]any{"Host": t.Host}
		}
	case "grpc":
		if t.ServiceName != "" {
			out["service_name"] = t.ServiceName
		}
	case "http":
		if t.Path != "" {
			out["path"] = corePath(t.Path)
		}
		// The h2/http transport host is a string LIST: sing-box round-robins over it
		// for domain-fronting, so a multi-host link ("host=a.com,b.com") must become
		// ["a.com","b.com"], NOT a single element ["a.com,b.com"] (which sends a bogus
		// Host header with a literal comma). Split on the comma the share-link uses.
		if hosts := splitHosts(t.Host); len(hosts) > 0 {
			out["host"] = hosts
		}
	case "httpupgrade":
		// A v2rayN/Xray httpupgrade share-link carries the same "/path?ed=N"
		// early-data hint as ws. Unlike ws, sing-box's httpupgrade transport has
		// NO early-data fields — it REJECTS max_early_data ("unknown field",
		// verified on 1.12.17), so the hint cannot be translated, only stripped.
		// Left literal, sing-box sends "GET /path?ed=N" and a server matching the
		// bare path fails the upgrade (`unexpected EOF`); passes `check` but every
		// connection dies at runtime. Stripping makes the path match (losing only
		// the first-RTT early-data optimization, which httpupgrade can't do here).
		path, _ := splitEarlyDataHint(t.Path)
		if path != "" {
			out["path"] = corePath(path)
		}
		if t.Host != "" {
			out["host"] = t.Host // httpupgrade: host is a single string (NOT a list)
		}
	}
	return out
}

// corePath is a transport's path as the core takes it. A "%" that starts no escape ("/50%") fails the
// whole shared config at load ("invalid URL escape"), so it is written as the escape of itself.
func corePath(p string) string {
	if _, err := url.PathUnescape(p); err == nil {
		return p
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		b.WriteByte(p[i])
		if p[i] == '%' {
			if _, err := url.PathUnescape(p[i:min(i+3, len(p))]); err != nil {
				b.WriteString("25")
			}
		}
	}
	return b.String()
}

// splitHosts splits a comma-separated host list (h2/http domain-fronting can name
// several hosts) into individual trimmed entries; a single host yields a one-element
// list, and empty/blank-only input yields an empty list (caller omits the field).
func splitHosts(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// splitEarlyDataHint pulls the v2rayN/Xray early-data hint out of a ws/httpupgrade
// path. Such share-links carry it as "/path?ed=N" (N = max_early_data byte cap).
// Returns the clean path plus N (0 = none, path returned unchanged). Only the "ed"
// key is recognised, and the path is rewritten ONLY when a valid ed is found, so a
// path that legitimately contains a "?" but no ed is never altered. ws consumes N
// as max_early_data; httpupgrade only strips it (sing-box httpupgrade has no
// early-data fields), so the path matches the server instead of carrying "?ed=N".
func splitEarlyDataHint(p string) (string, int) {
	q := strings.IndexByte(p, '?')
	if q < 0 {
		return p, 0
	}
	for _, kv := range strings.Split(p[q+1:], "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k != "ed" {
			continue
		}
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return p[:q], n
		}
	}
	return p, 0
}

func tlsJSON(t *model.TLS) map[string]any {
	if t == nil || !t.Enabled {
		return nil
	}
	out := map[string]any{"enabled": true}
	if t.SNI != "" {
		out["server_name"] = t.SNI
	}
	if t.Insecure {
		out["insecure"] = true
	}
	if len(t.ALPN) > 0 {
		out["alpn"] = t.ALPN
	}
	if fp := safeEnum(normalizeUTLSFinger(t.Fingerprint), knownUTLSFinger); fp != "" {
		out["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
	}
	// cipher_suites configures only the standard Go TLS client's TLS 1.0-1.2 suites, not uTLS or
	// Reality, and never TLS 1.3 (sing-box docs, shared/tls.md at v1.12.17).
	if len(t.CipherSuites) > 0 && t.Type != "reality" {
		if _, usesUTLS := out["utls"]; !usesUTLS {
			out["cipher_suites"] = t.CipherSuites
		}
	}
	// Reality REQUIRES a public_key: sing-box rejects a reality block without one
	// ("invalid public_key"), and because every endpoint shares one singbox.json
	// (loaded all-or-nothing) that single bad outbound fails the WHOLE config — so
	// a truncated/garbled reality import would take the router's routing down on
	// apply. Emit reality only when the public_key is present; otherwise fall back
	// to the plain-TLS block already built above (the outbound stays valid, so any
	// rule/group referencing it doesn't dangle). sing-box also requires a uTLS
	// fingerprint for Reality, so default it to chrome when the link omitted one.
	// Reality needs a VALID public_key (x25519, base64 of 32 bytes); sing-box
	// rejects a malformed one ("invalid public_key") — bricking the whole config —
	// so an endpoint whose key is missing OR malformed degrades to plain TLS. The
	// short_id must be even-length hex <=16 chars; a malformed one also bricks
	// ("decode short_id"), so it is dropped (reality works without a short_id).
	if t.Type == "reality" && validRealityPubKey(t.PublicKey) {
		if _, ok := out["utls"]; !ok {
			out["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
		r := map[string]any{"enabled": true, "public_key": normalizeRealityPubKey(t.PublicKey)}
		if validShortID(t.ShortID) {
			r["short_id"] = t.ShortID
		}
		out["reality"] = r
	}
	// TLS handshake fragmentation (anti-DPI): split the ClientHello so a plaintext SNI-matching
	// firewall can't fingerprint it (sing-box 1.12+, client-only). Skip when a Reality block was
	// emitted — Reality has its own evasion and fragmenting its ClientHello disturbs the fingerprint
	// mimicry. Accepted (and harmless) on QUIC TLS too, verified on-device (1.12.17).
	if _, isReality := out["reality"]; !isReality {
		if t.Fragment {
			out["fragment"] = true
		}
		if t.RecordFragment {
			out["record_fragment"] = true
		}
		// Encrypted Client Hello (ech.go). Never beside a reality block: sing-box refuses the pair on
		// every core. It takes ECH with fragmentation, but of the uTLS fingerprints only chrome and
		// firefox build a ClientHello that can carry it: the others fail every handshake, so they are
		// rendered as chrome (echFitFingerprint).
		if ech := echJSON(t); ech != nil {
			out["ech"] = ech
			echFitFingerprint(out)
		}
	}
	return out
}

// validRealityPubKey reports whether s is a usable x25519 reality public key:
// base64 (std or url, padded or not) decoding to exactly 32 bytes.
// ValidRealityPubKey reports whether s is a Reality public key the generator renders (x25519,
// base64 of 32 bytes); the write path refuses a Reality connection without one.
func ValidRealityPubKey(s string) bool { return validRealityPubKey(s) }

// Both trim first. The write checks (server.realityKeyProblem, model.RealityKeyProblem) judge the
// trimmed key and the key is stored as it came, so a key with a space or a tab around it (a link's
// `pbk=...%20`, an API client) passed the check and was then rendered as plain TLS: Go's base64
// skips only CR and LF.
func validRealityPubKey(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return true
		}
	}
	return false
}

// normalizeRealityPubKey re-encodes a reality public key (in any base64 variant
// validRealityPubKey accepts) as base64url-WITHOUT-padding — the only form
// sing-box's reality decoder accepts. A std-base64 key (`=` padding, or `+`/`/`
// chars) passes validRealityPubKey but sing-box rejects it verbatim with "decode
// public_key: illegal base64 data", failing the whole config; emitting the
// canonical form keeps such an import working. The caller has already gated on
// validRealityPubKey so the decode is expected to succeed; on the impossible miss
// return s unchanged.
func normalizeRealityPubKey(s string) string {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return base64.RawURLEncoding.EncodeToString(b)
		}
	}
	return s
}

// validShortID reports whether s is a usable reality short_id: an even-length hex
// string of at most 16 chars (8 bytes). Empty / odd-length / non-hex / over-length
// are rejected (so the caller drops them rather than emit a config sing-box fails).
func validShortID(s string) bool {
	if len(s) == 0 || len(s) > 16 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// SagerNet's official rule-set repos host the geosite/geoip databases as the
// per-category .srs files sing-box 1.12 expects (the built-in databases were
// removed). A geosite "google" -> geosite-google.srs, a geoip "cn" -> geoip-cn.srs.
const (
	geositeSRSBase = "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-"
	geoipSRSBase   = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-"
)

// routeFrom builds the route from the user's rules. It returns the rule-sets
// synthesised from any geosite/geoip rule matchers (see geoRuleSets) and
// blockDefault so the caller can emit the terminal catch-all reject AFTER the
// routing-list rules — emitting it here would shadow those rules (first-match
// wins), breaking a block-by-default ("whitelist": route only listed traffic) posture.
func routeFrom(p *model.Profile, hybrid bool) (out map[string]any, geoSets []map[string]any, blockDefault bool) {
	var rules []map[string]any
	seen := map[string]bool{} // dedup synthesised geosite/geoip rule-set tags
	final := model.OutboundDirect
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Disabled {
			continue // an inert no-op rule — never emitted on any plane
		}
		if r.Default {
			// `final` must be a real outbound in sing-box >=1.12; a default that
			// targets block becomes a terminal catch-all reject rule instead. A kernel
			// default keeps its outbound (hybridKeptKernelRefs records it), so `final`
			// never dangles — unmatched TUN traffic still routes via that bound outbound.
			if isBlock(r.Outbound) {
				blockDefault = true
			} else {
				final = canonicalOutbound(r.Outbound)
			}
			continue
		}
		// Hybrid: a pure-IP-CIDR rule (no domain/geo/port matcher) pointed at a kernel
		// egress is kernel-routed by pbr with IDENTICAL semantics — drop it from sing-box.
		// A rule with any domain/geo/port matcher is NOT dropped: pbr ignores those (it
		// would over-route the whole IP set), so it stays in sing-box, routed through the
		// kept kernel outbound. ipOnlyKernelRule encodes exactly that "pbr routes it the
		// same" test, matching pbr.Compile's IPCIDR-only zone construction.
		if hybrid && kernelEgress(p, r.Outbound) && ipOnlyKernelRule(r) {
			continue
		}
		rule := ruleMatch(r)
		// geosite/geoip can't be inline matchers on 1.12 (the databases were removed:
		// "geosite database is deprecated" fails the whole config). Convert them to
		// remote rule-set references instead; the synthesised sets are merged into the
		// route's rule_set by Generate. A rule with only domain/ip/port produces no
		// geoSets, so its output is unchanged.
		gs, gi := geoRuleSets(r, &geoSets, seen)
		// A rule whose only matchers are kernel-only (source_mac / source_iface) has no
		// sing-box expression: ruleMatch is empty and there are no geo sets. Emitting it
		// would be a condition-less match-all that shadows every later rule and the final —
		// a routing leak. Skip it on the sing-box plane (the kernel plane enforces it in
		// fast/hybrid; in pure tun/mixed a kernel-only source rule simply cannot apply). §3.7
		if len(rule) == 0 && len(gs) == 0 && len(gi) == 0 {
			continue
		}
		switch {
		case len(gs) > 0 && len(gi) > 0:
			// A rule with BOTH geosite AND geoip: inline these were different field
			// types and thus AND'd, but two tags in ONE rule_set field are OR'd — so a
			// naive merge would silently flip AND→OR. Preserve the AND with a logical
			// rule: each geo type and the domain/ip/port matchers become AND'd sub-rules.
			sub := []map[string]any{}
			if len(rule) > 0 {
				sub = append(sub, rule)
			}
			sub = append(sub, map[string]any{"rule_set": gs}, map[string]any{"rule_set": gi})
			rule = map[string]any{"type": "logical", "mode": "and", "rules": sub}
		case len(gs) > 0:
			rule["rule_set"] = gs
		case len(gi) > 0:
			rule["rule_set"] = gi
		}
		if isBlock(r.Outbound) {
			rule["action"] = "reject"
		} else {
			rule["action"] = "route"
			rule["outbound"] = canonicalOutbound(r.Outbound)
		}
		rules = append(rules, rule)
	}
	out = map[string]any{"final": final}
	if len(rules) > 0 {
		out["rules"] = rules
	}
	return out, geoSets, blockDefault
}

// geoRuleSets converts a rule's geosite/geoip names into remote rule-set entries
// (sing-box 1.12 removed the built-in geoip/geosite databases — an inline geosite/
// geoip matcher fails the whole shared config and takes all routing down on apply).
// New sets are appended to *sets (deduped by tag across all rules); the geosite and
// geoip tags are returned SEPARATELY because a rule with BOTH must AND them, not OR
// them (see routeFrom) — geosite-vs-geoip are different inline field types, so they
// were AND'd, but two tags in one rule_set field are OR'd. download_detour=direct so
// the lists fetch over the WAN even before tunnel routes exist; they cache via cache_file.
func geoRuleSets(r *model.Rule, sets *[]map[string]any, seen map[string]bool) (gs, gi []string) {
	add := func(tag, url string) string {
		if !seen[tag] {
			seen[tag] = true
			*sets = append(*sets, map[string]any{
				"tag": tag, "type": "remote", "format": "binary",
				"url": url, "download_detour": model.OutboundDirect, "update_interval": "1d",
			})
		}
		return tag
	}
	for _, g := range r.GeoSite {
		if g = geoName(g); g != "" {
			gs = append(gs, add("geosite-"+g, geositeSRSBase+g+".srs"))
		}
	}
	for _, c := range r.GeoIP {
		if c = geoName(c); c != "" {
			gi = append(gi, add("geoip-"+c, geoipSRSBase+c+".srs"))
		}
	}
	return gs, gi
}

// geoName is a category as its file is named: "Google", "geosite:google" and "geosite-google.srs" are
// google. sing-box does not start without a file its config names, and there is none for the others.
func geoName(s string) string {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".srs")
	for _, kind := range []string{"geosite", "geoip"} {
		if n, ok := strings.CutPrefix(s, kind); ok && len(n) > 1 && (n[0] == ':' || n[0] == '-') {
			return n[1:]
		}
	}
	return s
}

// blockAllRule is the terminal catch-all reject emitted for a block-by-default
// posture; it must be the LAST route rule.
func blockAllRule() map[string]any {
	return map[string]any{"network": []string{"tcp", "udp"}, "action": "reject"}
}

// ruleMatch builds the matcher portion of a route rule (no action). geosite/geoip
// are NOT emitted inline (sing-box 1.12 removed those databases) — routeFrom turns
// them into remote rule-set references instead.
func ruleMatch(r *model.Rule) map[string]any {
	rule := map[string]any{}
	addIf(rule, "domain_suffix", dnsNames(r.DomainSuffix))
	addIf(rule, "domain", dnsNames(r.Domain))
	addIf(rule, "ip_cidr", coreAddrs(r.IPCIDR))
	if len(r.Port) > 0 {
		rule["port"] = r.Port
	}
	// Source matchers (sing-box plane). source_mac / source_iface are KERNEL-ONLY (no
	// sing-box matcher pre-1.14) — the pbr plane emits those, never here.
	addIf(rule, "source_ip_cidr", coreAddrs(r.SourceIPCIDR))
	if len(r.SourcePort) > 0 {
		rule["source_port"] = r.SourcePort
	}
	return rule
}

// dnsNames are the names of a rule as the core has to be given them (util.DNSName).
func dnsNames(in []string) []string {
	out := make([]string, len(in))
	for i, n := range in {
		out[i] = util.DNSName(n)
	}
	return out
}

// coreAddrs are a rule's addresses as the core reads and matches them: no spaces around, which made it
// refuse the config, and an IPv4 address in IPv6 form ("::ffff:192.0.2.1") as the IPv4 one it meets.
func coreAddrs(in []string) []string {
	out := make([]string, len(in))
	for i, e := range in {
		e = strings.TrimSpace(e)
		if a, err := netip.ParseAddr(e); err == nil && a.Is4In6() {
			e = a.Unmap().String()
		} else if p, err := netip.ParsePrefix(e); err == nil && p.Addr().Is4In6() && p.Bits() >= 96 {
			e = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).String()
		}
		out[i] = e
	}
	return out
}

// coreQueryTypes are a DNS rule's record types as the core takes them: a name, or a number that is
// one ("28" in quotes made it refuse the config).
func coreQueryTypes(in []string) []any {
	var out []any
	for _, q := range in {
		if q = strings.TrimSpace(q); q == "" {
			continue
		}
		if n, err := strconv.ParseUint(q, 10, 16); err == nil {
			out = append(out, n)
		} else {
			out = append(out, q)
		}
	}
	return out
}

// addIf sets m[key] to the NON-BLANK entries of vals, omitting the key when none
// remain. Blank entries must be dropped: an empty domain_suffix "" matches EVERY
// domain (every host ends with ""), so a mixed matcher like
// domain_suffix:["x",""] would silently become match-all and route all traffic to
// the rule's outbound — a routing leak. (An all-blank matcher is already rejected
// at Validate via ruleHasNoMatcher; this also sanitises a real+blank mix.)
func addIf(m map[string]any, key string, vals []string) {
	var kept []string
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			kept = append(kept, v)
		}
	}
	if len(kept) > 0 {
		m[key] = kept
	}
}

func str(m map[string]any, k string) string {
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func intp(m map[string]any, k string) int {
	if v, ok := m[k]; ok {
		switch t := v.(type) {
		case int:
			return t
		case float64:
			return int(t)
		}
	}
	return 0
}

// boolp reads a boolean param, tolerating the bool / "true" / "1" shapes a value
// can take after import or a JSON store round-trip. It is model.ParamBool, so the model's own
// questions about a switch (model.MuxUoTIgnored) read it exactly as the config is written.
func boolp(m map[string]any, k string) bool { return model.ParamBool(m, k) }

// The fwmarks of the TUN's auto_redirect, as the generated config states them.
//
// AutoRedirectOutputMark exempts a socket from the redirect: the first rule of the core's nft output
// chain returns on it, and its `ip rule` sends it past the TUN's table. Every daemon socket that has
// to leave by the interface it is bound to carries it. AutoRedirectInputMark is what the core puts on
// the connections it takes into the TUN.
const (
	AutoRedirectInputMark  = 0x2023
	AutoRedirectOutputMark = 0x2024
)

func redirectMark(m int) string { return fmt.Sprintf("0x%x", m) }

// DefaultTunAddr is the TUN's own address when the caller names none.
const DefaultTunAddr = "172.31.3.1/30"

// CoreTunName is the device name WayHop gives the core's TUN on OpenWrt in hybrid mode. Not "tun0":
// that is what an OpenVPN client on the same router takes, and a name that is taken stops the core.
const CoreTunName = "whtun0"

// TunFacts reads the capture TUN out of a generated config (after any override): its device name
// ("" when the config leaves the name to the core) and whether it has an IPv6 address. found is
// false for a config with no TUN inbound.
func TunFacts(cfg map[string]any) (name string, v6, found bool) {
	inbounds, _ := cfg["inbounds"].([]any)
	if typed, ok := cfg["inbounds"].([]map[string]any); ok {
		for _, in := range typed {
			inbounds = append(inbounds, in)
		}
	}
	for _, raw := range inbounds {
		in, ok := raw.(map[string]any)
		if !ok || in["type"] != "tun" {
			continue
		}
		name, _ = in["interface_name"].(string)
		var addrs []string
		switch a := in["address"].(type) {
		case []string:
			addrs = a
		case []any:
			for _, x := range a {
				if s, ok := x.(string); ok {
					addrs = append(addrs, s)
				}
			}
		case string:
			addrs = []string{a}
		}
		for _, a := range addrs {
			v6 = v6 || strings.Contains(a, ":")
		}
		return name, v6, true
	}
	return "", false, false
}

// checkRedirectMarks refuses a config whose TUN redirect would run on other marks than the daemon's
// sockets carry: an operator's override that replaced the inbounds. A TUN the override wrote without
// naming the marks gets them, so it cannot fall back to a default that may move.
func checkRedirectMarks(cfg map[string]any) error {
	inbounds, _ := cfg["inbounds"].([]any)
	if typed, ok := cfg["inbounds"].([]map[string]any); ok {
		for _, in := range typed {
			inbounds = append(inbounds, in)
		}
	}
	for _, raw := range inbounds {
		in, ok := raw.(map[string]any)
		if !ok || in["type"] != "tun" || in["auto_redirect"] != true {
			continue
		}
		for key, want := range map[string]int{
			"auto_redirect_input_mark": AutoRedirectInputMark, "auto_redirect_output_mark": AutoRedirectOutputMark,
		} {
			have, present := in[key]
			if !present {
				// Only WayHop's own TUN is completed. KeeneticOS's fallback datapath has a TUN of its
				// own (tun-va) that the server re-asserts after the override, redirect off.
				if in["tag"] == "tun-in" {
					in[key] = redirectMark(want)
				}
				continue
			}
			if got, ok := markValue(have); !ok || got != uint32(want) {
				return fmt.Errorf("core override: %s is %v, and WayHop's own probes carry %s to get past the redirect; "+
					"with another value every tunnel would measure alive. Remove %s from the override", key, have, redirectMark(want), key)
			}
		}
	}
	return nil
}

// markValue reads a mark as sing-box accepts it: a number, or a string in any base strconv knows.
// A mark is 32 bits. Anything outside 0..MaxUint32 is not one: casting to int used to cut
// 0x100002000 down to 0x2000 on a 32-bit router and let a wrong override pass as WayHop's own mark.
func markValue(v any) (uint32, bool) {
	switch x := v.(type) {
	case float64:
		if x < 0 || x > math.MaxUint32 || x != math.Trunc(x) {
			return 0, false
		}
		return uint32(x), true
	case int:
		if x < 0 || uint64(x) > math.MaxUint32 {
			return 0, false
		}
		return uint32(x), true
	case fmt.Stringer: // json.Number, when the config was decoded with UseNumber
		n, err := strconv.ParseUint(strings.TrimSpace(x.String()), 0, 32)
		return uint32(n), err == nil
	case string:
		n, err := strconv.ParseUint(strings.TrimSpace(x), 0, 32)
		return uint32(n), err == nil
	}
	return 0, false
}
