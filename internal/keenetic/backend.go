package keenetic

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"wayhop/internal/awg"
	"wayhop/internal/model"
)

// Plan is the full KeeneticOS config WayHop would apply for a profile: one NDM command
// block per native VPN interface, an optional sing-box config for the non-native endpoints
// (each behind its own TUN device), and the `ip route` commands that steer traffic to either
// kind of interface. Compile refuses any active object it cannot represent; it never returns a
// partial plan that silently drops routing semantics. Produced by Compile (pure); the apply layer (future,
// user-gated) submits the NDM commands over RCI and writes Singbox to /opt/etc/sing-box.
type Plan struct {
	Interfaces [][]string        // per-interface NDM command blocks (interface WireguardN … up)
	Routes     []string          // `ip route …` commands
	Warnings   []string          // non-lossy informational notices only; never silently dropped semantics
	IfaceFor   map[string]string // endpoint ID → assigned iface ("WireguardN" native, "wrtunN" fallback)
	Singbox    map[string]any    // sing-box config for the non-native endpoints (nil if none) → /opt/etc/sing-box

	// KeptInterfaces names the Interfaces blocks this plan keeps from the authenticated previous plan
	// (CompileOptions.OwnedBlocks): interfaces an earlier Apply created and this one leaves in
	// place. They were live before this Apply began, so the exact adapter never re-sends one and a
	// failed Apply's cleanup never removes one: that would delete a working tunnel, with whatever the
	// operator attached to it in KeeneticOS, to undo an Apply that did not create it.
	KeptInterfaces []string `json:",omitempty"`

	// AdoptedRoutes names (by RouteKey identity) the Routes the operator already had on the router
	// before WayHop first wrote that identity: a manual host route to the VPN server through the ISP,
	// or a subnet route the operator later moved into a list. NDM merges an identical `ip route` into
	// the existing one, so a removal by identity would delete the operator's own route, and nothing
	// would put it back. Such a route is never sent (it is already in force, and a re-send would land
	// WayHop's comment on the operator's line) and never removed: TeardownCommands,
	// RouteTeardownCommands and every cleanup leave it out. Decided by AdoptRoutes from the running
	// config the plan was compiled against, and carried from plan to plan while the route stays.
	// Absent in a plan stored by an earlier build: nothing adopted, as before.
	AdoptedRoutes []string `json:",omitempty"`

	// GlobalPriority is the `ip global` ladder this plan wants: NDM interface name → priority. It is
	// how a default route is expressed natively — KeeneticOS routes everything through the highest
	// global connection — and it is kept OUT of Interfaces on purpose: those blocks describe
	// interfaces this plan owns and teardown removes, while these are edits to interfaces the router
	// owns. GlobalPriorityWas carries what each of them read before, so a rollback can put it back.
	GlobalPriority    map[string]int
	GlobalPriorityWas map[string]int

	// GlobalPriorityOwn is the number the ROUTER had on each interface of the ladder before WayHop
	// first raised it, carried from plan to plan (CompileOptions.RaisedBefore).
	//
	// GlobalPriorityWas cannot serve for that. It is what the interface read when THIS plan was
	// compiled, which is right for taking back this one Apply and, from the second Apply with the
	// same default exit on, is the number the previous plan had raised it to. Put back from that, an
	// interface stayed above the WAN after the default rule went to `direct`: the Apply reported
	// success and every client still left through the tunnel. Absent in a plan stored by an earlier
	// build, where the restore falls back to GlobalPriorityWas as it did.
	GlobalPriorityOwn map[string]int `json:",omitempty"`

	// GroupMember records which member each failover group was compiled onto: the routes carrying
	// that group's traffic point at THIS member's interface. A group has no interface of its own on
	// the kernel plane — failover here is re-pointing these routes when the elected member changes,
	// so the caller has to be told what the current plan committed to in order to notice the change.
	GroupMember map[string]string

	// CompatibilityRouting means KeeneticOS cannot express the complete profile routing plane
	// losslessly (for example groups, domain rules, scoped lists, or custom DNS). Native VPN
	// interfaces remain owned by NDM, but one sing-box TUN named wrtun0 becomes the sole routing
	// authority. Routes must be empty in this mode so two routing planes can never disagree.
	CompatibilityRouting bool

	// RunningConfigRev is the SHA-256 of the exact NDM running-config observation used to
	// allocate interfaces and compile this plan. It binds the private materialization to the
	// transaction's final capture without persisting the credential-bearing router config.
	RunningConfigRev string
}

// CompileOptions tune slot/metric assignment + the sing-box fallback.
type CompileOptions struct {
	BaseIndex  int             // first WireguardN slot to assign (default 10 — avoid clobbering existing 0-9)
	BaseMetric int             // `ip global` for the first endpoint; each next +25 (lower priority). Default 100.
	Fallback   FallbackOptions // sing-box fallback knobs for non-native endpoints (defaults apply)

	// ListsViaIpset says the kernel policy plane (ipset + the MARK rules) is present and is what
	// carries routing lists on this router. Then a list's CIDRs must NOT also be emitted as NDM
	// static routes: the same destinations would be expressed twice, on two planes, and the static
	// form does not scale — measured, a single open feed is 15 866 prefixes against a 4096-command
	// ceiling on the NDM batch, so the whole Apply was rejected as an invalid plan. An ipset holds
	// those 15 866 entries as a hash set and does not care.
	//
	// The interfaces, the anti-loop bypass and the default-route ladder are still this plane's job;
	// only the per-list destinations move.
	ListsViaIpset bool

	// GlobalPriorityNow is what each interface's `ip global` currently reads, from the running
	// config (see GlobalPriorities). Compile needs it to place a default route ABOVE whatever holds
	// it today — the WAN — without guessing that router's numbers, and to record the previous value
	// for rollback. Absent map ⇒ no observation ⇒ Compile refuses to express a native default route
	// rather than inventing a ladder.
	GlobalPriorityNow map[string]int

	// GroupElection names, per failover group, the member that should carry its traffic right now.
	//
	// Compile is pure and probes nothing, so the choice would have to come from whoever holds the
	// health snapshot (the daemon's monitor). NOTHING sets it today — see the note at "1c) Failover
	// groups" for why that is a seam rather than an oversight — so in practice every group takes the
	// documented fallback: the first enabled, routable member in the operator's own order. An entry
	// naming a member this plan cannot route is ignored rather than obeyed.
	GroupElection map[string]string

	// AdoptInterfaces maps an endpoint ID to an ALREADY-LIVE interface name (the kernel/NDM
	// name routes should target, e.g. "nwg5" / "Wireguard5"). An adopted endpoint is NOT
	// (re)created — Compile records it in IfaceFor and routes target it, but emits no
	// `interface …` block (so Teardown never removes it either). This is mandatory for the
	// live cutover: a live router's AmneziaWG tunnels (nwg0/1/3/5) already exist and must be reused, not
	// bounced. See keenetic-backend.md (DEPLOY phase, Phase 1).
	AdoptInterfaces map[string]string

	// AdoptNDMNames maps an adopted endpoint ID to the NDM interface name (`Wireguard0`) that owns
	// the kernel link in AdoptInterfaces (`nwg0`).
	//
	// The two are different namespaces and only one of them is a routing target: `ip route … nwg0`
	// is answered by NDM with "argument parse error", because a Linux netdev name is not an NDM
	// interface. Routes to a WayHop-created tunnel were always correct — Compile assigns them
	// `WireguardN` — and only the adopted path put a kernel name into IfaceFor, which is why an
	// otherwise valid Apply died at native_commit on a router whose tunnels were adopted.
	//
	// The mapping cannot be derived: a hand-configured router may bind `Wireguard3` to `nwg5`, so
	// discovery reads it from NDM and the capture proves it before it is trusted here.
	AdoptNDMNames map[string]string

	// DomainsViaDNSMasq says the kernel policy plane is wired AND a resolver that can populate its
	// ipsets is present. Domains then stop forcing the compatibility core: dnsmasq adds each answer's
	// address to the zone's set at query time and the existing MARK rule routes it — the same trick
	// keen-pbr used, and the only way a name reaches a plane that matches addresses.
	//
	// Off by default so a router without that resolver keeps the conservative behaviour: a domain it
	// cannot populate must still pull in the core rather than silently routing nothing.
	DomainsViaDNSMasq bool

	// NativeResolver says WayHop's own forwarder (internal/dnsfwd) carries the DNS plane when no core
	// runs: it speaks DoH and DoT as well as plain DNS and binds each resolver to the interface of a
	// natively routable detour. An encrypted resolver, or one with such a detour, then stops forcing
	// the core. FakeIP, per-name rules, DoQ/DoH3 and the VPN-pushed resolvers still need it.
	NativeResolver bool

	// OccupiedInterfaces is captured from the same reviewed NDM running-config observation.
	// Managed endpoints are allocated only into slots that are not already owned by firmware,
	// another service, or an adopted tunnel.
	OccupiedInterfaces map[string]bool

	// OwnedBlocks maps an endpoint WayHop created natively to the interface block the authenticated
	// previous plan created for it (block[0] is `interface WireguardN`). It must come from that plan
	// alone: a live block with a matching name is not evidence that WayHop made it.
	//
	// The running config lists WayHop's own interfaces too, so OccupiedInterfaces holds them, and
	// allocating past every occupied slot moved each unchanged native tunnel to the next free
	// WireguardN on every Apply while the reconcile removed the live one: a re-handshake,
	// dropped flows, and whatever the operator had attached to the interface in KeeneticOS went with
	// the `no interface`. An endpoint whose block renders identically at its old slot now keeps that
	// slot: the interface is already live, prepare finds it in place, and nothing removes it
	// (Plan.KeptInterfaces).
	//
	// A changed block still takes a fresh slot, created beside the old one, which commit then
	// removes. Writing the new block over the live interface would be an in-place update, which the
	// Keenetic adapter does not implement (it holds no native update authority), and NDM keeps what a
	// re-sent block does not mention, such as the old peer after a key change.
	OwnedBlocks map[string][]string

	// RaisedBefore is the default-route ladder of the authenticated previous plan, as it will read
	// once that ladder is taken down: interface -> the `ip global` its restore puts back (see
	// RestoredPriorities). GlobalPriorityNow shows those interfaces at the number WayHop itself
	// raised them to, and a new ladder placed above THAT climbed a step with every change of the
	// default exit, until Compile had "no room above" for good.
	RaisedBefore map[string]int

	// Userspace maps an AmneziaWG endpoint ID to the device WayHop's own AmneziaWG engine creates for
	// it: an endpoint KeeneticOS's AmneziaWG cannot carry (a 3.x setting, or no native AmneziaWG on
	// this router). NDM does not own that device and cannot name it - `ip route … <netdev>` is refused
	// (see AdoptNDMNames) and `ip global` is a property of an NDM interface - so the endpoint gets no
	// interface block, IfaceFor names the device for the planes that route by device (the kernel
	// policy plane and the compatibility core), and a routing object that would need NDM to reach it
	// moves the policy into the compatibility core instead (see RoutePlanes).
	Userspace map[string]string

	// AWGGeneration is the newest AmneziaWG generation this firmware release takes on `wireguard asc`
	// (nativeplan.KeeneticAWGGeneration): 1 on KeeneticOS 4.2 to 5.0, which has no arguments for the
	// AmneziaWG 2 settings. Zero is the writer's own, AWGGeneration. The planner moves such an endpoint
	// to Userspace first; the writer holds the same line.
	AWGGeneration awg.Generation

	// Foreign maps an adopted external endpoint ID to the kernel device of a tunnel the router runs
	// OUTSIDE KeeneticOS: an Entware awg-quick/amneziawg-go link (measured: `awg1`, AmneziaWG 3.1,
	// which NDM's own AmneziaWG cannot speak). Discovery sees it in the WireGuard-family dump and
	// not in NDM's listing, so it has no NDM name, and none can ever be captured for it: the
	// re-adoption AdoptNDMNames asks of a legacy NDM tunnel does not exist for it.
	//
	// Such a device is routed exactly like a Userspace one: IfaceFor names the device, the kernel
	// policy plane (which routes by device) carries lists into it, and anything that would need NDM
	// to name it - a static route, `ip global` - is refused or moved to the compatibility core.
	// Unlike Userspace, WayHop runs nothing for it: the router owns the tunnel.
	Foreign map[string]string
}

// RoutePlanes is what the classification needs besides the profile: the planes this router carries
// and the endpoints whose device NDM does not own (WayHop's userspace AmneziaWG, a tunnel run
// outside KeeneticOS). Compile and the Apply review (PlanRequiresCore, CoreReasons) take the same
// value, so they cannot disagree about when the core is needed.
type RoutePlanes struct {
	DomainsViaDNSMasq bool              // see CompileOptions.DomainsViaDNSMasq
	ListsViaIpset     bool              // see CompileOptions.ListsViaIpset
	NativeResolver    bool              // see CompileOptions.NativeResolver
	Userspace         map[string]string // see CompileOptions.Userspace
	Foreign           map[string]string // see CompileOptions.Foreign
}

// planes is the classification view of these options.
func (o CompileOptions) planes() RoutePlanes {
	return RoutePlanes{DomainsViaDNSMasq: o.DomainsViaDNSMasq, ListsViaIpset: o.ListsViaIpset,
		NativeResolver: o.NativeResolver, Userspace: o.Userspace, Foreign: o.Foreign}
}

// deviceOnly reports whether endpoint id routes through a device NDM cannot name.
func (r RoutePlanes) deviceOnly(id string) bool {
	return r.Userspace[id] != "" || r.Foreign[id] != ""
}

// isDeviceOnly reports whether iface is a device NDM does not own: one WayHop's userspace
// AmneziaWG runs, or a tunnel run outside KeeneticOS.
func (r RoutePlanes) isDeviceOnly(iface string) bool {
	return isUserspaceDevice(r.Userspace, iface) || isUserspaceDevice(r.Foreign, iface)
}

func (o *CompileOptions) defaults() {
	if o.BaseIndex == 0 {
		o.BaseIndex = 10
	}
	if o.BaseMetric == 0 {
		o.BaseMetric = 100
	}
}

// nativeIface reports whether an endpoint maps to a KeeneticOS-native kernel interface
// (AmneziaWG or plain WireGuard) — the native-first path. Everything else (VLESS/Reality/
// Hysteria2/TUIC) needs the sing-box fallback.
func nativeIface(e *model.Endpoint) bool {
	return e.Engine == model.EngineAmneziaWG ||
		(e.Engine == model.EngineSingBox && e.Protocol == model.ProtoWireGuard)
}

// ownedSlots reads OwnedBlocks: keep is endpoint → the WireguardN index its previous block names,
// held is every such slot, which no other endpoint is allocated into even while it is not live. A
// block whose header is not a canonical `interface WireguardN` from BaseIndex up, a slot an adopted
// tunnel holds, and a slot two endpoints claim are left out: those endpoints take a fresh slot, which
// is what every endpoint did before slots were kept.
func ownedSlots(opt CompileOptions) (keep map[string]int, held map[string]bool) {
	adopted := make(map[string]bool, len(opt.AdoptInterfaces)+len(opt.AdoptNDMNames))
	for _, iface := range opt.AdoptInterfaces {
		if strings.HasPrefix(iface, "Wireguard") {
			adopted[iface] = true
		} else if strings.HasPrefix(iface, "nwg") {
			adopted["Wireguard"+strings.TrimPrefix(iface, "nwg")] = true
		}
	}
	for _, name := range opt.AdoptNDMNames {
		adopted[name] = true
	}
	claims := make(map[string][]string, len(opt.OwnedBlocks))
	for id, block := range opt.OwnedBlocks {
		if len(block) == 0 {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(block[0], "interface Wireguard"))
		if err != nil || n < opt.BaseIndex || n >= 4096 || block[0] != fmt.Sprintf("interface Wireguard%d", n) {
			continue
		}
		if slot := fmt.Sprintf("Wireguard%d", n); !adopted[slot] {
			claims[slot] = append(claims[slot], id)
		}
	}
	keep, held = make(map[string]int, len(claims)), make(map[string]bool, len(claims))
	for slot, ids := range claims {
		held[slot] = true
		if len(ids) == 1 {
			keep[ids[0]], _ = strconv.Atoi(strings.TrimPrefix(slot, "Wireguard"))
		}
	}
	return keep, held
}

// Compile turns a WayHop profile into a Keenetic Plan. Enabled AmneziaWG/WireGuard
// endpoints become native `interface WireguardN` (kernel + HW crypto); enabled non-native
// endpoints (VLESS/Reality/Hysteria2/TUIC) become sing-box TUN devices (`wrtunN`) via the
// fallback. Either kind is then a routable interface: routing-list IP-CIDRs become `ip route`
// to the chosen interface (or ISP/reject), and each endpoint's own server IP gets an
// anti-loop route via ISP. Any active rule/list semantics this backend cannot reproduce exactly are
// refused before a Plan is returned. Pure — no device I/O.
func Compile(p *model.Profile, opt CompileOptions) (*Plan, error) {
	if p == nil {
		return nil, fmt.Errorf("nil profile")
	}
	opt.defaults()
	compatibilityRouting := needsCompatibilityRouting(p, opt.planes())
	plan := &Plan{
		IfaceFor:             map[string]string{},
		CompatibilityRouting: compatibilityRouting,
	}
	idx, metric := opt.BaseIndex, opt.BaseMetric
	occupied := make(map[string]bool, len(opt.OccupiedInterfaces)+len(opt.AdoptInterfaces))
	for iface, present := range opt.OccupiedInterfaces {
		if present {
			occupied[iface] = true
		}
	}
	for _, iface := range opt.AdoptInterfaces {
		if strings.HasPrefix(iface, "Wireguard") {
			occupied[iface] = true
		} else if strings.HasPrefix(iface, "nwg") {
			occupied["Wireguard"+strings.TrimPrefix(iface, "nwg")] = true
		}
	}
	keep, held := ownedSlots(opt)
	// The `ip global` each interface of the previous plan was created with. A kept interface goes on
	// with its own; a new one takes the next the previous plan does not hold, the interfaces that
	// plan is about to lose included: prepare creates the new one while they are still there.
	ownMetric := make(map[int]bool, len(opt.OwnedBlocks))
	for _, block := range opt.OwnedBlocks {
		if len(block) == 0 {
			continue
		}
		if n, _, set := blockGlobalPriority([][]string{block}, strings.TrimPrefix(block[0], "interface ")); set {
			ownMetric[n] = true
		}
	}

	// 1) Native VPN endpoints → interface command blocks; non-native ones are collected for
	// the sing-box fallback below.
	var bypass []string
	// kernelBypassOrWarn records e.Server as an anti-loop ISP route when it is an IP literal.
	// A hostname cannot become a route here - Compile is pure and must not resolve names - and
	// for a long time the adopted branch claimed a nonexistent ExtraBypass option covered that
	// case; nothing did. A kernel-routed endpoint with a hostname server therefore had NO
	// planned bypass, and a broad list routed through it could steer the tunnel's own handshake
	// into itself. The honest contract is a review-visible warning: the operator owns that
	// route. An EMPTY server stays silent - an adopted external tunnel may have its peer
	// managed entirely by NDM, where reachability is the router's own concern.
	kernelBypassOrWarn := func(e *model.Endpoint) {
		// A carried tunnel's server is reached through its carrier: the underlay controller owns that
		// host route (`ip route <server> … <carrier> auto`, carrier.go), and an ISP route to the same
		// address beside it would be the direct path the carrier exists to avoid.
		if e.Carrier != nil {
			return
		}
		// An XHTTP connection with downloadSettings dials a second server for the download leg; it
		// loops into the tunnel the same way (generator.endpointBypass lists it for the core too).
		for _, server := range e.ServerAddresses() {
			if ip, err := netip.ParseAddr(server); err == nil {
				bypass = append(bypass, ip.String())
				continue
			}
			plan.Warnings = append(plan.Warnings, fmt.Sprintf(
				"endpoint %q: server %q is a hostname, so its anti-loop bypass route cannot be planned; make sure the peer stays reachable outside the tunnel",
				e.ID, server))
		}
	}
	var nonNative []*model.Endpoint
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		if !e.Enabled {
			continue
		}
		// Adopt an already-live interface (any engine): record it so routes can target it,
		// but never (re)create or tear it down. Must precede the native/fallback branches.
		if adopted, ok := opt.AdoptInterfaces[e.ID]; ok && adopted != "" {
			// IfaceFor is the ROUTE TARGET namespace — "WireguardN"/"wrtunN", per its own doc and
			// RouteTarget.Iface's. The adopted kernel name belongs to the link, not to NDM's
			// routing table, so it must be translated here or every route to an adopted tunnel is
			// rejected. Fail closed rather than emitting the kernel name: a route NDM refuses is a
			// failed Apply, but a route it silently accepts against the wrong interface would be a
			// datapath pointing somewhere nobody chose.
			target := opt.AdoptNDMNames[e.ID]
			// A tunnel run outside KeeneticOS has no NDM name to translate to: its device IS the
			// route target, for the planes that route by device (see Foreign). Only the device the
			// capture proved for this endpoint is accepted.
			if target == "" && opt.Foreign[e.ID] != "" && opt.Foreign[e.ID] == adopted {
				target = adopted
			}
			if target == "" {
				return nil, fmt.Errorf("adopted endpoint %q has no NDM interface name for its routes", e.ID)
			}
			plan.IfaceFor[e.ID] = target
			kernelBypassOrWarn(e) // anti-loop: adopted peer IP → ISP, or a review warning for a hostname
			continue
		}
		// Run by WayHop's AmneziaWG engine, not by NDM: no interface block, and the device name, not
		// an NDM one, is what the device-routing planes are given. The peer still gets its bypass -
		// it is an ISP route, which NDM can express whatever carries the tunnel.
		if device := opt.Userspace[e.ID]; device != "" {
			if e.Engine != model.EngineAmneziaWG {
				return nil, fmt.Errorf("endpoint %q: only an AmneziaWG endpoint can run on the userspace engine", e.ID)
			}
			plan.IfaceFor[e.ID] = device
			kernelBypassOrWarn(e)
			continue
		}
		if !nativeIface(e) {
			nonNative = append(nonNative, e)
			continue
		}
		// An unchanged endpoint keeps the slot the previous plan created for it (see OwnedBlocks).
		var cmds []string
		kept := false
		if slot, ok := keep[e.ID]; ok {
			// Rendered with the `ip global` the block already has. That number was the endpoint's place
			// among the native ones when it was created, and rendered with today's place every tunnel
			// after a removed, disabled or inserted one read as changed: it was created again under the
			// next free name and the live one removed, with whatever the operator had attached to it
			// in KeeneticOS, which is what keeping a slot exists to prevent.
			own, _, set := blockGlobalPriority([][]string{opt.OwnedBlocks[e.ID]}, fmt.Sprintf("Wireguard%d", slot))
			if !set {
				own = metric
			}
			if same, err := WireguardCommands(*e, WireguardOpts{Index: slot, Metric: own, AWGGeneration: opt.AWGGeneration}); err == nil &&
				slices.Equal(same, opt.OwnedBlocks[e.ID]) {
				cmds, kept = same, true
			}
		}
		if cmds == nil {
			for idx < 4096 && (occupied[fmt.Sprintf("Wireguard%d", idx)] || held[fmt.Sprintf("Wireguard%d", idx)]) {
				idx++
			}
			if idx >= 4096 {
				return nil, fmt.Errorf("native endpoint %q: no free reviewed Wireguard slot", e.ID)
			}
			for ownMetric[metric] {
				metric += 25
			}
			var err error
			cmds, err = WireguardCommands(*e, WireguardOpts{Index: idx, Metric: metric, AWGGeneration: opt.AWGGeneration})
			if err != nil {
				return nil, fmt.Errorf("native endpoint %q: %w", e.ID, err)
			}
			idx++
			metric += 25
		}
		plan.IfaceFor[e.ID] = strings.TrimPrefix(cmds[0], "interface ")
		if kept {
			plan.KeptInterfaces = append(plan.KeptInterfaces, plan.IfaceFor[e.ID])
		}
		occupied[plan.IfaceFor[e.ID]] = true
		plan.Interfaces = append(plan.Interfaces, cmds)
		kernelBypassOrWarn(e) // anti-loop: peer endpoint IP → ISP, or a review warning for a hostname
	}

	// In compatibility-routing mode sing-box must see the complete profile at materialization
	// time, after native endpoints have been converted to exact external-interface bindings. This
	// marker is deliberately not an executable config. Every non-native endpoint shares the one
	// captured TUN; NDM routes are omitted below so that TUN is the sole routing authority.
	if compatibilityRouting {
		plan.Singbox = map[string]any{"wayhop_compatibility_routing": true}
		for _, e := range nonNative {
			plan.IfaceFor[e.ID] = "wrtun0"
		}
		return plan, nil
	}

	// 1b) Non-native endpoints → sing-box fallback (one TUN device each). NDM routes lists to
	// those TUNs exactly like a native interface; sing-box owns only the device, not the
	// routing/metric tiers. Each proxy server IP also gets an anti-loop ISP route.
	if len(nonNative) > 0 {
		fb, err := SingboxFallback(nonNative, opt.Fallback)
		if err != nil {
			return nil, fmt.Errorf("sing-box fallback: %w", err)
		}
		plan.Singbox = fb.Config
		plan.Warnings = append(plan.Warnings, fb.Warnings...)
		for _, e := range nonNative {
			iface, ok := fb.IfaceFor[e.ID]
			if !ok {
				return nil, fmt.Errorf("sing-box compatibility addon omitted active endpoint %q", e.ID)
			}
			plan.IfaceFor[e.ID] = iface
			// ServerAddress, not Server: a Server left beside a Hysteria2 realm is not where the
			// connection goes, and an ISP route to it sent LAN traffic for that address out of the
			// tunnel a list chose (the generator's own bypass already read it this way).
			// The download leg of an XHTTP connection with downloadSettings dials its own server.
			for _, server := range e.ServerAddresses() {
				if ip, err := netip.ParseAddr(server); err == nil {
					bypass = append(bypass, ip.String())
				}
			}
		}
	}

	// 1c) Failover groups → the interface of their elected member.
	//
	// A group is not a device: on the kernel plane it is a NAME for whichever member currently
	// carries its traffic, and failing over is re-pointing that name's routes at another interface.
	// Compile pins it to one member here. This is the whole reason a native group needs no proxy core
	// — the core's contribution was picking the member, which is a decision, not a datapath.
	//
	// WHO picks: not Compile. The pin below is only the table's starting value — the first enabled,
	// routable member in the operator's order (GroupElection is still written by nobody). At runtime
	// the daemon's kernel elector (internal/server/kernelelect.go over failover.TableElector) measures
	// every member through its own link against the group's target and re-points the group's routing
	// table with `ip route replace default dev <member> table <N>` by the group's policy — urltest the
	// fastest working member, fallback the first working one, selector the pick while it works. It does
	// so without recompiling: this plan is authenticated between review and execution, and it fixes the
	// group's TABLE and member SET, not the member, so a re-point changes nothing it signed.
	//
	// Not covered by that elector: a group carrying the DEFAULT route sits on NDM's `ip global` ladder
	// below (defaultRouteLadder), where KeeneticOS's own connection failover walks it in ladder order.
	plan.GroupMember = map[string]string{}
	groupIface := map[string]string{}
	for gi := range p.Groups {
		g := &p.Groups[gi]
		elected := opt.GroupElection[g.ID]
		if _, routable := plan.IfaceFor[elected]; !routable {
			elected = "" // an election naming a member this plan cannot route is not usable
		}
		if elected == "" {
			for _, m := range g.Members {
				if _, ok := plan.IfaceFor[m]; ok {
					elected = m
					break
				}
			}
		}
		if elected == "" {
			continue // no routable member; targetFor's existing refusal below names the group
		}
		plan.GroupMember[g.ID] = elected
		groupIface[g.ID] = plan.IfaceFor[elected]
	}

	// 1d) A default rule → the global-connection ladder (see defaultRouteLadder).
	if err := defaultRouteLadder(p, plan, opt, groupIface); err != nil {
		return nil, err
	}
	// The classification sends a default route through a userspace device to the compatibility core,
	// so none can reach here; if one did, NDM would be asked to raise an interface it does not have.
	for iface := range plan.GlobalPriority {
		if opt.planes().isDeviceOnly(iface) {
			return nil, fmt.Errorf("the default route would need `ip global` on %q, a device NDM does not own (WayHop's userspace AmneziaWG or a tunnel run outside KeeneticOS)", iface)
		}
	}

	// 2) Routing lists → static routes (IP-CIDR entries only; domains aren't native routes).
	var routes []Route
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled {
			continue
		}
		tgt, ok := targetFor(rl.Outbound, plan.IfaceFor, groupIface)
		// An access policy has no interface to route to: the kernel plane marks the list with the
		// policy's own mark and NDM's rule for that mark does the routing. It resolves only there.
		if _, policy := model.NDMPolicyName(rl.Outbound); policy {
			if !opt.ListsViaIpset {
				return nil, fmt.Errorf("list %q: outbound %q is a KeeneticOS access policy, which only the kernel policy plane or the compatibility core can route to", rl.ID, rl.Outbound)
			}
			ok = true
		}
		if !ok {
			if p.GroupByID(rl.Outbound) != nil {
				return nil, fmt.Errorf("list %q: outbound %q is a failover group with no member this backend can route to", rl.ID, rl.Outbound)
			}
			return nil, fmt.Errorf("list %q: outbound %q is not an executable native or compatibility interface", rl.ID, rl.Outbound)
		}
		// Device scope has NO native static-route equivalent (a static route can't match by source
		// device), so a scoped list applied here would route/block ALL clients, not just its device
		// group, a correctness and privacy fault. Refuse rather than widening it to all clients.
		if m := rl.ScopeMode; m == "only" || m == "except" {
			return nil, fmt.Errorf("list %q: device scope %q cannot be represented natively without widening it to all clients", rl.ID, m)
		}
		if rl.Source != "" {
			return nil, fmt.Errorf("list %q: remote/domain source cannot be represented by the native static-route backend", rl.ID)
		}
		if rl.CIDRSource != "" && len(rl.CIDRCache) == 0 {
			return nil, fmt.Errorf("list %q: CIDR source has no reviewed CIDR cache; refresh it before Apply", rl.ID)
		}
		// The outbound was resolved above, which is the part that must be checked on every plane; the
		// destinations themselves belong to whichever plane carries them. With the ipset plane present
		// that is not this one.
		if opt.ListsViaIpset {
			continue
		}
		// Without the ipset plane the classification hands such a list to the compatibility core; a
		// static route to the device would be refused by NDM at commit.
		if opt.planes().isDeviceOnly(tgt.Iface) {
			return nil, fmt.Errorf("list %q: outbound %q is a device NDM does not own (WayHop's userspace AmneziaWG or a tunnel run outside KeeneticOS), which only the kernel policy plane or the compatibility core can route to", rl.ID, rl.Outbound)
		}
		entries := make([]string, 0, len(rl.Manual)+len(rl.CIDRCache))
		entries = append(entries, rl.Manual...)
		entries = append(entries, rl.CIDRCache...)
		seenEntries := make(map[string]bool, len(entries))
		for _, entry := range entries {
			entry = strings.TrimSpace(entry)
			if seenEntries[entry] {
				continue
			}
			if _, err := cidrToAddrMask(entry); err != nil {
				// A name has no static route: its addresses are not known until something resolves
				// it. With the resolver wired those entries become ipset members at query time, so
				// they are skipped here rather than failing the plan; without it they are genuinely
				// unrepresentable and the compatibility check above has already pulled in the core.
				if opt.DomainsViaDNSMasq {
					continue
				}
				return nil, fmt.Errorf("list %q: entry %q is not an IP/CIDR and cannot be represented by the native static-route backend", rl.ID, entry)
			}
			seenEntries[entry] = true
			routes = append(routes, Route{CIDR: entry, Target: tgt, Comment: rl.ID})
		}
	}

	// 3) Anti-loop bypass routes: a tunnel's own server IP must egress via ISP, never back
	// into the tunnel (mirrors the OpenWrt pbr bypass).
	for _, ip := range bypass {
		routes = append(routes, Route{CIDR: ip, Target: RouteTarget{Iface: "ISP"}, Comment: "wr_bypass"})
	}

	cmds, err := RouteCommands(routes)
	if err != nil {
		return nil, err
	}
	// One line per route identity (destination and target). The same destination reaches here twice
	// from two lists with one exit, from one prefix written two ways, and from two endpoints on one
	// server (the bypass). NDM holds one route for it, so the first line stands and its comment with
	// it. Sent twice, the batch was refused as an invalid plan (two endpoints on one server could
	// never be applied), and where the lines differed only by comment the second replaced the first on
	// the router, the read-back missed it, and the cleanup that followed was refused whole over its
	// two identical removals: the tunnels, the routes and the raised default route all stayed.
	cmds = uniqueRoutes(cmds)
	// The NDM batch has a hard command ceiling, and a plan over it is rejected wholesale with
	// "invalid plan" — a message that says nothing about the feed that caused it. Say it here, where
	// the number and the name are still in hand.
	if len(cmds) > MaxNativeRouteCommands {
		return nil, fmt.Errorf("this profile needs %d native static routes, over the %d this router accepts in one batch — the kernel policy plane (ipset) carries lists of that size; install it, or shorten the lists",
			len(cmds), MaxNativeRouteCommands)
	}
	plan.Routes = cmds
	return plan, nil
}

// MaxNativeRouteCommands mirrors the executor's per-batch command ceiling, minus room for the
// interface blocks and the priority ladder that share it.
const MaxNativeRouteCommands = 3500

// needsCompatibilityRouting reports when native NDM static routes cannot represent every active
// routing/DNS semantic. It is intentionally conservative: false means the native plan is complete;
// true keeps native connections but moves the complete routing policy into one compatibility TUN.
// needsCompatibilityRouting is the decision; compatibilityReason is the same walk, returning WHY.
// One function, so the sentence the panel shows can never drift from the branch Apply takes.
func needsCompatibilityRouting(p *model.Profile, planes RoutePlanes) bool {
	return len(compatibilityReasons(p, planes)) > 0
}

// ListsMissDevices reports that p sends something past the router's own routes and no kernel plane is
// there to carry it: then every list and rule goes with the core's TUN, which NDM routes nothing into, or
// one names a proxy connection, which NDM has no interface for. planes.ListsViaIpset must be false.
func ListsMissDevices(p *model.Profile, planes RoutePlanes) bool {
	if p == nil {
		return false
	}
	all := needsCompatibilityRouting(p, planes)
	misses := func(outbound string) bool {
		if outbound == "" || outbound == model.OutboundDirect {
			return false
		}
		e := p.EndpointByID(outbound)
		return all || e != nil && !e.IsExternal() && !planes.deviceOnly(e.ID) && !nativeIface(e)
	}
	return slices.ContainsFunc(p.RoutingLists, func(l model.RoutingList) bool { return l.Enabled && misses(l.Outbound) }) ||
		slices.ContainsFunc(p.Rules, func(r model.Rule) bool { return !r.Disabled && misses(r.Outbound) })
}

func compatibilityReasons(p *model.Profile, planes RoutePlanes) []string {
	domainsViaDNSMasq := planes.DomainsViaDNSMasq
	var reasons []string
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Disabled {
			continue
		}
		// A default rule with no matchers says "everything goes here", and KeeneticOS says that with
		// the global-connection ladder (defaultRouteLadder) — no core involved, provided what it
		// points at is something this backend can route to.
		if ruleIsPlainDefault(r) && outboundIsNativelyRoutable(p, r.Outbound, planes) {
			continue
		}
		reasons = append(reasons, fmt.Sprintf("rule %q is not a plain default to a natively routable exit", r.ID))
	}
	// A group does not pull in the core by itself. "The fastest of five" is not a static route only
	// in its CHOICE: at any instant the group is one member, and
	// failing over is re-pointing its routes — which is Compile plus the daemon's election, not a
	// proxy core. So only a group this backend cannot resolve on its own still needs one.
	for gi := range p.Groups {
		if !groupIsNativelyRoutable(p, &p.Groups[gi], planes) {
			reasons = append(reasons, fmt.Sprintf("group %q holds a member this router cannot route to natively", p.Groups[gi].ID))
		}
	}
	reasons = append(reasons, dnsPlaneCoreReasons(p, planes)...)
	for i := range p.RoutingLists {
		list := &p.RoutingLists[i]
		if !list.Enabled {
			continue
		}
		if list.Source != "" || list.ScopeMode == "only" || list.ScopeMode == "except" {
			reasons = append(reasons, fmt.Sprintf("routing list %q ships as a sing-box rule-set or is scoped to specific devices", list.ID))
		}
		// Pointing a list at a group is only unrepresentable when the GROUP is: a natively routable
		// one resolves to a member's interface, which is an ordinary static route (see targetFor).
		if g := p.GroupByID(list.Outbound); g != nil && !groupIsNativelyRoutable(p, g, planes) {
			reasons = append(reasons, fmt.Sprintf("routing list %q points at a group this router cannot route to natively", list.ID))
		}
		// A list into a device NDM does not own is a static route NDM cannot write. The ipset plane
		// routes by device and carries it; without that plane only the core can.
		if planes.Userspace[list.Outbound] != "" && !planes.ListsViaIpset {
			reasons = append(reasons, fmt.Sprintf("routing list %q points at connection %q, which runs on WayHop's userspace AmneziaWG, and no kernel policy plane is wired", list.ID, list.Outbound))
		}
		if planes.Foreign[list.Outbound] != "" && !planes.ListsViaIpset {
			reasons = append(reasons, fmt.Sprintf("routing list %q points at connection %q, a tunnel run outside KeeneticOS, and no kernel policy plane is wired", list.ID, list.Outbound))
		}
		// An access policy is reached by its firewall mark, and NDM has no static route that sets one:
		// the ipset plane marks the list's destinations, and without it only the core can, on its own
		// connections.
		if name, ok := model.NDMPolicyName(list.Outbound); ok && !planes.ListsViaIpset {
			reasons = append(reasons, fmt.Sprintf("routing list %q points at access policy %q, and no kernel policy plane is wired", list.ID, name))
		}
		// A fetched domain feed is carried by the resolver plane, exactly like a typed name — and it
		// needs that plane present for the same reason. Without it the list would route nothing and
		// say nothing, so the core takes the whole policy instead.
		if (list.DomainSource != "" || len(list.DomainCache) > 0) && !domainsViaDNSMasq {
			reasons = append(reasons, fmt.Sprintf("routing list %q carries a domain feed and no resolver plane is wired", list.ID))
		}
		for _, entry := range list.Manual {
			entry = strings.TrimSpace(entry)
			if _, err := netip.ParseAddr(entry); err == nil {
				continue
			}
			if _, err := netip.ParsePrefix(entry); err != nil {
				// A name. The kernel plane carries it through the resolver when one is wired;
				// otherwise it is unroutable here and the core has to take the whole policy.
				if !domainsViaDNSMasq {
					// One sentence per list, not per name: a list of forty typed names would
					// otherwise repeat the same reason forty times.
					reasons = append(reasons, fmt.Sprintf("routing list %q carries a domain name and no resolver plane is wired", list.ID))
					break
				}
			}
		}
	}
	return reasons
}

// GlobalPriorityStep spaces the ladder. Wide enough that the router's own numbers (which land on
// fractions of 65535) never collide with ours, small enough that several members still fit above the
// WAN.
//
// Exported because anything that RE-POINTS a ladder Compile laid out has to use the same spacing, or
// the two produce different numbers for the same intent and start fighting over which member is on
// top. internal/server/failovernative.go carried its own copy of the value with a comment claiming
// the two "can never drift into fighting each other" — two independent constants are exactly a thing
// that can drift, and a claim a compiler does not check is a wish.
const GlobalPriorityStep = 512

// ruleIsPlainDefault reports a rule that says only "everything goes here". Any matcher — destination,
// source, port — is a selection the static plane cannot make, and belongs to the core or the ipset
// plane; this is the one rule shape that is just a default route.
func ruleIsPlainDefault(r *model.Rule) bool {
	return r.Default &&
		len(r.Domain) == 0 && len(r.DomainSuffix) == 0 && len(r.GeoSite) == 0 && len(r.GeoIP) == 0 &&
		len(r.IPCIDR) == 0 && len(r.Port) == 0 && len(r.SourceIPCIDR) == 0 &&
		len(r.SourceMAC) == 0 && len(r.SourceIface) == 0 && len(r.SourcePort) == 0
}

// outboundIsNativelyRoutable answers, for a default rule's target, whether KeeneticOS can carry it
// without a proxy core. `direct` already is the default route. `block` is not a ladder — dropping
// everything is a firewall statement, not a connection priority — and neither is a group with a kill
// switch, whose whole point is that traffic must NOT fall back to the open WAN when its members die.
func outboundIsNativelyRoutable(p *model.Profile, tag string, planes RoutePlanes) bool {
	switch tag {
	case model.OutboundDirect, "":
		return true
	case model.OutboundBlock:
		return false
	}
	if e := p.EndpointByID(tag); e != nil {
		// The ladder is `ip global` on an NDM interface: a device NDM does not own has none.
		return e.Enabled && !planes.deviceOnly(e.ID) && (e.IsExternal() || nativeIface(e))
	}
	if g := p.GroupByID(tag); g != nil {
		return !g.KillSwitch && groupIsNativelyRoutable(p, g, planes)
	}
	return false
}

// defaultRouteLadder expresses an enabled, matcher-less default rule the way KeeneticOS expresses
// one: by raising the interfaces that should carry everything above the connection carrying it now.
//
// This is why a native default route needs no static 0.0.0.0/0 and no anti-loop bypass. NDM owns the
// default route and keeps each tunnel's own peer traffic on the underlying WAN — which matters here
// because an adopted tunnel's peer is often a HOSTNAME (for example `exit.example.net:51820`), so there is no
// address to write a bypass route to in the first place.
//
// The whole group goes on the ladder, elected member on top, in the operator's order: when the top
// one drops, the router's own connection failover walks to the next member instead of falling to the
// WAN. Every value we overwrite is recorded in GlobalPriorityWas so a rollback restores the router's
// own ordering rather than leaving ours behind.
func defaultRouteLadder(p *model.Profile, plan *Plan, opt CompileOptions, groupIface map[string]string) error {
	var rule *model.Rule
	for i := range p.Rules {
		if !p.Rules[i].Disabled && ruleIsPlainDefault(&p.Rules[i]) {
			rule = &p.Rules[i]
			break
		}
	}
	if rule == nil || rule.Outbound == model.OutboundDirect || rule.Outbound == "" {
		return nil // nothing to raise: the WAN already holds the default route
	}

	// Targets, best first. A group brings its whole membership so the ladder has depth.
	var targets []string
	if g := p.GroupByID(rule.Outbound); g != nil {
		if elected := plan.GroupMember[g.ID]; elected != "" {
			targets = append(targets, elected)
		}
		for _, m := range g.Members {
			if m != plan.GroupMember[g.ID] {
				targets = append(targets, m)
			}
		}
	} else {
		targets = append(targets, rule.Outbound)
	}
	var ifaces []string
	for _, id := range targets {
		if iface, ok := plan.IfaceFor[id]; ok {
			ifaces = append(ifaces, iface)
		}
	}
	if len(ifaces) == 0 {
		if iface, ok := groupIface[rule.Outbound]; ok {
			ifaces = []string{iface}
		} else {
			return fmt.Errorf("default rule %q: outbound %q has no interface this backend can route to", rule.ID, rule.Outbound)
		}
	}

	// Without the router's own numbers there is nothing to be higher THAN, and a guessed ladder is a
	// guessed default route. Refuse instead: the caller falls back to the core path.
	if len(opt.GlobalPriorityNow) == 0 {
		return fmt.Errorf("default rule %q: no observed `ip global` priorities; cannot place a native default route", rule.ID)
	}
	ours := make(map[string]bool, len(ifaces))
	for _, iface := range ifaces {
		ours[iface] = true
	}
	// The ceiling is the highest number that is the ROUTER'S. An interface the previous plan raised
	// and this one does not still reads that plan's number here (its restore is sent after this
	// ladder), and it counts as what the restore puts back.
	ceiling := 0
	standing := map[int]bool{}
	// routerTop and routerFloor span the connections WayHop has never raised: the router's own.
	routerTop, routerFloor := 0, 0
	for iface, prio := range opt.GlobalPriorityNow {
		if ours[iface] {
			continue
		}
		if after, raised := opt.RaisedBefore[iface]; raised {
			standing[prio] = true
			prio = after
		} else if prio > 0 {
			if prio > routerTop {
				routerTop = prio
			}
			if routerFloor == 0 || prio < routerFloor {
				routerFloor = prio
			}
		}
		if prio > ceiling {
			ceiling = prio
		}
	}
	top := ceiling + GlobalPriorityStep*len(ifaces)
	// Never the number such an interface still holds while this ladder is written: two interfaces on
	// one priority, for the moment before the restore, is a default route nobody chose.
	for clash := true; clash; {
		clash = false
		for i := range ifaces {
			if standing[top-GlobalPriorityStep*i] {
				top, clash = top+GlobalPriorityStep, true
				break
			}
		}
	}
	if top > 65535 {
		return fmt.Errorf("default rule %q: no room above the current global priorities (ceiling %d)", rule.ID, ceiling)
	}
	plan.GlobalPriority = map[string]int{}
	plan.GlobalPriorityWas = map[string]int{}
	plan.GlobalPriorityOwn = map[string]int{}
	last := routerFloor - 1
	for i, iface := range ifaces {
		plan.GlobalPriority[iface] = top - GlobalPriorityStep*i
		plan.GlobalPriorityWas[iface] = opt.GlobalPriorityNow[iface]
		// An interface this plan creates has no number of the router's: its own block sets one, and
		// that is what it goes back to (StaleGlobalPriorityBlocks).
		if _, created, _ := blockGlobalPriority(plan.Interfaces, iface); created {
			continue
		}
		// The router's own number: what the previous plan would have put back when that plan raised
		// the interface too, else what the router shows today.
		own, known := opt.RaisedBefore[iface]
		if !known {
			own, known = opt.GlobalPriorityNow[iface]
		}
		if !known {
			continue
		}
		// Not a number at or above the router's own top connection: that is a raise, WayHop's own
		// left standing by an Apply nothing recorded, or a tunnel the operator had put above the WAN.
		// Put back, either would hold the default route after the rule went to `direct`. Such an
		// interface goes below every connection the router owns instead, the one place that cannot
		// take the default from them: the rule RoutingOffPriorities applies.
		if routerTop > 0 && own >= routerTop {
			if last < 1 {
				last = 1
			}
			own = last
			last--
		}
		plan.GlobalPriorityOwn[iface] = own
	}
	return nil
}

// dnsPlaneNeedsCore reports whether the DNS block asks for something only the proxy core can do.
//
// Having a DNS block is not enough: "manage DNS" must not mean "install sing-box" when every
// resolver in it goes out DIRECT and there are no rules, a configuration this router carries with
// its own dnsmasq and DoH. Two things genuinely need the core: a resolver whose queries
// must leave through a TUNNEL (the kernel plane routes packets by destination, and a resolver's
// detour is a statement about which exit its own traffic takes), and FakeIP, which is synthetic
// addressing that only the core can hand out and then match on.
func dnsPlaneNeedsCore(p *model.Profile) bool {
	return len(dnsPlaneCoreReasons(p, RoutePlanes{})) > 0
}

// nativeResolverTypes are the resolver types internal/dnsfwd speaks. "local" is the router's own
// resolver and needs no forwarder; DoQ and DoH3 are not implemented.
var nativeResolverTypes = map[string]bool{"https": true, "tls": true, "udp": true, "tcp": true}

// NativeResolverSpeaks reports whether WayHop's forwarder can carry a resolver of this type.
func NativeResolverSpeaks(t string) bool {
	return nativeResolverTypes[strings.ToLower(strings.TrimSpace(t))]
}

// NativeResolverCarriesDefault reports whether WayHop's forwarder can answer the DNS plane's clients:
// clients' queries go to the plane's default server (model.DNSSettings.DefaultServer, the one the core
// sent every unmatched query to), so that server must be one the forwarder speaks, named by address,
// direct or through a natively routable detour. why says what is missing when it cannot.
func NativeResolverCarriesDefault(p *model.Profile, planes RoutePlanes) (ok bool, why string) {
	if p == nil || p.DNS == nil {
		return false, "there is no DNS plane"
	}
	s := p.DNS.DefaultServer(false)
	if s == nil {
		return false, "the DNS plane has no enabled server"
	}
	tag := s.Tag
	if tag == "" {
		tag = s.Type
	}
	if !NativeResolverSpeaks(s.Type) {
		return false, fmt.Sprintf("its default server %q is of type %s", tag, s.Type)
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(s.Server)); err != nil {
		return false, fmt.Sprintf("its default server %q is named by hostname", tag)
	}
	switch d := strings.TrimSpace(s.Detour); {
	case d == "" || d == model.OutboundDirect:
	case detourNativelyRoutable(p, d, planes):
	default:
		return false, fmt.Sprintf("its default server %q resolves through %q", tag, d)
	}
	return true, ""
}

// detourNativelyRoutable reports whether a resolver's detour names something whose interface this
// backend knows without a core: an enabled kernel-native or external endpoint, or a group of those.
func detourNativelyRoutable(p *model.Profile, detour string, planes RoutePlanes) bool {
	if e := p.EndpointByID(detour); e != nil {
		return e.Enabled && (e.IsExternal() || nativeIface(e))
	}
	if g := p.GroupByID(detour); g != nil {
		return groupIsNativelyRoutable(p, g, planes)
	}
	return false
}

// DNSPlaneCoreReasons is dnsPlaneCoreReasons for a caller outside this backend: OpenWrt asks the same
// question of the same DNS block when WayHop's own resolver may answer its clients there too.
func DNSPlaneCoreReasons(p *model.Profile, planes RoutePlanes) []string {
	if p == nil {
		return nil
	}
	return dnsPlaneCoreReasons(p, planes)
}

// dnsPlaneCoreReasons names WHICH part of the DNS block asks for the core. A bare yes would leave the
// panel reciting the four things that might have caused it; where the DNS plane is the single reason
// sing-box runs at all, "an encrypted resolver, a fakeip plane, a detour, or a per-name rule" is a
// list to work through rather than an answer. Same walk as the decision, so the two cannot disagree.
func dnsPlaneCoreReasons(p *model.Profile, planes RoutePlanes) []string {
	if p.DNS == nil || !p.DNS.Enabled {
		return nil
	}
	var reasons []string
	if p.DNS.FakeIP {
		reasons = append(reasons, "the DNS plane uses fakeip, which only the core can synthesise")
	}
	// Serving clients means a loopback resolver dnsmasq forwards to: the core's DNS inbound, or
	// WayHop's own forwarder. Without either nothing would answer there.
	if p.DNS.ServeClients {
		if !planes.NativeResolver {
			reasons = append(reasons, "the DNS plane serves clients, and without WayHop's own resolver only the core can answer them")
		} else if ok, why := NativeResolverCarriesDefault(p, planes); !ok {
			reasons = append(reasons, "the DNS plane serves clients and WayHop's own resolver cannot answer them: "+why)
		} else if strings.TrimSpace(p.DNS.ClientSubnet) != "" {
			// WayHop's forwarder sends no client subnet (EDNS0 ECS); the core does. The address-family
			// strategy is no reason any more: the forwarder applies it to every reply (dnsfwd/strategy.go),
			// so an ipv4_only plane does not answer AAAA again (OPUS-D33).
			reasons = append(reasons, "the DNS plane sets a client subnet, which only the core applies")
		}
	}
	for i := range p.DNS.Servers {
		s := &p.DNS.Servers[i]
		if !s.Enabled {
			continue
		}
		// An ENCRYPTED resolver needs the core whatever its detour: dnsmasq speaks plain UDP/TCP and
		// nothing else, so DoH/DoT/DoQ exists on this router only if sing-box is running. Without
		// this check a profile asking for DoH would read "native only", the core would sit idle and
		// dnsmasq would answer in plaintext while the panel said the lookups were encrypted.
		tag := s.Tag
		if tag == "" {
			tag = s.Type
		}
		detour := strings.TrimSpace(s.Detour)
		direct := detour == "" || detour == model.OutboundDirect
		native := planes.NativeResolver && NativeResolverSpeaks(s.Type)
		if native && (model.IsEncryptedDNSType(s.Type) || !direct) {
			// Only WayHop's forwarder can carry this one, and it dials an address: a resolver named
			// by hostname would need the core's bootstrap resolver.
			if _, err := netip.ParseAddr(strings.TrimSpace(s.Server)); err != nil {
				reasons = append(reasons, fmt.Sprintf(
					"resolver %q names its server by hostname, and WayHop's own resolver needs an IP address", tag))
				continue
			}
		}
		if model.IsEncryptedDNSType(s.Type) && !native {
			reasons = append(reasons, fmt.Sprintf(
				"resolver %q is encrypted (%s) and dnsmasq speaks only plain UDP/TCP", tag, s.Type))
			continue
		}
		// It has no detour and no address, which the switch below would read as "direct", but its
		// resolvers are whatever the VPN server pushes, reached through the core's own tunnel.
		if model.IsVPNDNSType(s.Type) {
			reasons = append(reasons, fmt.Sprintf(
				"resolver %q asks the resolvers connection %q pushes, which only the core can reach", tag, strings.TrimSpace(s.Endpoint)))
			continue
		}
		switch {
		case direct:
		case native && detourNativelyRoutable(p, detour, planes):
		default:
			reasons = append(reasons, fmt.Sprintf(
				"resolver %q resolves through %q rather than direct", tag, strings.TrimSpace(s.Detour)))
		}
	}
	for i := range p.DNS.Rules {
		if !p.DNS.Rules[i].Disabled {
			// One sentence for the class: a per-name rule is resolver policy the core owns, and
			// twenty of them are still the same requirement.
			reasons = append(reasons, "a per-name DNS rule is resolver policy the core owns")
			break
		}
	}
	if len(p.WithListDNS().DNS.ListDNS()) > 0 {
		reasons = append(reasons, "a routing list looks up its names through its own exit, which only the core does")
	}
	return reasons
}

// groupIsNativelyRoutable reports whether every member of g is something this backend turns into an
// interface by itself — an adopted tunnel or a kernel-native one. A group of those needs no core:
// its routes are the member's routes. One member that is neither (a VLESS endpoint, a nested group)
// is enough to need the core, and it is that MEMBER that requires it, not the group.
func groupIsNativelyRoutable(p *model.Profile, g *model.Group, planes RoutePlanes) bool {
	if g == nil || len(g.Members) == 0 {
		return false
	}
	for _, m := range g.Members {
		e := p.EndpointByID(m)
		if e == nil || !e.Enabled {
			return false
		}
		// A member whose device NDM does not own - a userspace one, or a tunnel run outside
		// KeeneticOS - can neither go on the ladder nor take a static route.
		if planes.deviceOnly(e.ID) {
			return false
		}
		// External = an interface the router already runs; Compile adopts it ahead of the native
		// branch and hands it to no core. Same exemption gateEndpoint and PlanRequiresCore make.
		if e.IsExternal() {
			continue
		}
		if !nativeIface(e) {
			return false
		}
	}
	return true
}

// isUserspaceDevice reports whether iface is a device WayHop's userspace AmneziaWG runs.
func isUserspaceDevice(userspace map[string]string, iface string) bool {
	for _, device := range userspace {
		if device == iface {
			return true
		}
	}
	return false
}

// targetFor maps a model outbound tag to a route target: block→reject, direct/""→ISP, a native
// endpoint→its WireguardN, a failover group→the interface of the member it was compiled onto; a
// non-native/unknown outbound → (_, false).
func targetFor(outbound string, ifaceFor, groupIface map[string]string) (RouteTarget, bool) {
	switch outbound {
	case model.OutboundBlock:
		return RouteTarget{Reject: true}, true
	case model.OutboundDirect, "":
		return RouteTarget{Iface: "ISP"}, true
	}
	if iface, ok := ifaceFor[outbound]; ok {
		return RouteTarget{Iface: iface}, true
	}
	if iface, ok := groupIface[outbound]; ok {
		return RouteTarget{Iface: iface}, true
	}
	return RouteTarget{}, false
}

// Commands flattens the plan into the full ordered NDM command list (all interface blocks, the
// priority ladder, then the routes) — for preview/diff. The apply layer submits these over RCI
// /rci/parse.
func (p *Plan) Commands() []string {
	var out []string
	for _, block := range p.Interfaces {
		out = append(out, block...)
	}
	for _, block := range p.GlobalPriorityBlocks() {
		out = append(out, block...)
	}
	out = append(out, p.Routes...)
	return out
}

// GlobalPriorityBlocks renders the ladder as NDM command blocks — the same shape as Interfaces, and
// deliberately NOT stored there: an entry here edits one setting on an interface the ROUTER owns,
// while an Interfaces block describes an interface this plan owns and teardown removes with `no
// interface`. Filing a priority edit under the latter would make a rollback delete an adopted tunnel.
//
// Sorted by interface name so the batch, the diff and the verification are reproducible.
func (p *Plan) GlobalPriorityBlocks() [][]string { return priorityBlocks(p.GlobalPriority) }

// GlobalPriorityRestoreBlocks puts the router's own numbers back. This is what a rollback submits;
// without it an aborted apply would leave our ladder in place, silently owning the default route.
func (p *Plan) GlobalPriorityRestoreBlocks() [][]string { return priorityBlocks(p.GlobalPriorityWas) }

// StaleGlobalPriorityBlocks restores the interfaces the PREVIOUS plan raised and this one no longer
// does. It is the ladder's half of reconciliation.
//
// The ladder is not a resource with a `no` command: raising an interface overwrites a number the
// ROUTER owns, so nothing in TeardownCommands can undo it, and the rollback path only runs when an
// apply fails. Without this, a successful apply that stops pointing the default rule at a tunnel
// would leave the tunnel on top of the ladder: the default rule switched to `direct`, the apply
// reporting success, and every client still egressing through the tunnel. The panel would say one
// thing and the router do another, which is the failure this whole apply path exists to prevent.
//
// An interface the target raises again is NOT restored: the target's own ladder block overwrites it
// in the same batch, and restoring it first would be a pointless write and a moment of ambiguity
// about which interface holds the default.
func StaleGlobalPriorityBlocks(previous, target *Plan) [][]string {
	if previous == nil || len(previous.GlobalPriority) == 0 {
		return nil
	}
	stale := map[string]int{}
	release := releasePriorities(previous)
	for iface := range previous.GlobalPriority {
		if target != nil {
			if _, stillOurs := target.GlobalPriority[iface]; stillOurs {
				continue
			}
		}
		// An interface the previous plan created itself. Its recorded Was is not a number the router
		// chose: it is nothing at all (the interface did not exist when that ladder was compiled) or,
		// once a slot is kept across Applies, what an earlier Apply's ladder had raised it to,
		// and restoring that leaves the tunnel on top of the ladder holding the default route. A kept
		// interface goes back to the `ip global` its own block sets. One the target does not keep is
		// removed by the same reconcile, and a restore read back from an interface that is gone could
		// only fail the Apply.
		if _, created, _ := blockGlobalPriority(previous.Interfaces, iface); created {
			if target != nil {
				if own, _, set := blockGlobalPriority(target.Interfaces, iface); set {
					stale[iface] = own
				}
			}
			continue
		}
		// The router's own number (releasePriorities). Without any record there is no number to
		// write, and inventing one would be a guessed default route — the same refusal
		// defaultRouteLadder makes when it cannot see the router's own priorities.
		if own, known := release[iface]; known {
			stale[iface] = own
		}
	}
	return priorityBlocks(stale)
}

// RestoredPriorities is what each interface the plan raised reads once its ladder is taken down, by
// the same rules StaleGlobalPriorityBlocks restores with: an interface the plan created goes back to
// the `ip global` of its own block, any other to the number recorded before the raise. One with no
// record is left out. It is the next compile's CompileOptions.RaisedBefore. Pure.
func RestoredPriorities(plan *Plan) map[string]int {
	if plan == nil || len(plan.GlobalPriority) == 0 {
		return nil
	}
	out := releasePriorities(plan)
	for iface := range plan.GlobalPriority {
		if own, created, _ := blockGlobalPriority(plan.Interfaces, iface); created {
			out[iface] = own
		}
	}
	return out
}

// releasePriorities is the number each interface on the plan's ladder is given back when the ladder
// lets go of it: the router's own.
//
// A plan of this build carries it (GlobalPriorityOwn). A plan stored by an earlier one has only
// GlobalPriorityWas, what the interface read when the plan was compiled, and from the second Apply
// with the same default exit on that is the previous plan's raise. Which it is can be told from the
// plan alone: the ladder was placed one step above the highest connection outside it, so a number at
// or above that ceiling was no connection of the router's sitting below its top one. Such an
// interface gets the lowest numbers there are, in ladder order: its real number is lost, and the
// bottom is the one place that cannot take the default route from the router's own connections. An
// interface with no record at all is left out.
func releasePriorities(plan *Plan) map[string]int {
	out, lost := releaseRecords(plan)
	for i, iface := range lost {
		out[iface] = len(lost) - i
	}
	return out
}

// releaseRecords is releasePriorities without the invented numbers: the numbers the plan really
// holds, and, in ladder order, the interfaces whose record turned out to be a raise (lost). A caller
// that can see the router places those itself (RoutingOffPriorities).
func releaseRecords(plan *Plan) (out map[string]int, lost []string) {
	out = make(map[string]int, len(plan.GlobalPriority))
	ceiling := 0
	for _, prio := range plan.GlobalPriority {
		if ceiling == 0 || prio-GlobalPriorityStep < ceiling {
			ceiling = prio - GlobalPriorityStep
		}
	}
	var raised []string
	for iface := range plan.GlobalPriority {
		if own, known := plan.GlobalPriorityOwn[iface]; known {
			out[iface] = own
			continue
		}
		was, known := plan.GlobalPriorityWas[iface]
		switch {
		case !known:
		case was < ceiling:
			out[iface] = was
		default:
			raised = append(raised, iface)
		}
	}
	sort.Slice(raised, func(i, j int) bool {
		pi, pj := plan.GlobalPriority[raised[i]], plan.GlobalPriority[raised[j]]
		if pi != pj {
			return pi > pj
		}
		return raised[i] < raised[j]
	})
	return out, raised
}

// uniqueRoutes drops every route line whose identity (RouteKey) an earlier line already has.
func uniqueRoutes(lines []string) []string {
	seen := make(map[string]bool, len(lines))
	out := lines[:0:0]
	for _, line := range lines {
		if key := routeKey(line); !seen[key] {
			seen[key] = true
			out = append(out, line)
		}
	}
	return out
}

// blockGlobalPriority finds the Interfaces block for iface (found) and the `ip global` it sets (set).
func blockGlobalPriority(blocks [][]string, iface string) (priority int, found, set bool) {
	for _, block := range blocks {
		if len(block) == 0 || block[0] != "interface "+iface {
			continue
		}
		for _, line := range block[1:] {
			if value, ok := strings.CutPrefix(line, "ip global "); ok {
				n, err := strconv.Atoi(value)
				return n, true, err == nil
			}
		}
		return 0, true, false
	}
	return 0, false, false
}

func priorityBlocks(ladder map[string]int) [][]string {
	if len(ladder) == 0 {
		return nil
	}
	ifaces := make([]string, 0, len(ladder))
	for iface := range ladder {
		ifaces = append(ifaces, iface)
	}
	sort.Strings(ifaces)
	out := make([][]string, 0, len(ifaces))
	for _, iface := range ifaces {
		out = append(out, []string{"interface " + iface, "ip global " + strconv.Itoa(ladder[iface])})
	}
	return out
}

// PlanRequiresCore reports whether Compile would populate Plan.Singbox for this profile — that is,
// whether a Keenetic native apply materializes a sing-box core at all. It exists so the Apply review
// can ask the same question the executor answers instead of a differently-shaped one: the executor
// sets coreAction=ensure_absent exactly when Plan.Singbox is nil. generator.DatapathNativeOnly is
// the wrong question here: it hard-requires routing mode "fast", which is SeverityBlocked on a
// router without nftables, so on KeeneticOS it is never true and would block every Apply for want
// of a core the executor never starts.
//
// It deliberately lives beside needsCompatibilityRouting and nativeIface: the two branches below
// mirror Compile's own classification, and keeping them in one file is what stops them drifting.
func PlanRequiresCore(p *model.Profile, planes RoutePlanes) bool {
	return len(CoreReasons(p, planes)) > 0
}

// CoreReasons is PlanRequiresCore with its answer in words: every condition in this profile that
// pulls sing-box in, or nothing when the datapath is native end to end.
//
// Saying only THAT the core is part of the datapath, and not which part of the profile put it
// there, leaves "run this router without sing-box" as a goal nobody can act on. A typical case: IP
// lists, domain lists, a native group and a plain default rule are all carried natively, and the
// single thing keeping sing-box alive is the DNS plane. Naming it is the difference between a fact
// and a next step.
//
// Derived from the same walk the decision uses, never a second opinion about it.
func CoreReasons(p *model.Profile, planes RoutePlanes) []string {
	if p == nil {
		return nil
	}
	// Compatibility routing folds the complete policy into one sing-box TUN.
	reasons := compatibilityReasons(p, planes)
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		// Disabled endpoints are skipped by Compile's first statement and materialize nothing.
		if !e.Enabled {
			continue
		}
		// Compile adopts an already-live external interface ahead of the native/fallback branches
		// and never hands it to sing-box. Review cannot see the live AdoptInterfaces map, but an
		// enabled external endpoint whose NDM identity does not resolve is already refused by the
		// review.endpoint.external.keenetic_identity finding - unless it is a tunnel run outside
		// KeeneticOS (Foreign), which the Apply capture proves instead - so treating external as
		// core-free here cannot let an unrealizable plan through.
		if e.IsExternal() {
			continue
		}
		// Everything Compile does not recognise as kernel-native becomes a sing-box TUN.
		if !nativeIface(e) {
			name := e.Name
			if name == "" {
				name = e.ID
			}
			reasons = append(reasons, fmt.Sprintf("connection %q is not a kernel-native tunnel", name))
		}
	}
	return reasons
}
