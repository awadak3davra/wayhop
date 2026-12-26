package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

const (
	executionNativeArtifactSchemaV1 = 1
	executionNativeDeltaSchemaV1    = 1
)

var errExecutionNativeArtifact = errors.New("native execution artifact is invalid")

// executionNativeCaptureV1 contains read-only router evidence captured in the same host pass as the
// Apply. Desired endpoint Params never substitute for these ownership and device facts.
type executionNativeCaptureV1 struct {
	NetworkUCI        string              `json:"network_uci,omitempty"`
	FirewallUCI       string              `json:"firewall_uci,omitempty"`
	KeeneticConfigRev string              `json:"keenetic_config_rev,omitempty"`
	RouterProtos      netvpn.RouterProtos `json:"router_protos,omitempty"`
	FirewallZone      string              `json:"firewall_zone,omitempty"`
	AdoptInterfaces   map[string]string   `json:"adopt_interfaces,omitempty"`
	// AdoptNDMNames is Keenetic-only: endpoint ID → the NDM interface name that owns the adopted
	// kernel link. omitempty keeps an OpenWrt capture encoding byte-identically.
	AdoptNDMNames map[string]string `json:"adopt_ndm_names,omitempty"`
	// AdoptForeign is Keenetic-only: endpoint ID → the kernel device of an adopted tunnel run outside
	// KeeneticOS, proven to be no NDM interface's link (validKeeneticAdoptEvidence). omitempty keeps
	// every capture without one encoding byte-identically.
	AdoptForeign map[string]string `json:"adopt_foreign,omitempty"`
	// DomainsViaDNSMasq records that the resolver-backed domain path was available when this was
	// captured, so a replay compiles the same plan that was reviewed rather than one that quietly
	// needs a proxy core because the resolver went missing in between.
	DomainsViaDNSMasq bool `json:"domains_via_dnsmasq,omitempty"`
	// NativeResolver records that WayHop's own forwarder was to carry the DNS plane, for the same
	// reason: a replay must not start needing the core because the setting changed in between.
	NativeResolver     bool            `json:"native_resolver,omitempty"`
	OccupiedInterfaces map[string]bool `json:"occupied_interfaces,omitempty"`
	// GlobalPriorities is Keenetic-only: each interface's `ip global` priority as the running config
	// read it. A native default route is expressed by raising one above the rest, so the plan has to
	// be compiled against the router's own numbers — and captured, like everything else here, so a
	// replay produces the ladder that was reviewed rather than one built from numbers that moved.
	GlobalPriorities map[string]int `json:"global_priorities,omitempty"`
	// ListsViaIpset records that the kernel policy plane was carrying routing lists when this was
	// captured, so a replay compiles the same plan that was reviewed rather than one that suddenly
	// wants thousands of static routes because ipset went missing in between.
	ListsViaIpset bool `json:"lists_via_ipset,omitempty"`
	// NDMPolicies is Keenetic-only: the access policies by name → mark as `show ip policy` read them,
	// captured only when a routing list points at one. The kernel plane and the core are compiled
	// against these numbers, so they are recorded with the plan rather than re-read later: NDM may
	// renumber its policies, and a replay must route by the marks that were reviewed. omitempty keeps
	// every other capture encoding byte-identically.
	NDMPolicies map[string]uint32 `json:"ndm_policies,omitempty"`
	// AWGKernel is OpenWrt's HostFacts.AWGKernel with the evidence it was decided on (awgkernel.go), so
	// a replay compiles the UCI interfaces at the generation that was reviewed, and a later capture whose
	// probe fails can tell whether that generation still holds. nil on KeeneticOS, which keeps its
	// capture encoding byte-identically.
	AWGKernel *awgKernelCaptureV1 `json:"awg_kernel,omitempty"`
	// ndmPresent is Keenetic-only: the interface headers and route identities the running config
	// carried, for ownershipBaseline. Unexported, so never recorded with the artifact.
	ndmPresent map[string]bool
	// ndmPublicKeys is the matching `show interface` view. A committed block whose derived public key
	// differs now belongs to somebody else's replacement tunnel, not to the rollback union.
	ndmPublicKeys map[string]string
}

// executionNativeArtifactV1 is the compiled native plan plus the capture it was compiled from. It is
// credential-bearing (the plan carries interface keys) and lives only inside the apply-state record.
type executionNativeArtifactV1 struct {
	SchemaVersion int                      `json:"schema_version"`
	Capture       executionNativeCaptureV1 `json:"capture"`
	Plan          nativeplan.Plan          `json:"plan"`
}

// executionNativeDeltaV1 is the one replayable native program the adapter receives: the exact target
// plus the ownership-filtered removals derived from the previous applied plan.
type executionNativeDeltaV1 struct {
	SchemaVersion int                       `json:"schema_version"`
	Reconcile     nativeplan.Reconciliation `json:"reconcile"`
}

// buildExecutionNativeArtifactV1 compiles the native plan for desired against the captured router
// facts. previous is the last applied native plan (nil on a first Apply); only interfaces it created
// count as WayHop-owned, so an existing UCI section or NDM block that WayHop did not create is never
// updated or deleted.
func buildExecutionNativeArtifactV1(
	desired DesiredSnapshot,
	host HostSnapshotV1,
	capture executionNativeCaptureV1,
	previous *nativeplan.Plan,
) (executionNativeArtifactV1, error) {
	if desired.SchemaVersion != DesiredSnapshotSchemaV1 || host.SchemaVersion != HostSnapshotSchemaV1 ||
		(host.Platform == string(platform.OpenWrt) && capture.FirewallZone != desired.Config.NativeFirewallZone) ||
		(host.Platform == string(platform.Keenetic) &&
			(capture.FirewallZone != "" || capture.OccupiedInterfaces == nil ||
				!isLowerHexRevision(capture.KeeneticConfigRev, reviewSHA256HexLen))) {
		return executionNativeArtifactV1{}, errExecutionNativeArtifact
	}
	facts := nativeplan.HostFacts{
		Platform: platform.Platform(host.Platform), Capabilities: host.CapabilitySet,
		NetworkUCI: capture.NetworkUCI, FirewallUCI: capture.FirewallUCI,
		RouterProtos: cloneRouterProtos(capture.RouterProtos), FirewallZone: capture.FirewallZone,
		AdoptInterfaces:     cloneNativeInterfaces(capture.AdoptInterfaces),
		AdoptNDMNames:       cloneNativeInterfaces(capture.AdoptNDMNames),
		AdoptForeign:        cloneNativeInterfaces(capture.AdoptForeign),
		DomainsViaDNSMasq:   capture.DomainsViaDNSMasq,
		NativeResolver:      capture.NativeResolver,
		OwnedInterfaces:     nativeOwnershipFrom(previous),
		KeeneticOwnedBlocks: nativeplan.KeeneticOwnedBlocks(previous),
		KeeneticRaised:      nativeplan.KeeneticRaised(previous),
		PluginDevices:       nativePluginDevicesFrom(previous),
		OccupiedInterfaces:  cloneNativeInterfaceSet(capture.OccupiedInterfaces),
		GlobalPriorities:    cloneNativePriorities(capture.GlobalPriorities),
		ListsViaIpset:       capture.ListsViaIpset,
		AWGKernel:           capture.AWGKernel.generation(),
		ProbePort:           desired.Config.Ports.Probe(),
		ClashSecret:         desired.Config.Clash.Secret,
		CoreVersion:         executionCoreVersion(host),
		BlockQUIC:           desired.Config.BlockQUIC,
	}
	compiled, err := nativeplan.Compile(&desired.Profile, facts)
	if err != nil {
		// Both wrapped: the caller branches on the planner's typed refusals (MoveError), which a %v
		// would flatten into text.
		return executionNativeArtifactV1{}, fmt.Errorf("%w: %w", errExecutionNativeArtifact, err)
	}
	if compiled == nil {
		return executionNativeArtifactV1{}, fmt.Errorf("%w: the native planner returned no plan", errExecutionNativeArtifact)
	}
	artifact := executionNativeArtifactV1{
		SchemaVersion: executionNativeArtifactSchemaV1,
		Capture: executionNativeCaptureV1{
			NetworkUCI: capture.NetworkUCI, FirewallUCI: capture.FirewallUCI,
			KeeneticConfigRev: capture.KeeneticConfigRev,
			RouterProtos:      cloneRouterProtos(capture.RouterProtos), FirewallZone: capture.FirewallZone,
			AdoptInterfaces:    cloneNativeInterfaces(capture.AdoptInterfaces),
			AdoptNDMNames:      cloneNativeInterfaces(capture.AdoptNDMNames),
			AdoptForeign:       cloneNativeInterfaces(capture.AdoptForeign),
			DomainsViaDNSMasq:  capture.DomainsViaDNSMasq,
			NativeResolver:     capture.NativeResolver,
			OccupiedInterfaces: cloneNativeInterfaceSet(capture.OccupiedInterfaces),
			GlobalPriorities:   cloneNativePriorities(capture.GlobalPriorities),
			ListsViaIpset:      capture.ListsViaIpset,
			NDMPolicies:        cloneNDMPolicyMarks(capture.NDMPolicies),
			AWGKernel:          cloneAWGKernelCapture(capture.AWGKernel),
		},
		Plan: *compiled,
	}
	if artifact.Plan.Keenetic != nil {
		artifact.Plan.Keenetic.RunningConfigRev = capture.KeeneticConfigRev
		// The routes the operator already had, from the same running config the plan was compiled
		// against: never sent, never removed (keenetic.Plan.AdoptedRoutes).
		var previousKeenetic *keenetic.Plan
		if previous != nil {
			previousKeenetic = previous.Keenetic
		}
		var present func(string) bool
		if capture.ndmPresent != nil {
			present = func(identity string) bool { return capture.ndmPresent[identity] }
		}
		keenetic.AdoptRoutes(artifact.Plan.Keenetic, previousKeenetic, present)
	}
	return artifact, nil
}

// nativePluginDevicesFrom lists the devices WayHop's AmneziaWG engine ran endpoints on under the
// previous applied plan, which is what lets the planner see a move between that engine and the
// router's own AmneziaWG (nativeplan.MoveError).
func nativePluginDevicesFrom(previous *nativeplan.Plan) map[string]string {
	devices := make(map[string]string)
	if previous == nil {
		return devices
	}
	for _, decision := range previous.Decisions {
		if decision.Path == nativeplan.PathEnginePlugin && decision.EndpointID != "" && decision.Interface != "" {
			devices[decision.EndpointID] = decision.Interface
		}
	}
	return devices
}

// genericPluginDevices lists the AmneziaWG devices WayHop's own engine ran under a previous
// materialization that carried no native plan - the generic path, where an OpenWrt router lands when
// its native plan could not be compiled (one ByeDPI connection can do that). The router's own
// AmneziaWG creates the same device name, so taking such an endpoint native is the move the planner
// refuses within one Apply (nativeplan.MoveError); with no native previous it went unseen, and the
// new interface came up while the old plugin still held the link. The planner cannot be told: it
// would refuse even when another connection fails the native plan anyway and the Apply goes to the
// generic path again, where the plugin simply keeps running. materialize judges the move on a plan
// that compiled instead (enginePluginMoves).
func genericPluginDevices(m *executionMaterializationV1) map[string]string {
	devices := make(map[string]string)
	if m == nil || !m.known() || m.nativeTarget() != nil {
		return devices
	}
	for i := range m.Plugins {
		e := &m.Plugins[i].Endpoint
		if e.Engine != model.EngineAmneziaWG || e.ID == "" {
			continue
		}
		if iface := pbr.KernelIface(e); iface != "" {
			devices[e.ID] = iface
		}
	}
	return devices
}

// nativeOwnershipFrom lists the interfaces the previous applied plan created or managed. Only those
// may be updated or removed by a later Apply.
func nativeOwnershipFrom(previous *nativeplan.Plan) map[string]string {
	owned := make(map[string]string)
	if previous == nil {
		return owned
	}
	for _, decision := range previous.Decisions {
		switch decision.Path {
		case nativeplan.PathNativeCreate, nativeplan.PathNativeManage, nativeplan.PathNativeUpdate:
			if decision.EndpointID != "" && decision.Interface != "" {
				owned[decision.EndpointID] = decision.Interface
			}
		}
	}
	return owned
}

// buildExecutionNativeDeltaV1 reconciles the previous applied native plan (nil = WayHop owns no
// native state yet) with the freshly compiled target.
func buildExecutionNativeDeltaV1(
	previousPlan *nativeplan.Plan,
	target executionNativeArtifactV1,
	capabilities platform.CapabilitySet,
) (executionNativeDeltaV1, error) {
	if target.SchemaVersion != executionNativeArtifactSchemaV1 ||
		(target.Plan.Platform != platform.OpenWrt && target.Plan.Platform != platform.Keenetic) {
		return executionNativeDeltaV1{}, errExecutionNativeArtifact
	}
	delta, err := nativeplan.Reconcile(previousPlan, &target.Plan, capabilities,
		target.Capture.NetworkUCI, target.Capture.FirewallUCI)
	if err != nil {
		return executionNativeDeltaV1{}, fmt.Errorf("%w: %v", errExecutionNativeArtifact, err)
	}
	if target.Plan.Platform == platform.Keenetic && target.Capture.GlobalPriorities != nil {
		// Nothing to put back on an interface the operator has deleted since, or taken off the ladder: the
		// command would create an empty one in its place.
		delta.KeeneticPriorityRestore = slices.DeleteFunc(delta.KeeneticPriorityRestore, func(block []string) bool {
			_, ranked := target.Capture.GlobalPriorities[strings.TrimPrefix(block[0], "interface ")]
			return !ranked
		})
	}
	return executionNativeDeltaV1{
		SchemaVersion: executionNativeDeltaSchemaV1,
		Reconcile:     *delta,
	}, nil
}

// nativeBaselineFromMaterialization returns an owned copy of the native plan a materialization
// installed, or nil when it carried no native program.
func nativeBaselineFromMaterialization(materialization *executionMaterializationV1) *nativeplan.Plan {
	target := materialization.nativeTarget()
	if target == nil {
		return nil
	}
	encoded, err := json.Marshal(target)
	if err != nil {
		return nil
	}
	var owned nativeplan.Plan
	if err := json.Unmarshal(encoded, &owned); err != nil {
		return nil
	}
	return &owned
}

// keeneticPresentIdentities is the interface headers, route identities and route lines a running config
// carries.
func keeneticPresentIdentities(running string) map[string]bool {
	present := make(map[string]bool)
	for _, line := range normalizedNDMConfigLines(running) {
		switch {
		case strings.HasPrefix(line, "interface "):
			present[line] = true
		case strings.HasPrefix(line, "ip route "), strings.HasPrefix(line, "ipv6 route "):
			present[keenetic.RouteKey(line)] = true
			present[line] = true // for keenetic.ReclaimRoutes
		}
	}
	return present
}

// reclaimKeeneticRoutes is keenetic.ReclaimRoutes against a running config; one that could not be read
// changes nothing.
func reclaimKeeneticRoutes(plan *keenetic.Plan, running string, err error) *keenetic.Plan {
	if err != nil || strings.TrimSpace(running) == "" || plan == nil || len(plan.AdoptedRoutes) == 0 {
		return plan
	}
	present := keeneticPresentIdentities(running)
	return keenetic.ReclaimRoutes(plan, func(what string) bool { return present[what] })
}

// ownershipBaseline is what an Apply compiles its native removals against while a rollback is
// outstanding: the live revision's materialization, plus the committed revision's router-native
// objects that this Apply's capture still finds on the router. The live revision alone left out the
// committed interfaces, routes and ladder a failed Apply never retired (it stopped before its native
// commit) or that a failed rollback had already put back, and the next Apply left them on the router
// for good. Only what is present is added, so no removal is sent for something already gone. The
// kernel plane and the plugins stay the live revision's.
func ownershipBaseline(live, committed *executionMaterializationV1, capture *executionNativeCaptureV1) *executionMaterializationV1 {
	if !live.known() || !committed.known() || committed.nativeTarget() == nil || capture == nil {
		return live
	}
	theirs := committed.nativeTarget()
	union := nativeBaselineFromMaterialization(live) // a copy; nil when live has no native plan
	if union == nil {
		union = &nativeplan.Plan{Platform: theirs.Platform}
	}
	var present func(identity string) bool
	switch {
	case union.Platform != theirs.Platform:
		return live
	case theirs.Platform == platform.OpenWrt:
		uci := netvpn.ParseUCIShow(capture.NetworkUCI)
		present = func(identity string) bool { _, ok := uci[strings.TrimPrefix(identity, "interface ")]; return ok }
	case theirs.Platform == platform.Keenetic:
		present = func(identity string) bool { return capture.ndmPresent[identity] }
	default:
		return live
	}
	committedOwnership := make(map[string]bool)
	if theirs.Platform == platform.Keenetic && theirs.Keenetic != nil {
		for _, block := range theirs.Keenetic.Interfaces {
			if len(block) == 0 {
				continue
			}
			owned := present(block[0])
			if expected, keyed := exactKeeneticBlockPublicKey(block); keyed {
				current, observed := capture.ndmPublicKeys[block[0]]
				if observed && current != "" && (expected == "" || current != expected) {
					owned = false
				}
			}
			committedOwnership[block[0]] = owned
		}
	}
	added := false
	decided := make(map[string]bool, 2*len(union.Decisions))
	for _, d := range union.Decisions {
		decided["endpoint "+d.EndpointID], decided["interface "+d.Interface] = true, true
	}
	for _, d := range theirs.Decisions {
		managed := d.Path == nativeplan.PathNativeCreate || d.Path == nativeplan.PathNativeManage || d.Path == nativeplan.PathNativeUpdate
		owned, tracked := committedOwnership["interface "+d.Interface]
		if managed && d.Interface != "" && !decided["endpoint "+d.EndpointID] && !decided["interface "+d.Interface] &&
			present("interface "+d.Interface) && (!tracked || owned) {
			union.Decisions = append(union.Decisions, d)
			added = true
		}
	}
	if k := theirs.Keenetic; k != nil {
		if union.Keenetic == nil {
			union.Keenetic = &keenetic.Plan{}
		}
		u := union.Keenetic
		blocks := make(map[string]bool, len(u.Interfaces))
		for _, block := range u.Interfaces {
			if len(block) != 0 {
				blocks[block[0]] = true
			}
		}
		theirBlocks := make(map[string]bool)
		for _, block := range k.Interfaces {
			if len(block) != 0 && !blocks[block[0]] && committedOwnership[block[0]] {
				u.Interfaces = append(u.Interfaces, append([]string(nil), block...))
				theirBlocks[block[0]] = true
				added = true
			}
		}
		routes := make(map[string]bool, len(u.Routes))
		for _, route := range u.Routes {
			routes[keenetic.RouteKey(route)] = true
		}
		// A route the committed plan adopted is the operator's, not WayHop's to remove: it stays out of
		// the union, and the next compile finds it present and adopts it again.
		committedAdopted := k.AdoptedRouteSet()
		for _, route := range k.Routes {
			if key := keenetic.RouteKey(route); !routes[key] && !committedAdopted[key] && present(key) && committedRouteAllowed(route, committedOwnership) {
				u.Routes = append(u.Routes, route)
				added = true
			}
		}
		for iface, priority := range k.GlobalPriority {
			owned, tracked := committedOwnership["interface "+iface]
			if _, ours := u.GlobalPriority[iface]; ours || !present("interface "+iface) || (tracked && !owned) {
				continue
			}
			if u.GlobalPriority == nil {
				u.GlobalPriority = map[string]int{}
			}
			u.GlobalPriority[iface] = priority
			if was, known := k.GlobalPriorityWas[iface]; known {
				if u.GlobalPriorityWas == nil {
					u.GlobalPriorityWas = map[string]int{}
				}
				u.GlobalPriorityWas[iface] = was
			}
			if own, known := k.GlobalPriorityOwn[iface]; known {
				if u.GlobalPriorityOwn == nil {
					u.GlobalPriorityOwn = map[string]int{}
				}
				u.GlobalPriorityOwn[iface] = own
			}
			added = true
		}
		for endpoint, iface := range k.IfaceFor {
			if _, ours := u.IfaceFor[endpoint]; !ours && theirBlocks["interface "+iface] {
				if u.IfaceFor == nil {
					u.IfaceFor = map[string]string{}
				}
				u.IfaceFor[endpoint] = iface
			}
		}
	}
	out := *live
	if theirs.Platform == platform.OpenWrt && committed.Kernel.Action == ExecutionEnsurePresent {
		// The native union says nothing about ip rules left by the committed kernel plane. Include its
		// teardown too, or the next Apply leaves those rules behind (QA: OpenWrt stale ip rules).
		covered := make(map[string]bool, len(out.Kernel.Teardown))
		for _, command := range out.Kernel.Teardown {
			covered[command] = true
		}
		for _, command := range committed.Kernel.Teardown {
			if !covered[command] {
				out.Kernel.Teardown = append(out.Kernel.Teardown, command)
				covered[command] = true
				added = true
			}
		}
	}
	if !added {
		return live
	}
	native := executionNativeMaterializationV1{Delta: executionNativeDeltaV1{SchemaVersion: executionNativeDeltaSchemaV1}}
	if live.Native != nil {
		native = *live.Native
	}
	native.Delta.Reconcile = nativeplan.Reconciliation{Platform: union.Platform, Target: union}
	out.Native = &native
	return &out
}

// committedRouteAllowed rejects a committed route when its interface now has a different public key.
// Unkeyed interfaces and routes that name no committed keyed interface keep the old by-name behavior.
func committedRouteAllowed(route string, ownership map[string]bool) bool {
	for iface, owned := range ownership {
		if !owned && strings.Contains(route, " "+strings.TrimPrefix(iface, "interface ")+" ") {
			return false
		}
	}
	return true
}

func cloneRouterProtos(source netvpn.RouterProtos) netvpn.RouterProtos {
	if source == nil {
		return nil
	}
	result := make(netvpn.RouterProtos, len(source))
	for protocol, available := range source {
		result[protocol] = available
	}
	return result
}

func cloneNativeInterfaces(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	result := make(map[string]string, len(source))
	for endpoint, iface := range source {
		result[endpoint] = iface
	}
	return result
}

// cloneNativePriorities copies the observed `ip global` ladder, keeping nil as nil so a capture from
// a platform that has no such thing still encodes byte-identically.
func cloneNativePriorities(source map[string]int) map[string]int {
	if source == nil {
		return nil
	}
	result := make(map[string]int, len(source))
	for name, priority := range source {
		result[name] = priority
	}
	return result
}

// cloneNDMPolicyMarks copies the captured access-policy marks, keeping nil as nil.
func cloneNDMPolicyMarks(source map[string]uint32) map[string]uint32 {
	if source == nil {
		return nil
	}
	result := make(map[string]uint32, len(source))
	for name, mark := range source {
		result[name] = mark
	}
	return result
}

// withCommittedSlots is capture with the slots of the committed KeeneticOS tunnels taken, whether they are
// on the router now or not. A Test that edits or deletes a tunnel frees its slot; a second Test put a new
// tunnel there, and the rollback, which needs that slot for the saved tunnel, found it holding something
// else, left it, and reported the saved configuration restored with that tunnel missing and its routes
// going into the other one. The capture itself is not changed: it says what is there.
func withCommittedSlots(capture *executionNativeCaptureV1, committed *appliedRevision) *executionNativeCaptureV1 {
	if capture == nil || committed == nil || capture.OccupiedInterfaces == nil {
		return capture
	}
	plan := committed.Materialization.nativeTarget()
	if plan == nil || plan.Keenetic == nil || len(plan.Keenetic.Interfaces) == 0 {
		return capture
	}
	out := *capture
	out.OccupiedInterfaces = cloneNativeInterfaceSet(capture.OccupiedInterfaces)
	for _, block := range plan.Keenetic.Interfaces {
		if len(block) != 0 {
			out.OccupiedInterfaces[strings.TrimPrefix(block[0], "interface ")] = true
		}
	}
	return &out
}

func cloneNativeInterfaceSet(source map[string]bool) map[string]bool {
	if source == nil {
		return nil
	}
	result := make(map[string]bool, len(source))
	for name, present := range source {
		result[name] = present
	}
	return result
}
