// Package nativeplan chooses the router-native connection authority before any compatibility
// engine is considered. It is pure: callers must capture HostFacts and persist the returned secret
// plans inside the strict Apply transaction before an adapter may execute them.
package nativeplan

import (
	"fmt"
	"sort"
	"strings"

	"wayhop/internal/awg"
	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
	"wayhop/internal/util"
)

type Path string

const (
	PathNativeCreate  Path = "native_create"
	PathNativeManage  Path = "native_manage"
	PathNativeUpdate  Path = "native_update"
	PathNativeAdopt   Path = "native_adopt"
	PathCompatibility Path = "compatibility_addon"
	PathExternal      Path = "external_binding"
	// PathEnginePlugin is an endpoint WayHop's own engine plugin runs because the router's native
	// writer cannot carry it (see KeeneticUserspace): no native resource is created, updated or
	// removed for it, so it carries no native authority, and its Interface is the device the plugin
	// creates.
	PathEnginePlugin Path = "engine_plugin"
)

type EndpointDecision struct {
	EndpointID  string
	Protocol    model.Protocol
	Path        Path
	Interface   string
	Capability  string
	RollbackCap string
}

// HostFacts are captured, immutable inputs. OpenWrt snapshots must come from one observation;
// AdoptInterfaces must contain live, ownership-checked bindings rather than desired Params values.
type HostFacts struct {
	Platform        platform.Platform
	Capabilities    platform.CapabilitySet
	NetworkUCI      string
	FirewallUCI     string
	RouterProtos    netvpn.RouterProtos
	FirewallZone    string
	AdoptInterfaces map[string]string
	// AdoptNDMNames is the Keenetic-only companion to AdoptInterfaces: the NDM interface name
	// (`Wireguard0`) for the adopted kernel link (`nwg0`). Routes target the NDM name; the kernel
	// name is what the live-link probe uses. Captured, never derived.
	AdoptNDMNames map[string]string
	// AdoptForeign is the other Keenetic answer for an adopted kernel link: a tunnel run outside
	// KeeneticOS (Entware AmneziaWG), which no NDM interface owns. Its device is its route target
	// (see keenetic.CompileOptions.Foreign). An adopted endpoint is in exactly one of the two maps.
	AdoptForeign map[string]string
	// DomainsViaDNSMasq is captured, not assumed: it says this router has both the kernel plane and a
	// resolver able to populate its sets, which is what lets a domain list skip the compatibility core.
	DomainsViaDNSMasq bool
	// NativeResolver says WayHop's own forwarder carries the DNS plane (keenetic.CompileOptions).
	NativeResolver bool
	// OwnedInterfaces comes only from the authenticated previous native plan. A live UCI section
	// or deterministic wr_* name is not ownership evidence and must never authorize an update. With no such
	// plan (its record was lost) a section of that name that holds the endpoint's own private key is taken
	// over as if WayHop created it now: compileOpenWrtNativeEndpoint.
	OwnedInterfaces    map[string]string
	OccupiedInterfaces map[string]bool
	// KeeneticOwnedBlocks likewise comes only from the authenticated previous native plan (see the
	// function of that name): endpoint -> the NDM interface block that plan created for it, which an
	// unchanged endpoint keeps (keenetic.CompileOptions.OwnedBlocks). OpenWrt ignores it.
	KeeneticOwnedBlocks map[string][]string
	// KeeneticRaised comes from the authenticated previous native plan too: the interfaces its
	// default-route ladder raised, each with the `ip global` its restore puts back
	// (keenetic.CompileOptions.RaisedBefore).
	KeeneticRaised map[string]int
	// GlobalPriorities is the router's own `ip global` ladder (Keenetic). A default route is
	// expressed by raising an interface above whatever holds it today, so the plan is compiled
	// against these observed numbers rather than invented ones.
	GlobalPriorities map[string]int
	// ListsViaIpset: the kernel policy plane carries routing lists, so the NDM plane must not also
	// emit their destinations as static routes.
	ListsViaIpset bool
	// PluginDevices comes only from the authenticated previous plan: endpoint -> the device WayHop's
	// AmneziaWG engine ran it on. On OpenWrt that device and the native interface share one name, so
	// an endpoint moving from one to the other is refused (see MoveError).
	PluginDevices map[string]string
	// AWGKernel is the generation of the router's loaded AmneziaWG kernel module, captured with the
	// rest: awg.ProbeHost().Kernel, GenNone when the probe failed or found none, and on OpenWrt no
	// more than the netifd handler passes on (min with netvpn.HandlerAWGGeneration of
	// /lib/netifd/proto/amneziawg.sh). On OpenWrt it is what the UCI writer may write up to
	// (netvpn.AWGWriterGeneration): with a 3.0 or 3.1 module an AmneziaWG 3 connection runs as the
	// router's own interface instead of on WayHop's engine. The zero value keeps the writer at
	// generation 2, as before the module was asked. KeeneticOS ignores it: NDM's writer is
	// generation 2 whatever the module, held down by the firmware release instead
	// (KeeneticAWGGeneration, read from Capabilities).
	AWGKernel awg.Generation
	// ProbePort and ClashSecret are settings, not captured facts: the KeeneticOS fallback core is
	// assembled here rather than by the generator, and needs them for the probe inbound the per-exit
	// service check asks through (keenetic.FallbackOptions). OpenWrt ignores them.
	ProbePort   int
	ClashSecret string
	// CoreVersion is the detected sing-box, for the fallback core's version-gated options.
	CoreVersion string
	// BlockQUIC is the setting (config.BlockQUIC): the fallback core rejects QUIC from the TUNs NDM
	// routes into it, all of which lead to a tunnel.
	BlockQUIC bool
}

// Plan is credential-bearing. It must never be exposed through the public review DTO.
type Plan struct {
	Platform  platform.Platform
	Decisions []EndpointDecision
	OpenWrt   []netvpn.Plan
	// OpenWrtBindings put each engine-plugin device into the reviewed firewall zone, one per
	// PathEnginePlugin decision on OpenWrt.
	OpenWrtBindings []netvpn.DeviceBinding `json:",omitempty"`
	Keenetic        *keenetic.Plan
}

func Compile(profile *model.Profile, facts HostFacts) (*Plan, error) {
	if profile == nil {
		return nil, fmt.Errorf("native plan: profile is nil")
	}
	if err := profile.Validate(); err != nil {
		return nil, fmt.Errorf("native plan: invalid profile: %w", err)
	}
	switch facts.Platform {
	case platform.OpenWrt:
		return compileOpenWrt(profile, facts)
	case platform.Keenetic:
		return compileKeenetic(profile, facts)
	default:
		return nil, fmt.Errorf("native plan: platform %q is not a supported router backend", facts.Platform)
	}
}

func compileOpenWrt(profile *model.Profile, facts HostFacts) (*Plan, error) {
	plan := &Plan{Platform: platform.OpenWrt}
	userspace := OpenWrtUserspaceFor(profile, facts.Capabilities, facts.AWGKernel)
	existing := netvpn.ParseUCIShow(facts.NetworkUCI)
	claimedInterfaces := make(map[string]string)
	for _, endpoint := range profile.Endpoints {
		if !endpoint.Enabled {
			continue
		}
		protocol, native := netvpn.ProtoForModel(endpoint.Protocol)
		// A ByeDPI connection is core-carried whatever protocol it was stored with (see
		// compatibilityDecision), so a native-family value there must not send it to the writer.
		if !native || endpoint.Engine == model.EngineByeDPI {
			decision, err := compatibilityDecision(endpoint, facts.Capabilities)
			if err != nil {
				return nil, err
			}
			if decision.Path == PathExternal {
				decision.Interface = facts.AdoptInterfaces[endpoint.ID]
				if err := reserveInterface(claimedInterfaces, decision.Interface, endpoint.ID); err != nil {
					return nil, err
				}
			}
			plan.Decisions = append(plan.Decisions, decision)
			continue
		}
		if endpoint.IsExternal() || endpoint.Engine == model.EngineExternal {
			decision, err := adoptDecision(endpoint, facts, protocol)
			if err != nil {
				return nil, err
			}
			if err := reserveInterface(claimedInterfaces, decision.Interface, endpoint.ID); err != nil {
				return nil, err
			}
			plan.Decisions = append(plan.Decisions, decision)
			continue
		}
		if endpoint.Engine != model.EngineAmneziaWG && endpoint.Engine != model.EngineSingBox {
			return nil, fmt.Errorf("native plan: endpoint %q uses engine %q, which cannot materialize a native WireGuard-family interface", endpoint.ID, endpoint.Engine)
		}
		if lane, ok := userspace[endpoint.ID]; ok {
			decision, binding, err := compileOpenWrtUserspaceEndpoint(endpoint, lane, facts, existing)
			if err == nil {
				err = reserveInterface(claimedInterfaces, decision.Interface, endpoint.ID)
			}
			if err != nil {
				return nil, err
			}
			plan.Decisions = append(plan.Decisions, decision)
			plan.OpenWrtBindings = append(plan.OpenWrtBindings, binding)
			continue
		}
		decision, devicePlan, err := compileOpenWrtNativeEndpoint(endpoint, protocol, facts, existing)
		if err == nil {
			err = reserveInterface(claimedInterfaces, decision.Interface, endpoint.ID)
		}
		if err != nil {
			// EngineSingBox explicitly authorizes the compatibility addon. Native remains the
			// first choice, but a missing native writer or a profile shape the router cannot
			// represent losslessly (for example a sing-box-only WireGuard endpoint) must stay
			// on that addon instead of making the whole strict review unavailable. An endpoint
			// assigned to a native engine has granted no such fallback and still fails closed.
			if endpoint.Engine != model.EngineSingBox {
				return nil, err
			}
			decision, err = compatibilityDecision(endpoint, facts.Capabilities)
			if err != nil {
				return nil, err
			}
			plan.Decisions = append(plan.Decisions, decision)
			continue
		}
		plan.Decisions = append(plan.Decisions, decision)
		plan.OpenWrt = append(plan.OpenWrt, devicePlan)
	}
	canonicalize(plan)
	return plan, nil
}

// OpenWrtMakesWireGuard reports whether an Apply gives a plain WireGuard connection (engine sing-box, what
// an imported .conf becomes) an interface of OpenWrt's own, for a review that has no plan yet: what
// compileOpenWrtNativeEndpoint asks before it looks at the router's own configuration. The caller knows a
// firewall zone is named. Where this is false sing-box carries the connection (compatibilityDecision).
func OpenWrtMakesWireGuard(endpoint model.Endpoint, capabilities platform.CapabilitySet) bool {
	if endpoint.Engine != model.EngineSingBox || endpoint.Protocol != model.ProtoWireGuard || !endpoint.OwnsResource() {
		return false
	}
	for _, operation := range []platform.NativeOperation{platform.NativeCreate, platform.NativeRemove} {
		if requireCapability(capabilities, platform.NativeOperationCapabilityID(string(endpoint.Protocol), operation), endpoint.ID) != nil {
			return false
		}
	}
	_, err := netvpn.InterfaceFromEndpoint(endpoint, netvpn.InterfaceName(endpoint), netvpn.ProtoWireGuard)
	return err == nil
}

func compileOpenWrtNativeEndpoint(
	endpoint model.Endpoint,
	protocol netvpn.Proto,
	facts HostFacts,
	existing map[string]netvpn.AWGInterface,
) (EndpointDecision, netvpn.Plan, error) {
	if !endpoint.OwnsResource() {
		return EndpointDecision{}, netvpn.Plan{},
			fmt.Errorf("native plan: endpoint %q ownership is not writable", endpoint.ID)
	}
	name := netvpn.InterfaceName(endpoint)
	if device := facts.PluginDevices[endpoint.ID]; device != "" {
		return EndpointDecision{}, netvpn.Plan{}, &MoveError{EndpointID: endpoint.ID, Device: device, ToNative: true,
			Why: OpenWrtMoveReason(endpoint, facts.AWGKernel)}
	}
	operation := platform.NativeCreate
	path := PathNativeCreate
	current, found := existing[name]
	if found && facts.OwnedInterfaces[endpoint.ID] == name {
		operation = platform.NativeUpdate
		path = PathNativeUpdate
	} else if found && !holdsKeyOf(current, endpoint, name, protocol, facts.AWGKernel) {
		return EndpointDecision{}, netvpn.Plan{},
			fmt.Errorf("native plan: endpoint %q cannot update existing interface %q without authenticated ownership", endpoint.ID, name)
	}
	capability := platform.NativeOperationCapabilityID(string(endpoint.Protocol), operation)
	if err := requireCapability(facts.Capabilities, capability, endpoint.ID); err != nil {
		return EndpointDecision{}, netvpn.Plan{}, err
	}
	removeCapability := platform.NativeOperationCapabilityID(string(endpoint.Protocol), platform.NativeRemove)
	if err := requireCapability(facts.Capabilities, removeCapability, endpoint.ID); err != nil {
		return EndpointDecision{}, netvpn.Plan{}, fmt.Errorf("native plan: rollback authority: %w", err)
	}
	intended, err := netvpn.InterfaceFromEndpointFor(endpoint, name, protocol, facts.AWGKernel)
	if err != nil {
		return EndpointDecision{}, netvpn.Plan{}, fmt.Errorf("native plan: endpoint %q: %w", endpoint.ID, err)
	}
	if facts.FirewallZone == "" {
		return EndpointDecision{}, netvpn.Plan{},
			fmt.Errorf("native plan: endpoint %q requires an explicitly reviewed OpenWrt firewall zone", endpoint.ID)
	}
	devicePlan, err := netvpn.BuildPlanFor(
		intended, facts.RouterProtos, facts.FirewallZone, facts.NetworkUCI, facts.FirewallUCI,
	)
	if err != nil {
		return EndpointDecision{}, netvpn.Plan{}, fmt.Errorf("native plan: endpoint %q: %w", endpoint.ID, err)
	}
	return EndpointDecision{
		EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: path, Interface: name,
		Capability: capability, RollbackCap: removeCapability,
	}, devicePlan, nil
}

// holdsKeyOf reports that the router's interface runs on this endpoint's own private key: what WayHop wrote
// for it before the record of that Apply was lost.
func holdsKeyOf(current netvpn.AWGInterface, endpoint model.Endpoint, name string, protocol netvpn.Proto, kernel awg.Generation) bool {
	intended, err := netvpn.InterfaceFromEndpointFor(endpoint, name, protocol, kernel)
	return err == nil && intended.PrivateKey != "" && intended.PrivateKey == current.PrivateKey
}

func reserveInterface(claimed map[string]string, name, endpointID string) error {
	if err := netvpn.ValidInterfaceName(name); err != nil {
		return fmt.Errorf("native plan: endpoint %q has no safe captured interface: %w", endpointID, err)
	}
	if previous := claimed[name]; previous != "" && previous != endpointID {
		return fmt.Errorf("native plan: endpoints %q and %q claim the same interface %q", previous, endpointID, name)
	}
	claimed[name] = endpointID
	return nil
}

// ByeDPIOnKeenetic is why KeeneticOS cannot run a ByeDPI connection yet: beside NDM's own tunnels
// WayHop runs only the AmneziaWG engine plugins this plan hands it, and the KeeneticOS core
// (keenetic.SingboxFallback) has no outbound to a local SOCKS proxy, so nothing would start ciadpi or
// send a list to it. The planner refuses with it; the save gate and the review say the same.
const ByeDPIOnKeenetic = "ByeDPI is not available on KeeneticOS yet: WayHop's KeeneticOS backend neither starts ciadpi nor routes to it"

func compileKeenetic(profile *model.Profile, facts HostFacts) (*Plan, error) {
	plan := &Plan{Platform: platform.Keenetic}
	userspace := UserspaceDevices(KeeneticUserspace(profile, facts.Capabilities))
	claimedAdopted := make(map[string]string)
	for _, endpoint := range profile.Endpoints {
		if !endpoint.Enabled {
			continue
		}
		// Before the protocol, which a ByeDPI connection does not mean anything by.
		if endpoint.Engine == model.EngineByeDPI {
			return nil, fmt.Errorf("native plan: endpoint %q: %s; disable the connection", endpoint.ID, ByeDPIOnKeenetic)
		}
		_, native := netvpn.ProtoForModel(endpoint.Protocol)
		if !native {
			decision, err := compatibilityDecision(endpoint, facts.Capabilities)
			if err != nil {
				return nil, err
			}
			plan.Decisions = append(plan.Decisions, decision)
			continue
		}
		if endpoint.IsExternal() || endpoint.Engine == model.EngineExternal {
			decision, err := adoptDecision(endpoint, facts, netvpn.Proto(endpoint.Protocol))
			if err != nil {
				return nil, err
			}
			// KeeneticOS reuses a freed WireguardN slot, so a tunnel deleted and made again (a
			// firmware update that recreated it, say) leaves the old record and the new one both
			// pointing at one interface. The exact adapter refuses such a plan with no names in it;
			// say here which two connections and what to do.
			if err := reserveInterface(claimedAdopted, decision.Interface, endpoint.ID); err != nil {
				return nil, fmt.Errorf("%w: the router has one tunnel on that interface, so one of the two connections is a stale record; delete the one that is no longer on the router", err)
			}
			plan.Decisions = append(plan.Decisions, decision)
			continue
		}
		if endpoint.Engine != model.EngineAmneziaWG && endpoint.Engine != model.EngineSingBox {
			return nil, fmt.Errorf("native plan: endpoint %q uses engine %q, which cannot materialize a native WireGuard-family interface", endpoint.ID, endpoint.Engine)
		}
		// Native create/remove is destructive authority. Keep the Keenetic path aligned with
		// OpenWrt: an unrecognised future owner also fails closed because IsExternal only knows
		// ownership classes defined by this build, while OwnsResource is the actual authority gate.
		if !endpoint.OwnsResource() {
			return nil, fmt.Errorf("native plan: endpoint %q ownership is not writable", endpoint.ID)
		}
		// NDM cannot carry it, so WayHop's AmneziaWG engine does; this set holds every endpoint with
		// settings beyond NDM's writer, so none reaches the native branch below.
		if device := userspace[endpoint.ID]; device != "" {
			plan.Decisions = append(plan.Decisions, EndpointDecision{
				EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathEnginePlugin, Interface: device,
			})
			continue
		}
		capability := platform.NativeOperationCapabilityID(string(endpoint.Protocol), platform.NativeCreate)
		if err := requireCapability(facts.Capabilities, capability, endpoint.ID); err != nil {
			return nil, err
		}
		removeCapability := platform.NativeOperationCapabilityID(string(endpoint.Protocol), platform.NativeRemove)
		if err := requireCapability(facts.Capabilities, removeCapability, endpoint.ID); err != nil {
			return nil, fmt.Errorf("native plan: rollback authority: %w", err)
		}
		plan.Decisions = append(plan.Decisions, EndpointDecision{
			EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathNativeCreate,
			Capability: capability, RollbackCap: removeCapability,
		})
	}
	compiled, err := keenetic.Compile(profile, keenetic.CompileOptions{
		AdoptInterfaces:    cloneMap(facts.AdoptInterfaces),
		AdoptNDMNames:      cloneMap(facts.AdoptNDMNames),
		Foreign:            cloneMap(facts.AdoptForeign),
		DomainsViaDNSMasq:  facts.DomainsViaDNSMasq,
		NativeResolver:     facts.NativeResolver,
		GlobalPriorityNow:  cloneIntMap(facts.GlobalPriorities),
		RaisedBefore:       cloneIntMap(facts.KeeneticRaised),
		ListsViaIpset:      facts.ListsViaIpset,
		OccupiedInterfaces: cloneBoolMap(facts.OccupiedInterfaces),
		OwnedBlocks:        cloneBlocks(facts.KeeneticOwnedBlocks),
		Userspace:          userspace,
		AWGGeneration:      KeeneticAWGGeneration(facts.Capabilities),
		Fallback: keenetic.FallbackOptions{ProbePort: facts.ProbePort, ClashSecret: facts.ClashSecret,
			CoreVersion: facts.CoreVersion, BlockQUIC: facts.BlockQUIC},
	})
	if err != nil {
		return nil, fmt.Errorf("native plan: keenetic: %w", err)
	}
	for i := range plan.Decisions {
		decision := &plan.Decisions[i]
		compiledInterface := compiled.IfaceFor[decision.EndpointID]
		// An adopted decision arrives carrying the KERNEL name it was probed by, while Compile
		// assigns the NDM name its routes must use. Comparing the two namespaces would reject every
		// adopted endpoint, so the expectation is translated first; a decision that named a kernel
		// link whose NDM identity does not match is still refused.
		expected := decision.Interface
		if decision.Path == PathNativeAdopt {
			expected = facts.AdoptNDMNames[decision.EndpointID]
			// A tunnel run outside KeeneticOS has no NDM name: its routes name the device itself.
			if expected == "" {
				expected = facts.AdoptForeign[decision.EndpointID]
			}
		}
		if compiledInterface == "" || (expected != "" && expected != compiledInterface) {
			return nil, fmt.Errorf("native plan: Keenetic endpoint %q has no consistent compiled interface identity", decision.EndpointID)
		}
		// An adopted decision keeps the KERNEL link it was probed by. The NDM name its routes need
		// lives in the compiled plan's IfaceFor, which is where the route builder reads it; copying
		// it here instead would break every consumer that treats Decision.Interface as the live
		// interface — the execution capture compares it against the endpoint's own params, and a
		// namespace mismatch there fails the whole snapshot.
		if decision.Path != PathNativeAdopt {
			decision.Interface = compiledInterface
		}
	}
	plan.Keenetic = compiled
	canonicalize(plan)
	return plan, nil
}

// KeeneticRaised is HostFacts.KeeneticRaised for an authenticated previous plan.
func KeeneticRaised(previous *Plan) map[string]int {
	if previous == nil || previous.Platform != platform.Keenetic || previous.Keenetic == nil {
		return nil
	}
	return keenetic.RestoredPriorities(previous.Keenetic)
}

// KeeneticOwnedBlocks lists, per endpoint, the NDM interface block an authenticated Keenetic plan
// created for it: what the next compile may keep in place (HostFacts.KeeneticOwnedBlocks). Only a
// decision on a managed path counts; an adopted or external interface is never WayHop's to keep.
func KeeneticOwnedBlocks(previous *Plan) map[string][]string {
	owned := make(map[string][]string)
	if previous == nil || previous.Platform != platform.Keenetic || previous.Keenetic == nil {
		return owned
	}
	blocks := make(map[string][]string, len(previous.Keenetic.Interfaces))
	for _, block := range previous.Keenetic.Interfaces {
		if len(block) != 0 {
			blocks[block[0]] = block
		}
	}
	for _, decision := range previous.Decisions {
		if !nativeManagedPath(decision.Path) || decision.EndpointID == "" || decision.Interface == "" {
			continue
		}
		if block, ok := blocks["interface "+decision.Interface]; ok {
			owned[decision.EndpointID] = append([]string(nil), block...)
		}
	}
	return owned
}

func adoptDecision(endpoint model.Endpoint, facts HostFacts, _ netvpn.Proto) (EndpointDecision, error) {
	legacyOpenWrtExternal := facts.Platform == platform.OpenWrt &&
		endpoint.Engine == model.EngineExternal && endpoint.Owner == model.OwnerWayHop
	if !endpoint.IsExternal() && !legacyOpenWrtExternal {
		return EndpointDecision{}, fmt.Errorf("native plan: endpoint %q requires explicit external ownership before adoption", endpoint.ID)
	}
	name := facts.AdoptInterfaces[endpoint.ID]
	if err := netvpn.ValidInterfaceName(name); err != nil {
		return EndpointDecision{}, fmt.Errorf("native plan: endpoint %q has no captured adoptable interface: %w", endpoint.ID, err)
	}
	capability := platform.NativeOperationCapabilityID(string(endpoint.Protocol), platform.NativeAdopt)
	if err := requireCapability(facts.Capabilities, capability, endpoint.ID); err != nil {
		return EndpointDecision{}, err
	}
	return EndpointDecision{
		EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathNativeAdopt,
		Interface: name, Capability: capability,
	}, nil
}

func compatibilityDecision(endpoint model.Endpoint, capabilities platform.CapabilitySet) (EndpointDecision, error) {
	if endpoint.Engine == model.EngineExternal || endpoint.IsExternal() {
		return EndpointDecision{EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathExternal}, nil
	}
	protocol := endpoint.Protocol
	switch endpoint.Engine {
	case model.EngineSingBox:
	case model.EngineByeDPI:
		// ciadpi is a local SOCKS proxy the plugin manager runs, and the core reaches it through a
		// SOCKS outbound: the core and its SOCKS client carry it, which is what the save gate asks
		// for (endpointCapabilityRequirements). Its stored protocol is not semantic.
		protocol = model.ProtoSOCKS
	default:
		return EndpointDecision{}, fmt.Errorf("native plan: endpoint %q protocol %q has no native path and engine %q is not a supported addon", endpoint.ID, endpoint.Protocol, endpoint.Engine)
	}
	if err := requireCapability(capabilities, platform.CapEngineSingbox, endpoint.ID); err != nil {
		return EndpointDecision{}, err
	}
	protocolCapability := platform.CapProtocolPrefix + string(protocol)
	if err := requireCapability(capabilities, protocolCapability, endpoint.ID); err != nil {
		return EndpointDecision{}, err
	}
	return EndpointDecision{
		EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathCompatibility,
		Capability: protocolCapability,
	}, nil
}

// MoveError is an OpenWrt endpoint that would change hands within one Apply between the router's own
// AmneziaWG and WayHop's userspace engine. Both run it on a device of the same name (util.AWGIface),
// and the executor starts the plugins after the native prepare and removes native interfaces at the
// commit: netifd's teardown of the old interface would delete the plugin's new TUN by that name, and
// a new native interface cannot be created while the old TUN still holds it. Refused, with the way
// round it: two Applies, one without the connection and one with it.
//
// One such move comes with no change to the profile at all: an AmneziaWG 3 connection the engine ran
// because the router's kernel module was too old, after that module is upgraded to a generation that
// carries it. Why says so, so the refusal names the upgrade rather than leaving the operator to wonder
// what they changed.
type MoveError struct {
	EndpointID string
	Device     string
	ToNative   bool   // the engine ran it and OpenWrt's own AmneziaWG would now; false is the other way
	Why        string // what made the move, when it is not the operator's own change (OpenWrtMoveReason)
}

func (e *MoveError) Error() string {
	from, to := "OpenWrt's own AmneziaWG", "WayHop's userspace AmneziaWG"
	if e.ToNative {
		from, to = to, from
	}
	why := ""
	if e.Why != "" {
		why = " (" + e.Why + ")"
	}
	return fmt.Sprintf("native plan: endpoint %q would move from %s to %s in one Apply%s, and both run it on device %s; "+
		"switch the connection off and apply, then switch it on and apply again - it carries no traffic between the two",
		e.EndpointID, from, to, why, e.Device)
}

// OpenWrtMoveReason says why an OpenWrt AmneziaWG connection that WayHop's engine ran at the last Apply
// would now be the router's own: its settings are beyond the UCI writer's baseline generation, and
// the router's kernel module now carries them. "" when that is not the reason - a connection set back
// to Automatic moves because the operator said so. The planner puts it in MoveError; the review can
// show the same words beside its own account of the move.
func OpenWrtMoveReason(endpoint model.Endpoint, kernel awg.Generation) string {
	if endpoint.Protocol != model.ProtoAmneziaWG || endpoint.AWGUserspace ||
		len(BeyondNative(endpoint, platform.OpenWrt)) == 0 ||
		len(BeyondNativeFor(endpoint, platform.OpenWrt, kernel)) != 0 {
		return ""
	}
	return "the router's AmneziaWG kernel module is generation " + kernel.String() +
		", so OpenWrt's own AmneziaWG now carries its AmneziaWG " + awg.Need(endpoint.Params).String() + " settings"
}

// Userspace is UserspaceFor with no kernel module generation known: the native writers at their
// baselines.
func Userspace(profile *model.Profile, p platform.Platform, capabilities platform.CapabilitySet) map[string]UserspaceEndpoint {
	return UserspaceFor(profile, p, capabilities, awg.GenNone)
}

// UserspaceFor is the userspace-lane set for the platform - KeeneticUserspace or OpenWrtUserspaceFor -
// and empty for a platform with no native plan. kernel is HostFacts.AWGKernel: the review must ask
// with the generation the planner compiles with, or the two disagree about where a connection runs.
func UserspaceFor(profile *model.Profile, p platform.Platform, capabilities platform.CapabilitySet, kernel awg.Generation) map[string]UserspaceEndpoint {
	switch p {
	case platform.Keenetic:
		return KeeneticUserspace(profile, capabilities)
	case platform.OpenWrt:
		return OpenWrtUserspaceFor(profile, capabilities, kernel)
	}
	return map[string]UserspaceEndpoint{}
}

// UserspaceLane is UserspaceFor asked of one endpoint: whether Compile runs it on WayHop's AmneziaWG
// engine (PathEnginePlugin) rather than on the router's own, and why. Each endpoint's place in the set
// depends on it alone, so this is the planner's answer for the profile it will be part of. The save
// check asks it of a connection the router's own AmneziaWG cannot create: one the planner
// hands to the engine is not refused for want of a native operation it never uses.
func UserspaceLane(endpoint model.Endpoint, p platform.Platform, capabilities platform.CapabilitySet, kernel awg.Generation) (UserspaceEndpoint, bool) {
	u, ok := UserspaceFor(&model.Profile{Endpoints: []model.Endpoint{endpoint}}, p, capabilities, kernel)[endpoint.ID]
	return u, ok
}

// OpenWrtUserspace is OpenWrtUserspaceFor with no kernel module generation known: the UCI writer at
// generation 2, as before it asked the module.
func OpenWrtUserspace(profile *model.Profile, capabilities platform.CapabilitySet) map[string]UserspaceEndpoint {
	return OpenWrtUserspaceFor(profile, capabilities, awg.GenNone)
}

// OpenWrtUserspaceFor is the set of AmneziaWG endpoints OpenWrt runs on WayHop's own engine next to its
// native tunnels: settings beyond what the UCI writer carries with this kernel module (kernel, see
// HostFacts.AWGKernel), or a connection set to run on amneziawg-go, on a router whose native AmneziaWG
// would otherwise take them. Without a usable native AmneziaWG the endpoint is not in the set - the
// capability refusal hands the whole profile to the generic path, where the plugin runs it anyway (on
// amneziawg-go when it is set to). The planner decides by this set and the review explains by it.
//
// With a 3.1 module nothing but the operator's choice puts a connection here: every setting a
// connection can carry is one the router's own interface carries.
func OpenWrtUserspaceFor(profile *model.Profile, capabilities platform.CapabilitySet, kernel awg.Generation) map[string]UserspaceEndpoint {
	out := map[string]UserspaceEndpoint{}
	if profile == nil {
		return out
	}
	for _, endpoint := range profile.Endpoints {
		if !endpoint.Enabled || endpoint.Engine != model.EngineAmneziaWG || !endpoint.OwnsResource() {
			continue
		}
		if !nativeAWGUsable(endpoint, capabilities) {
			continue
		}
		if endpoint.AWGUserspace {
			out[endpoint.ID] = UserspaceEndpoint{
				Device: util.AWGIface(endpoint.ID), Code: platform.ReasonOperatorChoice,
				Reason: awgChosenReason("OpenWrt's", NativeAWGGenerationFor(platform.OpenWrt, kernel)),
				Remedy: "Set the connection's engine back to Automatic to run it on OpenWrt's own AmneziaWG.",
			}
			continue
		}
		settings := BeyondNativeFor(endpoint, platform.OpenWrt, kernel)
		if len(settings) == 0 {
			continue
		}
		need := awg.Need(endpoint.Params)
		// The module is what is missing, and WayHop ships one: the remedy says which, and what moving
		// a running connection over then takes (MoveError).
		out[endpoint.ID] = UserspaceEndpoint{
			Device: util.AWGIface(endpoint.ID),
			Reason: fmt.Sprintf("it uses AmneziaWG %s settings (%s) that OpenWrt's own AmneziaWG cannot carry: %s",
				need, strings.Join(settings, ", "), netvpn.KernelModuleWords(kernel)),
			Code: platform.ReasonMissingKernelModule,
			Remedy: "Install AmneziaWG " + need.String() + " or newer for OpenWrt (kmod-amneziawg with amneziawg-tools) " +
				"from the AmneziaWG row on the Components page, which adds WayHop's package feed first, " +
				"to run it as the router's own interface. Moving it there from WayHop's engine then takes two Applies: " +
				"switch the connection off and apply, then switch it on and apply again.",
		}
	}
	return out
}

// awgChosenReason is the userspace lane's reason for a connection the operator set to run on
// amneziawg-go (Endpoint.AWGUserspace), with the router's own AmneziaWG named - whose it is - and the
// generation it carries: amneziawg-go is the newest only while the router's own is older.
func awgChosenReason(whose string, native awg.Generation) string {
	if native >= awg.UserspaceGeneration {
		return "it is set to run on amneziawg-go rather than on " + whose + " own AmneziaWG, which is generation " +
			native.String() + " too"
	}
	return "it is set to run on amneziawg-go, the newest AmneziaWG, rather than on " + whose + " own AmneziaWG"
}

// NativeAWGAvailable reports whether the router's own AmneziaWG could create and remove an AmneziaWG
// interface at all - what the Components page asks before it names the generation the router carries.
func NativeAWGAvailable(capabilities platform.CapabilitySet) bool {
	return nativeAWGUsable(model.Endpoint{Protocol: model.ProtoAmneziaWG}, capabilities)
}

// nativeAWGUsable reports whether the router's own AmneziaWG could create and remove this endpoint's
// interface - the capabilities the native writer is gated on.
func nativeAWGUsable(endpoint model.Endpoint, capabilities platform.CapabilitySet) bool {
	for _, operation := range []platform.NativeOperation{platform.NativeCreate, platform.NativeRemove} {
		if !capabilities.Get(platform.NativeOperationCapabilityID(string(endpoint.Protocol), operation)).State.Usable() {
			return false
		}
	}
	return true
}

// compileOpenWrtUserspaceEndpoint gives an endpoint in the OpenWrt userspace lane its decision and
// the binding that puts its device into the reviewed firewall zone. An interface of the same name on
// the router - WayHop's own from a previous Apply, or anyone's - is a move this Apply cannot make.
func compileOpenWrtUserspaceEndpoint(
	endpoint model.Endpoint,
	lane UserspaceEndpoint,
	facts HostFacts,
	existing map[string]netvpn.AWGInterface,
) (EndpointDecision, netvpn.DeviceBinding, error) {
	if _, found := existing[lane.Device]; found || facts.OwnedInterfaces[endpoint.ID] != "" {
		return EndpointDecision{}, netvpn.DeviceBinding{}, &MoveError{EndpointID: endpoint.ID, Device: lane.Device}
	}
	if facts.FirewallZone == "" {
		return EndpointDecision{}, netvpn.DeviceBinding{},
			fmt.Errorf("native plan: endpoint %q requires an explicitly reviewed OpenWrt firewall zone", endpoint.ID)
	}
	binding, err := netvpn.BuildDeviceBinding(lane.Device, facts.FirewallZone, facts.FirewallUCI)
	if err != nil {
		return EndpointDecision{}, netvpn.DeviceBinding{}, fmt.Errorf("native plan: endpoint %q: %w", endpoint.ID, err)
	}
	return EndpointDecision{
		EndpointID: endpoint.ID, Protocol: endpoint.Protocol, Path: PathEnginePlugin, Interface: lane.Device,
	}, binding, nil
}

// UserspaceEndpoint is an AmneziaWG endpoint WayHop runs on its own engine instead of the router's
// AmneziaWG.
type UserspaceEndpoint struct {
	Device string              // the device WayHop's AmneziaWG engine creates for it
	Reason string              // why the router's own AmneziaWG does not carry it, in words for the review
	Code   platform.ReasonCode // the same, as a stable code
	Remedy string              // what would let the router carry it natively, when anything would
	// Of a KeeneticOS connection set to Automatic, what would put it on the router's own AmneziaWG: the
	// WireGuard component, or the KeeneticOS release that takes its settings.
	Component bool
	Release   string
}

// KeeneticUserspace is the set of AmneziaWG endpoints KeeneticOS runs on WayHop's own AmneziaWG
// engine rather than on NDM: an endpoint whose settings NDM's writer cannot carry, or one NDM cannot
// create at all - no AmneziaWG in this firmware, its WireGuard component not installed. Either way
// the plugin runs it on amneziawg-go, so the connection comes up instead of being refused or written
// without the settings its server requires. The native planner decides by this set and the Apply
// review explains by it, so the two cannot disagree.
//
// Only WayHop's own AmneziaWG endpoints qualify: an adopted tunnel stays the router's, and a
// sing-box WireGuard endpoint has no userspace engine here. A previously native endpoint that lands
// in the set is torn down natively by the reconcile, whose remove authority it still needs - a
// capability probe that merely failed cannot move a working tunnel.
func KeeneticUserspace(profile *model.Profile, capabilities platform.CapabilitySet) map[string]UserspaceEndpoint {
	out := map[string]UserspaceEndpoint{}
	if profile == nil {
		return out
	}
	for _, endpoint := range profile.Endpoints {
		if u, ok := keeneticUserspaceReason(endpoint, capabilities); ok {
			u.Device = util.AWGIface(endpoint.ID)
			out[endpoint.ID] = u
		}
	}
	return out
}

// UserspaceDevices is the endpoint → device view that keenetic.CompileOptions.Userspace and
// keenetic.RoutePlanes take.
func UserspaceDevices(set map[string]UserspaceEndpoint) map[string]string {
	out := make(map[string]string, len(set))
	for id, endpoint := range set {
		out[id] = endpoint.Device
	}
	return out
}

func keeneticUserspaceReason(endpoint model.Endpoint, capabilities platform.CapabilitySet) (UserspaceEndpoint, bool) {
	// OwnsResource is the ownership gate: an adopted or imported tunnel stays the router's.
	if !endpoint.Enabled || endpoint.Engine != model.EngineAmneziaWG || !endpoint.OwnsResource() {
		return UserspaceEndpoint{}, false
	}
	if _, native := netvpn.ProtoForModel(endpoint.Protocol); !native {
		return UserspaceEndpoint{}, false
	}
	// The operator's choice moves it whatever NDM could carry. Unlike a failed probe, the choice is a
	// definite answer, so a native tunnel it names is torn down by the reconcile.
	if endpoint.AWGUserspace {
		// Where Automatic would move it as well - a release without AmneziaWG, settings NDM cannot
		// carry, no WireGuard component - going back to Automatic leads nowhere native. The reason is
		// Automatic's then, and so is the remedy, with the choice undone after it.
		if u, moved := keeneticAutomaticReason(endpoint, capabilities); moved {
			u.Reason = "it is set to run on amneziawg-go, where Automatic would run it too: " + u.Reason
			if u.Remedy != "" {
				u.Remedy += " Then set the connection's engine back to Automatic."
			}
			u.Code, u.Component, u.Release = platform.ReasonOperatorChoice, false, ""
			return u, true
		}
		return UserspaceEndpoint{
			Reason: awgChosenReason("KeeneticOS's", KeeneticAWGGeneration(capabilities)), Code: platform.ReasonOperatorChoice,
			Remedy: "Set the connection's engine back to Automatic to run it on KeeneticOS's own AmneziaWG.",
		}, true
	}
	return keeneticAutomaticReason(endpoint, capabilities)
}

// keeneticAutomaticReason is where an endpoint of WayHop's own AmneziaWG goes with its engine set to
// Automatic: to amneziawg-go when NDM definitely cannot carry it, with the reason and what would
// change that; otherwise it stays native (false).
func keeneticAutomaticReason(endpoint model.Endpoint, capabilities platform.CapabilitySet) (UserspaceEndpoint, bool) {
	create := capabilities.Get(platform.NativeOperationCapabilityID(string(endpoint.Protocol), platform.NativeCreate))
	component := create.Reason == platform.ReasonMissingFirmwareComp
	release := platform.KeeneticAWGSince(awg.Need(endpoint.Params))
	update := "Update KeeneticOS to " + release + " or newer to run this connection on the router's own WireGuard."
	generation := KeeneticAWGGeneration(capabilities)
	// Without the component nothing is known of what this KeeneticOS takes, and it is the first thing missing.
	if settings := beyondGeneration(endpoint, generation); len(settings) != 0 && !component {
		out := UserspaceEndpoint{
			Reason: fmt.Sprintf("it uses AmneziaWG %s settings (%s) that KeeneticOS's own AmneziaWG cannot carry",
				awg.Need(endpoint.Params), strings.Join(settings, ", ")),
			Code: platform.ReasonPlatformUnsupported, Release: release, Remedy: update,
		}
		if len(beyondGeneration(endpoint, keenetic.AWGGeneration)) == 0 {
			// The writer has the arguments; this firmware release does not take them.
			firmware := capabilities.Get(platform.CapNativeAWGGen2)
			out.Reason = fmt.Sprintf("it uses AmneziaWG %s settings (%s): %s",
				awg.Need(endpoint.Params), strings.Join(settings, ", "), firmware.Detail)
		}
		return out, true
	}
	// The firmware takes the 3.x settings, but a line cannot be written without the key and the timers
	// the connection did not carry: WayHop's own engine runs it instead of the writer guessing them.
	if endpoint.Protocol == model.ProtoAmneziaWG && !component {
		if missing := keenetic.ASC31Missing(endpoint.Params); len(missing) != 0 {
			return UserspaceEndpoint{
				Reason: "its AmneziaWG 3.x settings lack " + strings.Join(missing, ", ") + ", which KeeneticOS's `wireguard asc` needs",
				Code:   platform.ReasonPlatformUnsupported,
				Remedy: "Add the missing settings to the connection to run it on KeeneticOS's own AmneziaWG.",
			}, true
		}
	}
	for _, operation := range []platform.NativeOperation{platform.NativeCreate, platform.NativeRemove} {
		capability := capabilities.Get(platform.NativeOperationCapabilityID(string(endpoint.Protocol), operation))
		if capability.State.Usable() {
			continue
		}
		// Only a definite answer moves the endpoint: this firmware has no AmneziaWG, its component is
		// not installed, or this build does not drive NDM for it. A probe that failed is not an answer;
		// the endpoint stays on the native path, which then refuses for want of the capability.
		switch capability.Reason {
		case platform.ReasonPlatformUnsupported, platform.ReasonMissingFirmwareComp, platform.ReasonBackendNotWired:
			why := capability.Detail
			if why == "" {
				why = string(capability.Reason)
			}
			out := UserspaceEndpoint{
				Reason: "KeeneticOS cannot run it natively (" + why + ")",
				Code:   capability.Reason, Remedy: capability.Remedy, Component: component,
			}
			if capability.Reason == platform.ReasonPlatformUnsupported && capability.Remedy != "" {
				out.Release, out.Remedy = release, update // this KeeneticOS is older than its AmneziaWG
			}
			return out, true
		}
		return UserspaceEndpoint{}, false
	}
	return UserspaceEndpoint{}, false
}

// KeeneticAWGGeneration is the newest AmneziaWG generation NDM's `wireguard asc` expresses on this
// router: the writer's own (keenetic.AWGGeneration), unless the capability set proves the firmware
// release takes less - platform.CapNativeAWGGen2 unsupported for want of the platform, KeeneticOS
// 4.2 to 5.0. Only that definite answer lowers it; a set without the item, or with it
// unknown, keeps the writer's generation, as before the release was read.
func KeeneticAWGGeneration(capabilities platform.CapabilitySet) awg.Generation {
	if capabilities.Get(platform.CapNativeAWGGen2).Reason == platform.ReasonPlatformUnsupported {
		return awg.Gen1
	}
	if capabilities.Get(platform.CapNativeAWGGen31).State.Usable() {
		return keenetic.MaxAWGGeneration
	}
	return keenetic.AWGGeneration
}

// beyondGeneration is BeyondNativeFor against a generation already decided: the endpoint's
// AmneziaWG settings above it, nil for any other protocol.
func beyondGeneration(endpoint model.Endpoint, generation awg.Generation) []string {
	if endpoint.Protocol != model.ProtoAmneziaWG {
		return nil
	}
	return awg.Beyond(endpoint.Params, generation)
}

// NativeAWGGeneration is NativeAWGGenerationFor with no kernel module generation known: each writer's
// baseline, the generation it expresses on any router.
func NativeAWGGeneration(p platform.Platform) awg.Generation {
	return NativeAWGGenerationFor(p, awg.GenNone)
}

// NativeAWGGenerationFor is the newest AmneziaWG generation the platform's native writer expresses on
// a router whose loaded kernel module is kernel: NDM's `wireguard asc` on KeeneticOS, which stays at
// its own whatever the module (the firmware release lowers it, which KeeneticAWGGeneration asks the
// capability set for); the UCI interface on OpenWrt, which writes up to what the module
// carries (netvpn.AWGWriterGeneration). Each writer states its own, next to the settings it writes and
// held to them by its tests; GenNone is a platform with no writer.
func NativeAWGGenerationFor(p platform.Platform, kernel awg.Generation) awg.Generation {
	switch p {
	case platform.Keenetic:
		return keenetic.AWGGeneration
	case platform.OpenWrt:
		return netvpn.AWGWriterGeneration(kernel)
	}
	return awg.GenNone
}

// BeyondNative is BeyondNativeFor with no kernel module generation known.
func BeyondNative(endpoint model.Endpoint, p platform.Platform) []string {
	return BeyondNativeFor(endpoint, p, awg.GenNone)
}

// BeyondNativeFor lists, sorted, the endpoint's AmneziaWG settings that the platform's native writer
// cannot express with this kernel module, or nil when a native tunnel carries the endpoint as
// configured. The review asks it before Apply and Compile refuses on it, so the two cannot disagree -
// as long as both ask with the same kernel generation. Only an AmneziaWG endpoint is asked: a
// WireGuard one has no such settings to lose.
func BeyondNativeFor(endpoint model.Endpoint, p platform.Platform, kernel awg.Generation) []string {
	if endpoint.Protocol != model.ProtoAmneziaWG {
		return nil
	}
	return awg.Beyond(endpoint.Params, NativeAWGGenerationFor(p, kernel))
}

func requireCapability(capabilities platform.CapabilitySet, id, endpointID string) error {
	capability := capabilities.Get(id)
	if !capability.State.Usable() {
		return fmt.Errorf("native plan: endpoint %q requires unavailable capability %q (%s)", endpointID, id, capability.Reason)
	}
	return nil
}

func canonicalize(plan *Plan) {
	sort.Slice(plan.Decisions, func(i, j int) bool { return plan.Decisions[i].EndpointID < plan.Decisions[j].EndpointID })
	sort.Slice(plan.OpenWrt, func(i, j int) bool { return plan.OpenWrt[i].Iface < plan.OpenWrt[j].Iface })
	sort.Slice(plan.OpenWrtBindings, func(i, j int) bool { return plan.OpenWrtBindings[i].Device < plan.OpenWrtBindings[j].Device })
}

// cloneIntMap is cloneMap for the observed `ip global` ladder.
func cloneIntMap(source map[string]int) map[string]int {
	if source == nil {
		return nil
	}
	result := make(map[string]int, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func cloneMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func cloneBlocks(source map[string][]string) map[string][]string {
	if source == nil {
		return nil
	}
	result := make(map[string][]string, len(source))
	for key, block := range source {
		result[key] = append([]string(nil), block...)
	}
	return result
}

func cloneBoolMap(source map[string]bool) map[string]bool {
	if source == nil {
		return nil
	}
	result := make(map[string]bool, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}
