package nativeplan

import (
	"fmt"
	"sort"

	"wayhop/internal/keenetic"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

// Reconciliation is the exact native delta between the authenticated baseline and target plans.
// The target plans create/update desired resources; removals are derived only from previously
// WayHop-owned decisions. External/adopted interfaces never enter a teardown list.
type Reconciliation struct {
	Platform        platform.Platform
	Target          *Plan
	OpenWrtRemovals []netvpn.RemovalPlan
	// OpenWrtUnbindings take the devices of engine-plugin endpoints the target no longer has out of
	// the firewall zones the baseline put them in.
	OpenWrtUnbindings []netvpn.DeviceUnbinding `json:",omitempty"`
	KeeneticTeardown  []string
	// KeeneticPriorityRestore puts back the `ip global` values on interfaces the baseline raised and
	// the target no longer does. It is separate from KeeneticTeardown because it is not a removal:
	// these are `interface X` / `ip global N` blocks writing the router's own numbers back, and the
	// teardown list is validated as `no …` commands. Without it a successful apply could leave a
	// tunnel on top of the ladder holding a default route the profile no longer asks for.
	KeeneticPriorityRestore [][]string
}

func Reconcile(previous, target *Plan, capabilities platform.CapabilitySet, networkUCI, firewallUCI string) (*Reconciliation, error) {
	if target == nil || (target.Platform != platform.OpenWrt && target.Platform != platform.Keenetic) {
		return nil, fmt.Errorf("native reconcile: target platform is unavailable")
	}
	if previous != nil && previous.Platform != target.Platform {
		return nil, fmt.Errorf("native reconcile: baseline platform %q differs from target %q", previous.Platform, target.Platform)
	}
	if err := validateManagedTargetOwnership(previous, target); err != nil {
		return nil, err
	}
	result := &Reconciliation{Platform: target.Platform, Target: target}
	if previous == nil {
		return result, nil
	}
	switch target.Platform {
	case platform.OpenWrt:
		removals, err := reconcileOpenWrt(previous, target, capabilities, networkUCI, firewallUCI)
		if err != nil {
			return nil, err
		}
		result.OpenWrtRemovals = removals
		result.OpenWrtUnbindings = reconcileOpenWrtBindings(previous, target, firewallUCI)
	case platform.Keenetic:
		if previous.Keenetic == nil || target.Keenetic == nil {
			return nil, fmt.Errorf("native reconcile: Keenetic baseline or target plan is missing")
		}
		for _, decision := range previous.Decisions {
			if nativeManagedPath(decision.Path) && !keeneticPathGone(capabilities, decision.RollbackCap) {
				if err := requireCapability(capabilities, decision.RollbackCap, decision.EndpointID); err != nil {
					return nil, fmt.Errorf("native reconcile: Keenetic teardown authority: %w", err)
				}
			}
		}
		// Prepare applies the target additively before commit removes obsolete resources. Never
		// remove an interface/route whose identity is still present in the target: doing so after
		// prepare would tear down the just-updated connection.
		targetOwned := make(map[string]bool)
		for _, command := range keenetic.TeardownCommands(target.Keenetic) {
			targetOwned[command] = true
		}
		// Nor a route the target adopts as the operator's: the previous plan's adopted routes are not
		// in its teardown either (keenetic.TeardownCommands), so an operator's route is never removed.
		for _, key := range target.Keenetic.AdoptedRoutes {
			targetOwned["no "+key] = true
		}
		for _, command := range keenetic.TeardownCommands(previous.Keenetic) {
			if !targetOwned[command] {
				result.KeeneticTeardown = append(result.KeeneticTeardown, command)
			}
		}
		// The priority ladder reconciles the same way, but cannot ride the list above: it is an edit to
		// a setting the ROUTER owns, so there is no `no` command that undoes it.
		result.KeeneticPriorityRestore = keenetic.StaleGlobalPriorityBlocks(previous.Keenetic, target.Keenetic)
	}
	return result, nil
}

// keeneticPathGone reports that KeeneticOS itself says it no longer runs this protocol: its WireGuard
// component was removed, or an older firmware came back. That is an answer, not a failed probe. Asking
// for the authority to remove what the previous Apply created would refuse every later Apply, the one
// that moves the connection to WayHop's plugin included; the interface went with the component, and a
// `no interface` for one that is gone succeeds.
func keeneticPathGone(capabilities platform.CapabilitySet, id string) bool {
	capability := capabilities.Get(id)
	return capability.Reason == platform.ReasonMissingFirmwareComp ||
		(capability.Reason == platform.ReasonPlatformUnsupported && capability.HostSupport == platform.VerdictNo)
}

// validateManagedTargetOwnership prevents a live interface name from granting its own write
// authority. PathNativeManage means the compiler observed an existing router resource; it is safe
// only when the authenticated baseline says WayHop already owned the same endpoint/interface.
// A desired Owner value or a matching generated name is not ownership evidence.
func validateManagedTargetOwnership(previous, target *Plan) error {
	owned := make(map[string]string)
	if previous != nil {
		for _, decision := range previous.Decisions {
			if nativeManagedPath(decision.Path) && decision.EndpointID != "" && decision.Interface != "" {
				owned[decision.EndpointID] = decision.Interface
			}
		}
	}
	for _, decision := range target.Decisions {
		if decision.Path != PathNativeManage && decision.Path != PathNativeUpdate {
			continue
		}
		if decision.EndpointID == "" || decision.Interface == "" ||
			owned[decision.EndpointID] != decision.Interface {
			return fmt.Errorf("native reconcile: endpoint %q cannot manage interface %q without matching authenticated ownership",
				decision.EndpointID, decision.Interface)
		}
	}
	return nil
}

// UndoOpenWrt is what takes target off an OpenWrt router again, for a rollback with no native plan to go
// back to: the interfaces it created, their peers and firewall zone entries, and the devices it put into a
// zone. Built from the router's configuration as it is now: an interface that is not there needs no
// removal, and only names target itself owned are in it. Adopted interfaces are never listed.
func UndoOpenWrt(target *Plan, networkUCI, firewallUCI string) (*Reconciliation, error) {
	empty := &Plan{Platform: platform.OpenWrt}
	if target == nil || target.Platform != platform.OpenWrt {
		return nil, fmt.Errorf("native undo: no OpenWrt plan")
	}
	out := &Reconciliation{Platform: platform.OpenWrt, Target: empty,
		OpenWrtUnbindings: reconcileOpenWrtBindings(target, empty, firewallUCI)}
	live := netvpn.ParseUCIShow(networkUCI)
	for _, decision := range target.Decisions {
		if _, there := live[decision.Interface]; !there || !nativeManagedPath(decision.Path) {
			continue
		}
		removal, err := netvpn.BuildRemovalPlan(decision.Interface, networkUCI, firewallUCI)
		if err != nil {
			return nil, fmt.Errorf("native undo: endpoint %q: %w", decision.EndpointID, err)
		}
		out.OpenWrtRemovals = append(out.OpenWrtRemovals, removal)
	}
	sort.Slice(out.OpenWrtRemovals, func(i, j int) bool { return out.OpenWrtRemovals[i].Iface < out.OpenWrtRemovals[j].Iface })
	return out, nil
}

func reconcileOpenWrt(previous, target *Plan, capabilities platform.CapabilitySet, networkUCI, firewallUCI string) ([]netvpn.RemovalPlan, error) {
	if previous.Keenetic != nil || target.Keenetic != nil {
		return nil, fmt.Errorf("native reconcile: OpenWrt plan contains Keenetic artifacts")
	}
	targetInterfaces := make(map[string]bool)
	for _, decision := range target.Decisions {
		if nativeManagedPath(decision.Path) {
			targetInterfaces[decision.Interface] = true
		}
	}
	live := netvpn.ParseUCIShow(networkUCI)
	var removals []netvpn.RemovalPlan
	for _, decision := range previous.Decisions {
		if !nativeManagedPath(decision.Path) || targetInterfaces[decision.Interface] {
			continue
		}
		if decision.RollbackCap == "" {
			return nil, fmt.Errorf("native reconcile: baseline endpoint %q has no authenticated remove authority", decision.EndpointID)
		}
		if err := requireCapability(capabilities, decision.RollbackCap, decision.EndpointID); err != nil {
			return nil, fmt.Errorf("native reconcile: current remove authority: %w", err)
		}
		if _, exists := live[decision.Interface]; !exists {
			for _, zone := range netvpn.ParseFirewallZones(firewallUCI) {
				for _, member := range zone.Networks {
					if member == decision.Interface {
						return nil, fmt.Errorf("native reconcile: absent interface %q remains in firewall zone %q", decision.Interface, zone.Name)
					}
				}
			}
			continue
		}
		removal, err := netvpn.BuildRemovalPlan(decision.Interface, networkUCI, firewallUCI)
		if err != nil {
			return nil, fmt.Errorf("native reconcile: endpoint %q: %w", decision.EndpointID, err)
		}
		removals = append(removals, removal)
	}
	sort.Slice(removals, func(i, j int) bool { return removals[i].Iface < removals[j].Iface })
	return removals, nil
}

// reconcileOpenWrtBindings unbinds each device the baseline bound and the target does not, where a
// zone still lists it. Only devices the authenticated baseline bound are ever taken out: a device an
// operator listed by hand is theirs.
func reconcileOpenWrtBindings(previous, target *Plan, firewallUCI string) []netvpn.DeviceUnbinding {
	kept := make(map[string]bool, len(target.OpenWrtBindings))
	for _, binding := range target.OpenWrtBindings {
		kept[binding.Device] = true
	}
	var out []netvpn.DeviceUnbinding
	for _, binding := range previous.OpenWrtBindings {
		if kept[binding.Device] {
			continue
		}
		if unbinding := netvpn.BuildDeviceUnbinding(binding.Device, firewallUCI); len(unbinding.Commands) != 0 {
			out = append(out, unbinding)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	return out
}

func nativeManagedPath(path Path) bool {
	return path == PathNativeCreate || path == PathNativeManage || path == PathNativeUpdate
}
