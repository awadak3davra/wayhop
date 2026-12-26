package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/netvpn"
	"wayhop/internal/platform"
)

var errExecutionCaptureUnavailable = errors.New("exact execution host capture is unavailable")

const (
	keeneticRunningConfigTimeout = 5 * time.Second
	keeneticRunningConfigLimit   = 1 << 20
)

type executionInterfaceObservationV1 struct {
	Index   int
	AdminUp bool
}

type executionInterfaceProbe func(context.Context, string) (executionInterfaceObservationV1, error)
type keeneticConfigReadFunc func(context.Context) (string, error)

func readKeeneticRunningConfig(ctx context.Context) (string, error) {
	return readKeeneticRunningConfigWith(ctx, runNDMCRead)
}

func readKeeneticRunningConfigWith(
	ctx context.Context,
	run func(context.Context, time.Duration, int, time.Duration, string, ...string) (string, error),
) (string, error) {
	if ctx == nil || run == nil {
		return "", errExecutionCaptureUnavailable
	}
	output, err := run(ctx, keeneticRunningConfigTimeout, keeneticRunningConfigLimit,
		applyHostCommandWaitDelay, exactKeeneticNDMCPath, "-c", "show running-config")
	if err != nil || ndmcAnsweredNothing(output) {
		return "", errExecutionCaptureUnavailable
	}
	return output, nil
}

// The access-policy listing prints each policy's whole route table: 10,761 B for 29 routes over two
// policies on a Keenetic, about 370 B a route. 8 MiB is some 22,000 routes, so a router with large
// tables does not have every Apply that uses a policy refused for an over-long answer (gap 6 review).
const (
	keeneticPolicyTimeout = 10 * time.Second
	keeneticPolicyLimit   = 8 << 20
)

// readKeeneticPolicies reads `show ip policy`, KeeneticOS's access policies with the mark and table
// NDM routes each by. It is read at every Apply that routes a list into one, never stored as truth:
// NDM numbers the policies itself and may renumber them when one is added or removed.
func readKeeneticPolicies(ctx context.Context) (string, error) {
	return readKeeneticPoliciesWith(ctx, runNDMCRead)
}

func readKeeneticPoliciesWith(
	ctx context.Context,
	run func(context.Context, time.Duration, int, time.Duration, string, ...string) (string, error),
) (string, error) {
	if ctx == nil || run == nil {
		return "", errExecutionCaptureUnavailable
	}
	output, err := run(ctx, keeneticPolicyTimeout, keeneticPolicyLimit,
		applyHostCommandWaitDelay, exactKeeneticNDMCPath, "-c", "show ip policy")
	if err != nil {
		return "", errExecutionCaptureUnavailable
	}
	// A router with no access policy answers with nothing, which is an observation, not a failure:
	// every list pointing at a policy is then refused by name instead of the capture as a whole.
	return output, nil
}

// keeneticPolicies reads and parses the router's access policies through the injectable reader.
func (s *Server) keeneticPolicies(ctx context.Context) ([]keenetic.Policy, error) {
	read := readKeeneticPolicies
	if s != nil && s.keeneticPolicyReader != nil {
		read = s.keeneticPolicyReader
	}
	out, err := read(ctx)
	if err != nil {
		return nil, err
	}
	return keenetic.ParsePolicies(out), nil
}

// missingNDMPolicies lists, sorted, the access policies p's enabled routing lists point at that are
// not in marks.
func missingNDMPolicies(p *model.Profile, marks map[string]uint32) []string {
	var missing []string
	for _, name := range model.NDMPoliciesInUse(p) {
		if _, ok := marks[name]; !ok {
			missing = append(missing, name)
		}
	}
	return missing
}

// hostSnapshotMatchesDesired reports whether host was captured against desired: the two are only
// ever combined inside one Apply, so a mismatch is a programming error caught here rather than a
// mixed observation reaching the materializer.
func hostSnapshotMatchesDesired(desired DesiredSnapshot, host HostSnapshotV1) bool {
	return desired.SchemaVersion == DesiredSnapshotSchemaV1 && desired.DesiredRev != "" &&
		host.SchemaVersion == HostSnapshotSchemaV1 && host.DesiredRev == desired.DesiredRev
}

func probeExecutionInterface(_ context.Context, name string) (executionInterfaceObservationV1, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return executionInterfaceObservationV1{}, err
	}
	return executionInterfaceObservationV1{
		Index: iface.Index, AdminUp: iface.Flags&net.FlagUp != 0,
	}, nil
}

// probeInterface asks the router for one of its own interfaces.
func (s *Server) probeInterface(ctx context.Context, name string) (executionInterfaceObservationV1, error) {
	if s != nil && s.interfaceProbe != nil {
		return s.interfaceProbe(ctx, name)
	}
	return probeExecutionInterface(ctx, name)
}

// errExternalNotUp says which connection an Apply stopped at. Review says it first
// (endpoint.external.missing); this is for a tunnel that went between the two.
func errExternalNotUp(endpoint, iface string) error {
	return fmt.Errorf("%w: connection %q is on interface %s, which is not up on the router; "+
		"turn that tunnel on in the router's settings, or switch the connection off on the Connections page, then retry",
		errExecutionCaptureUnavailable, endpoint, iface)
}

func (s *Server) captureExecutionHostFacts(
	ctx context.Context,
	desired DesiredSnapshot,
) (ExecutionHostFactsV1, error) {
	host, err := s.captureHostSnapshot(ctx, desired)
	if err != nil {
		return ExecutionHostFactsV1{}, fmt.Errorf("%w: host snapshot", errExecutionCaptureUnavailable)
	}
	facts, err := captureExecutionHostFactsFrom(ctx, desired, host, s.probeInterface)
	if err != nil {
		return ExecutionHostFactsV1{}, fmt.Errorf("external interface evidence: %w", err)
	}
	mode := desiredRoutingMode(desired.Config)
	kernelMode := mode == "hybrid" || mode == "fast"
	switch {
	case platform.Platform(host.Platform) == platform.OpenWrt && kernelMode:
		facts.KernelNFT, err = probeExecutionToolIdentity(ctx, executionToolNFT)
		if err != nil {
			return ExecutionHostFactsV1{}, fmt.Errorf("%w: nft identity", errExecutionCaptureUnavailable)
		}
		facts.KernelIP, err = probeExecutionToolIdentity(ctx, executionToolIP)
		if err != nil {
			return ExecutionHostFactsV1{}, fmt.Errorf("%w: ip identity", errExecutionCaptureUnavailable)
		}
	case platform.Platform(host.Platform) == platform.Keenetic && kernelMode:
		// KeeneticOS has no nftables; its policy plane is ipset + iptables mangle + ip rule/route,
		// executed as one authenticated script because NDM re-invokes the same program from a
		// netfilter.d hook after every firewall rebuild.
		for _, probe := range []struct {
			tool string
			into *ExecutionToolIdentityV1
		}{
			{executionToolIpset, &facts.KernelIpset},
			{executionToolIptables, &facts.KernelIptables},
			{executionToolIp6tables, &facts.KernelIp6tables},
			{executionToolIP, &facts.KernelIP},
			{executionToolShell, &facts.KernelShell},
		} {
			identity, probeErr := probeExecutionToolIdentity(ctx, probe.tool)
			if probeErr != nil {
				// The API answer for a failed capture is deliberately vague, which leaves an
				// operator with "router state could not be verified" and no way to learn that one
				// tool of five was at fault. The name is not sensitive and the log is the only
				// place it can be recovered from afterwards.
				log.Printf("apply: Keenetic kernel capture: %s identity unavailable: %v", probe.tool, probeErr)
				return ExecutionHostFactsV1{}, fmt.Errorf("%w: %s identity", errExecutionCaptureUnavailable, probe.tool)
			}
			*probe.into = identity
		}
		// dnsmasq participates only when the plan carries domain zones, and a router routing plain
		// IP-CIDR lists has no reason to require it. Absence is recorded as an empty identity; the
		// artifact builder refuses a domain config that has no authenticated resolver behind it.
		if identity, probeErr := probeExecutionToolIdentity(ctx, executionToolDnsmasq); probeErr == nil {
			facts.KernelDnsmasq = identity
		}
		facts.KernelWANIface, err = probeWANInterface()
		if err != nil {
			return ExecutionHostFactsV1{}, fmt.Errorf("%w: WAN uplink", errExecutionCaptureUnavailable)
		}
		facts.KernelLANIfaces = keeneticLANIfaces(probeForwardIfaces(), facts.KernelWANIface)
		// The live rule list places the kill switch backstop ahead of NDM's own rules.
		rules, ruleErr := exactKeeneticKernelRunner{tools: executionKernelIpsetArtifactV1{IPTool: facts.KernelIP}}.
			Run(ctx, "", executionToolIP, "rule")
		if ruleErr != nil {
			log.Printf("apply: Keenetic kernel capture: ip rule: %v", ruleErr)
			return ExecutionHostFactsV1{}, fmt.Errorf("%w: policy rules", errExecutionCaptureUnavailable)
		}
		facts.KernelRules = rules
	}
	return facts, nil
}

func captureExecutionHostFactsFrom(
	ctx context.Context,
	desired DesiredSnapshot,
	host HostSnapshotV1,
	probe executionInterfaceProbe,
) (ExecutionHostFactsV1, error) {
	if ctx == nil || probe == nil || !hostSnapshotMatchesDesired(desired, host) {
		return ExecutionHostFactsV1{}, errExecutionCaptureUnavailable
	}
	if err := context.Cause(ctx); err != nil {
		return ExecutionHostFactsV1{}, err
	}
	facts := ExecutionHostFactsV1{Host: host, ExternalBindings: []ExecutionExternalBindingV1{}}
	for _, endpoint := range desired.Profile.Endpoints {
		if !endpoint.Enabled || endpoint.Engine != model.EngineExternal {
			continue
		}
		legacyOpenWrtExternal := platform.Platform(host.Platform) == platform.OpenWrt &&
			endpoint.Engine == model.EngineExternal && endpoint.Owner == model.OwnerWayHop
		// Old Keenetic profiles predate ownership/ndm_name capture. Observe their exact live kernel
		// interface so the public review can explain the repair; the review blocks materialization
		// until a user-initiated re-adoption records OwnerExternal + the authoritative NDM name.
		legacyKeeneticExternal := platform.Platform(host.Platform) == platform.Keenetic &&
			endpoint.Engine == model.EngineExternal && endpoint.Owner == model.OwnerWayHop
		if !endpoint.IsExternal() && !legacyOpenWrtExternal && !legacyKeeneticExternal {
			return ExecutionHostFactsV1{}, errExecutionCaptureUnavailable
		}
		iface, _ := endpoint.Params["interface"].(string)
		if strings.TrimSpace(iface) != iface || netvpn.ValidInterfaceName(iface) != nil {
			return ExecutionHostFactsV1{}, errExecutionCaptureUnavailable
		}
		observation, err := probe(ctx, iface)
		if err != nil || observation.Index <= 0 {
			return ExecutionHostFactsV1{}, errExternalNotUp(endpoint.ID, iface)
		}
		facts.ExternalBindings = append(facts.ExternalBindings, ExecutionExternalBindingV1{
			EndpointID: endpoint.ID, Interface: iface, IfIndex: observation.Index,
			AdminUp: observation.AdminUp, Ready: observation.AdminUp,
		})
	}
	return facts, nil
}

func (s *Server) captureExecutionNative(
	ctx context.Context,
	desired DesiredSnapshot,
	host ExecutionHostFactsV1,
) (executionNativeCaptureV1, error) {
	read := readUCI
	if s != nil && s.uciReader != nil {
		read = s.uciReader
	}
	var readKeenetic keeneticConfigReadFunc
	if s != nil {
		readKeenetic = s.keeneticConfigReader
	}
	capture, err := captureExecutionNativeFrom(ctx, desired, host, read, readKeenetic)
	// In the same host pass, and only when a list routes into an access policy: a profile that uses
	// none must not gain a new way for its capture to fail.
	if err == nil && platform.Platform(host.Host.Platform) == platform.Keenetic &&
		len(model.NDMPoliciesInUse(&desired.Profile)) > 0 {
		policies, policyErr := s.keeneticPolicies(ctx)
		if policyErr != nil {
			log.Printf("apply: Keenetic capture: access policies unavailable: %v", policyErr)
			return executionNativeCaptureV1{}, fmt.Errorf("%w: access policies", errExecutionCaptureUnavailable)
		}
		capture.NDMPolicies = keenetic.PolicyMarks(policies)
	}
	if err == nil && platform.Platform(host.Host.Platform) == platform.Keenetic {
		readInterfaces := readKeeneticInterfaces
		if s != nil && s.keeneticInterfacesReader != nil {
			readInterfaces = s.keeneticInterfacesReader
		}
		// A failed listing leaves the old by-name fallback in place; it must not turn a working Apply
		// into a refusal. Where the listing exists, ownershipBaseline uses it to reject slot reuse.
		if listing, listErr := readInterfaces(ctx); listErr == nil {
			capture.ndmPublicKeys = make(map[string]string)
			for _, status := range netvpn.ParseNDMInterfaceStatus(listing) {
				capture.ndmPublicKeys["interface "+status.Name] = status.PublicKey
			}
		}
	}
	if err == nil && s != nil && platform.Platform(host.Host.Platform) == platform.OpenWrt {
		// In the same host pass: the UCI writer's generation is part of what the plan is compiled
		// against, like the UCI itself.
		awgKernel := s.awgKernelCaptureFor(platform.OpenWrt, s.awgHostProbe())
		switch {
		case awgKernel.Kept:
			log.Printf("apply: the AmneziaWG module probe failed (%s); keeping generation %s from the last Apply - the module and the netifd handler are unchanged",
				awgKernel.ProbeError, awgKernel.Generation)
		case awgKernel.ProbeError != "":
			log.Printf("apply: the AmneziaWG module probe failed (%s) and nothing proves the last Apply's generation still holds; OpenWrt's own AmneziaWG is written at its baseline",
				awgKernel.ProbeError)
		}
		capture.AWGKernel = &awgKernel
	}
	return capture, err
}

func captureExecutionNativeFrom(
	ctx context.Context,
	desired DesiredSnapshot,
	host ExecutionHostFactsV1,
	read uciReadFunc,
	readKeenetic keeneticConfigReadFunc,
) (executionNativeCaptureV1, error) {
	if ctx == nil || !hostSnapshotMatchesDesired(desired, host.Host) {
		return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
	}
	if err := context.Cause(ctx); err != nil {
		return executionNativeCaptureV1{}, err
	}
	adopt := make(map[string]string, len(host.ExternalBindings))
	for _, binding := range host.ExternalBindings {
		// Said with the connection and the way out: the vague answer left the operator to guess which of
		// their tunnels was at fault.
		if binding.EndpointID != "" && binding.Interface != "" && !binding.Ready {
			return executionNativeCaptureV1{}, errExternalNotUp(binding.EndpointID, binding.Interface)
		}
		if binding.EndpointID == "" || binding.Interface == "" || !binding.Ready ||
			adopt[binding.EndpointID] != "" {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		adopt[binding.EndpointID] = binding.Interface
	}
	switch platform.Platform(host.Host.Platform) {
	case platform.OpenWrt:
		if read == nil || host.Host.RawCapabilities.NetifdProtos == nil {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		network, firewall, err := read()
		if err != nil {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		return executionNativeCaptureV1{
			NetworkUCI: network, FirewallUCI: firewall,
			RouterProtos:    cloneRouterProtos(netvpn.RouterProtos(host.Host.RawCapabilities.NetifdProtos)),
			FirewallZone:    desired.Config.NativeFirewallZone,
			AdoptInterfaces: adopt,
		}, nil
	case platform.Keenetic:
		if readKeenetic == nil {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		runningConfig, err := readKeenetic(ctx)
		if err != nil || strings.TrimSpace(runningConfig) == "" {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		occupied := keenetic.OccupiedWireguardInterfaces(runningConfig)
		ndmNames, foreign, ok := validKeeneticAdoptEvidence(desired.Profile, adopt, occupied)
		if !ok {
			return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
		}
		return executionNativeCaptureV1{
			AdoptInterfaces:    adopt,
			AdoptNDMNames:      ndmNames,
			AdoptForeign:       foreign,
			DomainsViaDNSMasq:  keeneticKernelPlaneCarriesLists(desiredRoutingMode(desired.Config)) && keeneticDomainsViaDNSMasq(),
			ListsViaIpset:      keeneticKernelPlaneCarriesLists(desiredRoutingMode(desired.Config)),
			NativeResolver:     keeneticNativeResolver(desired.Config),
			OccupiedInterfaces: occupied,
			GlobalPriorities:   keenetic.GlobalPriorities(runningConfig),
			KeeneticConfigRev:  keeneticRunningConfigRevision(runningConfig),
			ndmPresent:         keeneticPresentIdentities(runningConfig),
		}, nil
	default:
		return executionNativeCaptureV1{}, errExecutionCaptureUnavailable
	}
}

// validKeeneticAdoptEvidence binds every enabled external endpoint to both views captured for the
// same strict review: the live kernel link (ExternalBindings) and the exact NDM identity present in
// show running-config. A desired interface name alone is never ownership evidence.
// validKeeneticAdoptEvidence proves every adopted kernel link against the NDM interface that owns
// it, and returns that proven mapping.
//
// It used to return only a boolean, so the NDM names it had just authenticated were discarded and
// the plan had nothing but kernel names to route with — which NDM rejects. Returning them keeps the
// single place that establishes the correspondence as the single place it comes from.
//
// A tunnel run outside KeeneticOS (foreignKeeneticDevice) is the one adopted link with no NDM owner
// to prove. Its live kernel link must be exactly the device the endpoint names, and that device lies
// outside NDM's `nwgN` namespace, so no NDM WireGuard interface can own it. It is returned in the
// second map, and an endpoint is in exactly one of the two.
func validKeeneticAdoptEvidence(
	profile model.Profile,
	adopt map[string]string,
	occupied map[string]bool,
) (map[string]string, map[string]string, bool) {
	endpoints := make(map[string]model.Endpoint, len(profile.Endpoints))
	for _, endpoint := range profile.Endpoints {
		if endpoint.Enabled && endpoint.Engine == model.EngineExternal {
			if endpoint.ID == "" || !endpoint.IsExternal() || endpoints[endpoint.ID].ID != "" {
				return nil, nil, false
			}
			endpoints[endpoint.ID] = endpoint
		}
	}
	if len(endpoints) != len(adopt) {
		return nil, nil, false
	}
	ndmNames := make(map[string]string, len(adopt))
	var foreign map[string]string
	for endpointID, kernelName := range adopt {
		endpoint, ok := endpoints[endpointID]
		if !ok {
			return nil, nil, false
		}
		if device, isForeign := foreignKeeneticDevice(endpoint); isForeign {
			if device != kernelName {
				return nil, nil, false
			}
			if foreign == nil {
				foreign = make(map[string]string)
			}
			foreign[endpointID] = kernelName
			continue
		}
		ndmName, known := keenetic.ResolveNDMName(endpoint)
		if !known || !occupied[ndmName] || keeneticKernelName(ndmName) != kernelName {
			return nil, nil, false
		}
		ndmNames[endpointID] = ndmName
	}
	return ndmNames, foreign, true
}

// foreignKeeneticDevice reports an adopted external endpoint whose tunnel the router runs outside
// KeeneticOS, and its kernel device.
//
// Observed on KeeneticOS: AmneziaWG 3.1 runs there from Entware (amneziawg-go as `awg1`),
// because NDM's own AmneziaWG stops at generation 2. Discovery sees that link in the WireGuard-family
// runtime dump and nowhere in NDM's listing, so the endpoint has no NDM name, and Apply refused it
// as an NDM tunnel awaiting re-adoption — a repair that cannot exist for it.
//
// Strict on purpose: only discovery's runtime source, with no NDM name, on a link outside NDM's own
// `nwgN` namespace. A legacy NDM tunnel that merely lacks its captured name is NOT foreign: it keeps
// the re-adoption finding, since routing it by device would bypass the identity NDM does have.
func foreignKeeneticDevice(e model.Endpoint) (string, bool) {
	if e.Engine != model.EngineExternal || !e.IsExternal() {
		return "", false
	}
	if _, known := keenetic.ResolveNDMName(e); known {
		return "", false
	}
	if source, _ := e.Params["source"].(string); source != netvpn.SourceRuntime {
		return "", false
	}
	iface, _ := e.Params["interface"].(string)
	if netvpn.ValidInterfaceName(iface) != nil || strings.HasPrefix(iface, "nwg") {
		return "", false
	}
	return iface, true
}

// keeneticForeignDevices is foreignKeeneticDevice over a profile's enabled endpoints: the review's
// view of keenetic.CompileOptions.Foreign, which the Apply capture then proves on the router.
func keeneticForeignDevices(p model.Profile) map[string]string {
	var out map[string]string
	for _, e := range p.Endpoints {
		if !e.Enabled {
			continue
		}
		if device, ok := foreignKeeneticDevice(e); ok {
			if out == nil {
				out = make(map[string]string)
			}
			out[e.ID] = device
		}
	}
	return out
}

func keeneticKernelName(ndmName string) string {
	if !strings.HasPrefix(ndmName, "Wireguard") {
		return ""
	}
	suffix := strings.TrimPrefix(ndmName, "Wireguard")
	if suffix == "" {
		return ""
	}
	for _, digit := range suffix {
		if digit < '0' || digit > '9' {
			return ""
		}
	}
	return "nwg" + suffix
}

func keeneticRunningConfigRevision(running string) string {
	sum := sha256.Sum256([]byte(running))
	return hex.EncodeToString(sum[:])
}
