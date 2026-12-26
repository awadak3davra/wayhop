package server

import (
	"bytes"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// applykeeneticpbr.go builds the KeeneticOS kernel policy artifact from an already-compiled pbr.Plan.
//
// KeeneticOS has no nftables, so the nft plane in applykernel.go cannot run here; what the platform
// does carry is ipset + iptables mangle marks + ip rule/route, which internal/pbr/render_ipset.go has
// rendered all along without anything wired to execute it. This file is that wiring's input half: it
// turns the plan into the exact bytes the executor will run, so the ledger authenticates the program
// itself rather than a recipe the executor re-derives later.
//
// Everything here is pure: no host probing, no command execution.

const (
	executionToolIpset     = "ipset"
	executionToolIptables  = "iptables"
	executionToolIp6tables = "ip6tables"
	executionToolDnsmasq   = "dnsmasq"
	executionToolShell     = "sh"
)

// keeneticPBRToolPins are the bare command names render_ipset.go emits, in the order the preamble
// defines them. Order is fixed so the rendered preamble is byte-stable for a given tool set: the
// artifact is content-addressed, and a map iteration would rehash it on every capture.
var keeneticPBRToolPins = []string{
	executionToolIpset, executionToolIptables, executionToolIp6tables, executionToolIP,
}

// keeneticPBRPreamble pins every bare tool name the rendered script uses to the absolute path of the
// binary whose identity was probed and recorded in the artifact.
//
// The nft plane executes discrete argv vectors, so its runner can check the identity of each binary
// it is about to exec. This plane is shell, because NDM re-invokes the same program from a
// netfilter.d hook after every firewall rebuild. A shell function shadows PATH lookup for the bare
// name, so `iptables -t mangle …` in the body reaches exactly /opt/sbin/iptables and nothing else —
// which restores the guarantee that would otherwise be lost the moment the program became text.
//
// Deliberately no `set -e`: the rendered body is idempotent by way of `… 2>/dev/null || true` and
// exit codes that are expected to be non-zero on a re-run, and aborting on the first of those would
// leave the plane half-installed.
func keeneticPBRPreamble(artifact executionKernelIpsetArtifactV1) (string, error) {
	paths := map[string]string{
		executionToolIpset:     artifact.IpsetTool.ResolvedPath,
		executionToolIptables:  artifact.IptablesTool.ResolvedPath,
		executionToolIp6tables: artifact.IP6Tool.ResolvedPath,
		executionToolIP:        artifact.IPTool.ResolvedPath,
	}
	var b, pins strings.Builder
	b.WriteString("# WayHop Keenetic policy plane. Generated — do not edit.\n")
	b.WriteString("# Every tool below is pinned to the exact binary whose identity the Apply ledger\n")
	b.WriteString("# authenticated; the bare names in the body resolve to these and nothing else.\n")
	for _, tool := range keeneticPBRToolPins {
		resolved := paths[tool]
		if !validExecutionRouterPath(resolved) {
			return "", fmt.Errorf("%w: %s has no authenticated path", errExactKernelArtifact, tool)
		}
		// A multicall host dispatches on argv[0], so pinning to its resolved path alone would run
		// the host with no applet: BusyBox for ip, and xtables-multi for the whole iptables family
		// on Entware, which answers "ERROR: No valid subcommand given". The rule lives in
		// executionMulticallApplet so the probe, the argv runner and this preamble cannot disagree.
		// iptables waits for the xtables lock only when asked (-w; 1.4.21 takes no argument). Without
		// it a `-C ... || -A` that met NDM's own rebuild or the reconcile's run of this same script read
		// the lock's exit 4 as "rule absent" and appended another jump (duplicate PREROUTING jumps
		// accumulate over hours), and a lost -N left the v4 chain missing.
		wait := ""
		if tool == executionToolIptables || tool == executionToolIp6tables {
			wait = " -w"
		}
		if applet := executionMulticallApplet(resolved, tool); applet != "" {
			fmt.Fprintf(&pins, "%s() { %s %s%s \"$@\"; }\n", tool, resolved, applet, wait)
			continue
		}
		fmt.Fprintf(&pins, "%s() { %s%s \"$@\"; }\n", tool, resolved, wait)
	}
	b.WriteString(pins.String())
	// The detached lift uses the authenticated interpreter and, for start-stop-daemon, the same
	// BusyBox as ip. A resolved /opt/bin/sh is the BusyBox binary on the
	// target, so it needs the sh applet just like ip needs its own. Empty wr_bb deliberately selects
	// the last-resort launcher when ip is not BusyBox; both assignments keep the environment out.
	shell := artifact.ShellTool.ResolvedPath
	if !validExecutionRouterPath(shell) {
		return "", fmt.Errorf("%w: %s has no authenticated path", errExactKernelArtifact, executionToolShell)
	}
	fmt.Fprintf(&b, "wr_sh=%s\nwr_sha=\n", shell)
	if applet := executionMulticallApplet(shell, executionToolShell); applet != "" {
		fmt.Fprintf(&b, "wr_sha=%s\n", applet)
	}
	b.WriteString("wr_bb=\n")
	if filepath.Base(artifact.IPTool.ResolvedPath) == "busybox" {
		fmt.Fprintf(&b, "wr_bb=%s\n", artifact.IPTool.ResolvedPath)
	}
	// The same pins for a detached child shell (the boot hold's lift timer): the child
	// inherits no functions, and a bare `ip` there would resolve by PATH, not to the authenticated tool.
	if !strings.Contains(pins.String(), "'") {
		b.WriteString("wr_fns='" + pins.String() + "'\n")
	}
	// The marking chain is replaced by one restore commit (pbr writeMangleChain). On Entware the
	// restore is an applet of the same authenticated xtables-multi, so it runs as that binary and
	// nothing else; 1.4.21's restore takes no -w. A router whose iptables is not that multicall host
	// has no authenticated restore, and the program takes its staged fallback instead.
	for _, r := range []struct{ fn, tool, applet, path string }{
		{"iptables_restore", executionToolIptables, "iptables-restore", artifact.IptablesTool.ResolvedPath},
		{"ip6tables_restore", executionToolIp6tables, "ip6tables-restore", artifact.IP6Tool.ResolvedPath},
	} {
		if filepath.Base(r.path) == "xtables-multi" && executionMulticallApplet(r.path, r.tool) != "" {
			fmt.Fprintf(&b, "%s() { %s %s \"$@\"; }\n", r.fn, r.path, r.applet)
			continue
		}
		fmt.Fprintf(&b, "%s() { return 1; }\n", r.fn)
	}
	return b.String(), nil
}

// keeneticKernelPBRPresent reports whether this router carries the tools the Keenetic plane needs.
//
// It answers the capability question — may Fast/Hybrid be offered here — and deliberately stops at
// presence. iptables has no whole-ruleset --check, so the only way to dry-run the plane would be to
// install it, and mutating a live router to answer "what could you do" is not a trade worth making.
// Nothing is executed on the strength of this: the artifact records each binary's digest and the
// executor re-verifies it before and after running anything.
// A variable so tests can stand in a router that has the tools.
var keeneticKernelPBRPresent = func() bool {
	for _, tool := range []string{executionToolIpset, executionToolIptables} {
		if _, err := exec.LookPath(tool); err != nil {
			return false
		}
	}
	return true
}

// keeneticKernelPlaneCarriesLists reports whether the Keenetic kernel plane routes the lists in this
// routing mode: the tools being installed is not enough, the plane is built only in hybrid and fast
// (apply.go, applymaterialize.go). In tun and mixed - mixed is the default - a router with Entware's
// ipset and iptables was told its lists rode the plane, so neither NDM routes nor the compatibility
// core carried them and every list left by the WAN with a clean review.
func keeneticKernelPlaneCarriesLists(mode string) bool {
	return (mode == "hybrid" || mode == "fast") && keeneticKernelPBRPresent()
}

// keeneticNativeResolver reports whether WayHop's own forwarder carries the profile's DNS plane on
// this router: a routing mode whose datapath is not the core's TUN (fast, or mixed, KeeneticOS's
// native integration mode), and the setting on. The forwarder runs in this process, so nothing on
// the router has to be probed for it.
func keeneticNativeResolver(cfg config.Config) bool {
	switch desiredRoutingMode(cfg) {
	case "fast", "mixed":
		return cfg.NativeResolverOn()
	}
	return false
}

// keeneticDomainsViaDNSMasq reports whether a domain can reach the kernel plane on this router.
//
// It needs both halves: the plane itself, and a resolver that can put an answer into an ipset. With
// only one of them a domain list is unroutable here and must still pull in the proxy core — routing
// nothing while reporting success is the failure this guards against.
func keeneticDomainsViaDNSMasq() bool {
	if !keeneticKernelPBRPresent() {
		return false
	}
	_, err := exec.LookPath(executionToolDnsmasq)
	return err == nil
}

// keeneticKernelCarriesDomains reports whether a LISTED NAME reaches transparently-routed LAN
// traffic without sing-box in the path.
//
// On KeeneticOS with the resolver wired it does: dnsmasq is handed `ipset=/name/…/set` for every
// listed name, so each answer becomes a set member at query time, and the mangle rule marks packets
// to that member. A LAN device is policy-routed on its first connection after the lookup, TUN or no
// TUN, in routing mode "fast" too.
//
// It reads the CAPTURE rather than probing again, so the answer describes the apply being performed
// rather than the router a moment later. capture.DomainsViaDNSMasq already implies the kernel plane
// (keeneticDomainsViaDNSMasq requires keeneticKernelPBRPresent), which is why the plane is not
// re-tested here.
//
// Deliberately NOT consulted: whether the plan materializes a proxy core. It usually does on this
// router — the DNS plane alone is enough to make keenetic.PlanRequiresCore true — so keying on it
// would leave a false warning firing. A core existing for DNS says nothing about who matches routing-list names; dnsmasq still fills
// the sets and the kernel still marks the packets.
func keeneticKernelCarriesDomains(capture *executionNativeCaptureV1) bool {
	return capture != nil && capture.DomainsViaDNSMasq
}

// keeneticPBROptions is the plan-independent shape of the Keenetic plane. WanIface comes from the
// host facts rather than render_ipset.go's default, which is a live router.
//
// The LAN bridge is recorded even with interception off. The teardown deletes the DNS redirect and
// the encrypted-DNS refusals on it whatever this plane's own switches were, because the plane it
// replaces may have had them on, and without an interface it could delete nothing.
//
// BootRestore and BackstopReady are the boot paths of the plane: the restore file the
// program rebuilds missing sets from, written beside the hook at Apply, and the tmpfs stamp the
// daemon writes once it has filled the kill switch backstop since boot.
func keeneticPBROptions(wanIface string) pbr.IpsetOptions {
	return pbr.IpsetOptions{WanIface: wanIface, DNSInterceptLAN: keeneticLANIface,
		BootRestore: keeneticPBRRestorePath, BackstopReady: ksBackstopReadyStamp, BootLearned: ksLearnedPath}
}

// keeneticLANIfaces is the interfaces traffic can be forwarded from, without the WAN uplink and the
// TUNs the core opens for the plane, valid interface names only, sorted: the bridges of every segment (Home, Guest, ...)
// and also the router's VPN servers and tunnels whose traffic is routed on (a kill switch backstop
// matching the bridges only would not hold a VPN server's clients and a site-to-site tunnel's
// traffic in NDM's rebuild window).
func keeneticLANIfaces(ifaces []string, wan string) []string {
	var out []string
	for _, b := range ifaces {
		if b != wan && b != pbr.HandoffIfaceDefault && !pbr.IsCoreTunIface(b) && validWANInterfaceName(b) && !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	slices.Sort(out)
	return out
}

// keeneticLANIface is where clients arrive on KeeneticOS: the bridge every LAN segment joins. DNS
// interception must be bound to it — the same redirect on the WAN side would capture the router's own
// upstream queries and answer them with itself.
const keeneticLANIface = "br0"

// keeneticPBROptionsFor is keeneticPBROptions plus the parts that depend on the PROFILE rather than
// the host: today, whether clients' DNS is intercepted.
func keeneticPBROptionsFor(wanIface string, p *model.Profile) pbr.IpsetOptions {
	o := keeneticPBROptions(wanIface)
	if p != nil && p.DNS != nil && p.DNS.Enabled && p.DNS.Intercept {
		o.DNSIntercept = true
		o.DNSRejectEncrypted = p.DNS.InterceptRejectEncrypted
	}
	return o
}

// buildKeeneticKernelIpsetArtifact renders the plan into the bytes the executor will run. The two
// scripts carry the preamble so the artifact is self-contained: the netfilter.d hook installs the
// same bytes and therefore re-asserts exactly what was reviewed, not a re-render that could have
// drifted with the profile.
func buildKeeneticKernelIpsetArtifact(
	plan *pbr.Plan,
	opt pbr.Options,
	io pbr.IpsetOptions,
	tools executionKernelIpsetArtifactV1,
) (*executionKernelIpsetArtifactV1, error) {
	if plan == nil {
		return nil, errExecutionInvalidCapture
	}
	artifact := tools
	artifact.WANIface = io.WanIface
	artifact.DynamicDomainSets = io.DynamicDomainSets
	artifact.FastDNSEnforce = io.FastDNSEnforce
	artifact.LANIfaces = append([]string(nil), io.LANIfaces...)
	artifact.KillSwitchDNS = io.KillSwitchDNS
	artifact.FakeIPDNS, artifact.FakeIPState = io.FakeIPDNS, io.FakeIPState
	artifact.HandoffIface = io.HandoffIface
	artifact.BackstopPref = io.BackstopPref
	artifact.FillTool, artifact.BootHoldLift = io.FillTool, io.BootHoldLift
	preamble, err := keeneticPBRPreamble(artifact)
	if err != nil {
		return nil, err
	}
	artifact.Restore = []byte(plan.RenderIpsetRestore(io))
	artifact.Script = []byte(preamble + plan.RenderKeeneticScript(opt, io))
	artifact.Teardown = []byte(preamble + plan.RenderTeardownScript(opt, io))
	artifact.SetNames = append([]string(nil), plan.IpsetNames(io)...)
	if artifact.SetNames == nil {
		artifact.SetNames = []string{}
	}
	// DnsmasqIpsetConfig is empty for a plan with no domain zone; keep it empty rather than nil so
	// the artifact encodes identically whether or not the plan ever had domains.
	artifact.DnsmasqConf = []byte(plan.DnsmasqIpsetConfig(io, keeneticPBRDnsmasqMaxLine))
	if artifact.DnsmasqConf == nil {
		artifact.DnsmasqConf = []byte{}
	}
	if !validExecutionKernelIpsetArtifact(artifact) {
		return nil, errExecutionInvalidCapture
	}
	return &artifact, nil
}

// keeneticPBRDnsmasqMaxLine bounds one generated `ipset=` line. dnsmasq accepts long lines, but a
// single unbounded one is unreadable in a config an operator may have to inspect on a router with
// only vi, so the renderer splits by domain count instead.
const keeneticPBRDnsmasqMaxLine = 1024

// validExactKernelPresentIpsetArtifact is the ipset plane's answer to
// validExactKernelPresentArtifact, and keeps that function's real guarantee: the stored artifact
// must be byte-identical to what the stored plan renders. Re-deriving it here is what stops a
// tampered or stale blob from being executed as if it had been reviewed — the tool identities the
// preamble is built from live in the artifact, so the render is reproducible.
//
// It also requires the nft fields to be empty. A single artifact carrying both planes would leave
// the executor free to pick, and only one of them can be the reviewed program.
func validExactKernelPresentIpsetArtifact(artifact executionKernelArtifactV1) bool {
	if artifact.Plan == nil || artifact.Ipset == nil ||
		len(artifact.Nft) != 0 || len(artifact.IP) != 0 || len(artifact.Offload) != 0 ||
		len(artifact.Teardown) != 0 ||
		artifact.NFTTool != (ExecutionToolIdentityV1{}) || artifact.IPTool != (ExecutionToolIdentityV1{}) {
		return false
	}
	stored := *artifact.Ipset
	if !validExecutionKernelIpsetArtifact(stored) {
		return false
	}
	rendered, err := buildKeeneticKernelIpsetArtifact(artifact.Plan, exactKernelOptions(), keeneticStoredPBROptions(stored), stored)
	return err == nil && sameKeeneticProgram(&stored, rendered)
}

// keeneticStoredPBROptions is the rendering options a stored artifact keeps.
func keeneticStoredPBROptions(stored executionKernelIpsetArtifactV1) pbr.IpsetOptions {
	io := keeneticPBROptions(stored.WANIface)
	io.DynamicDomainSets = stored.DynamicDomainSets
	io.FastDNSEnforce = stored.FastDNSEnforce
	io.LANIfaces, io.KillSwitchDNS, io.HandoffIface = stored.LANIfaces, stored.KillSwitchDNS, stored.HandoffIface
	io.FakeIPDNS, io.FakeIPState = stored.FakeIPDNS, stored.FakeIPState
	io.BackstopPref = stored.BackstopPref
	io.FillTool, io.BootHoldLift = stored.FillTool, stored.BootHoldLift
	return io
}

// sameKeeneticProgram reports that a and b install the same plane.
func sameKeeneticProgram(a, b *executionKernelIpsetArtifactV1) bool {
	return bytes.Equal(a.Restore, b.Restore) &&
		bytes.Equal(a.Script, b.Script) &&
		bytes.Equal(a.Teardown, b.Teardown) &&
		bytes.Equal(a.DnsmasqConf, b.DnsmasqConf) &&
		slices.Equal(a.SetNames, b.SetNames)
}

func validExecutionKernelIpsetArtifact(artifact executionKernelIpsetArtifactV1) bool {
	if !validExecutionToolIdentity(artifact.IpsetTool, executionToolIpset) ||
		!validExecutionToolIdentity(artifact.IptablesTool, executionToolIptables) ||
		!validExecutionToolIdentity(artifact.IP6Tool, executionToolIp6tables) ||
		!validExecutionToolIdentity(artifact.IPTool, executionToolIP) ||
		!validExecutionToolIdentity(artifact.ShellTool, executionToolShell) {
		return false
	}
	// A plane that marks nothing is not a plane. An empty Script would install no chain at all while
	// the ledger recorded an ensure-present kernel action, and postcheck would then confirm an empty
	// program as healthy.
	if len(artifact.Script) == 0 || len(artifact.Teardown) == 0 {
		return false
	}
	// Domain sets are the only reason dnsmasq participates. Requiring its identity only when the
	// config is non-empty keeps a pure IP-CIDR plan installable on a router with no dnsmasq.
	if len(artifact.DnsmasqConf) != 0 && !validExecutionToolIdentity(artifact.DnsmasqTool, executionToolDnsmasq) {
		return false
	}
	for _, name := range artifact.SetNames {
		if !validExecutionIdentityText(name, executionMaxToolVersionBytes) {
			return false
		}
	}
	return true
}
