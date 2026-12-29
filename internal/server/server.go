// Package server exposes the wayhop HTTP API and serves the embedded web UI.
package server

import (
	"context"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/awg"
	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/dnscheck"
	"wayhop/internal/exithist"
	"wayhop/internal/failover"
	"wayhop/internal/failsafe"
	"wayhop/internal/health"
	"wayhop/internal/initserver"
	"wayhop/internal/model"
	"wayhop/internal/nativedns"
	"wayhop/internal/netdiag"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/plugin"
	"wayhop/internal/salvage"
	"wayhop/internal/serverstore"
	"wayhop/internal/speedtest"
	"wayhop/internal/store"
	"wayhop/internal/tgbot"
	"wayhop/internal/traffic"
	"wayhop/internal/updater"
	"wayhop/internal/version"
	"wayhop/internal/watchdog"
)

// Server wires the HTTP handlers to the daemon's components.
type Server struct {
	// keeneticNamesUnread: dnsmasq did not restart for the last Apply's names (keeneticPolicyReload).
	keeneticNamesUnread atomic.Bool
	// restored is what a start did about lost settings files, until somebody read it (appliedprofile.go).
	restored atomic.Pointer[[]salvage.Event]
	cfg      *config.Config
	// hostCheck is the Host guard's decider (Handler), shared so its snapshot of the router's own
	// addresses and its rate limit hold for every caller.
	hostCheck *hostDecider
	// nativeResolver is WayHop's own DNS forwarder for a plan that runs no proxy core (nativeresolver.go).
	nativeResolver nativeResolverRuntime
	// routerDNS is dnsmasq's forward to WayHop's resolver (routerdns.go).
	routerDNS routerDNSRuntime
	// routeHints counts direct connections that hang and checks them through an exit (routehints.go).
	routeHints routeHintState
	// routes is the route table Handler registered, with each route's access class: GET /api/routes.
	routes []routeInfo
	// wanRun replaces the commands Multi-WAN and tunnelraise.go run (ubus, ip, ping): a test seam. nil = the real ones.
	wanRun wanCommand
	// wanFIB replaces the question "which route does the kernel use for this address": a test seam.
	wanFIB func(netip.Addr) (fibRoute, error)
	// warp is the Cloudflare WARP registration's state (warp.go).
	warp warpState
	// fakeIP answers FakeIP lists' names and keeps their kernel mappings (fakeipruntime.go).
	fakeIP fakeIPRuntime
	// routingUndo keeps what recent routing-list deletes removed, for the panel's Undo (routingundo.go).
	routingUndo routingUndoBox
	// streams ends the long-lived streaming responses when the daemon shuts down (shutdown.go).
	streams streamStop
	hub     *traffic.Hub
	// ifaceHist is a RAM-only ring of per-interface counter snapshots (last few minutes) so a fresh
	// dashboard seeds its per-interface graph from history instead of an empty plot. See ifacehistory.go.
	ifaceHist *ifaceRing
	// dayHist is the coarse 24h companion to ifaceHist: one activity bucket per minute, RAM-only.
	dayHist *dayRing
	// outbound derives an approximate per-outbound throughput from Clash /connections, so proxy exits
	// (VLESS/SOCKS — no kernel interface) show a speed on the dashboard too. See ifacehistory.go.
	outbound *obSampler
	// exitHist is each exit's traffic over the last day (minute and ten-minute buckets), RAM-only,
	// fed by SampleInterfacesLoop (exittraffic.go).
	exitHist *exithist.History
	clash    *clash.Client
	singbox  *core.SingBox
	// tunnelMissing are the connections in the core whose server's name is not found (tunnelnames.go).
	tunnelMissing atomic.Pointer[map[string]bool]
	// coreProbe* is the last answer of the core's API as /api/health asked it (see coreAnswers).
	// engineInstallMu serialises engine installs end to end (see handleUpdaterInstall).
	engineInstallMu sync.Mutex
	coreProbeMu     sync.Mutex
	coreProbeAt     time.Time
	coreProbeOK     bool
	store           *store.Store
	updater         *updater.Updater
	monitor         *health.Monitor
	// tunnelTruth runs the first look at the router's adopted tunnels, before the first health answer.
	tunnelTruth sync.Once
	// cidrChecks records when each routing list was last FETCHED, which is not when it last
	// changed — see cidrchecked.go.
	cidrChecks *cidrCheckState
	failsafe   *failsafe.Manager
	plugins    *plugin.Manager
	watchdog   *watchdog.Watchdog
	servers    *serverstore.Store
	jobs       *initserver.JobManager
	auth       *authManager
	// startedAt bounds what the failover log can possibly contain: it lives in RAM, so an empty log
	// means "nothing since this time", not "nothing ever". The Failover page says which.
	startedAt time.Time
	// boundListen is the address the panel was opened on at this start: config.Listen before any save
	// moved it, the -listen flag's included.
	boundListen string
	// feedFails records the routing lists whose feed refreshes keep failing; see feedfailures.go.
	feedFails feedFailures
	// feedCore is the short-lived sing-box that fetches a feed through a connection no running core
	// carries; see feedcore.go.
	feedCore feedCore
	// feedAuto is what the feed auto-apply knows per routing list (last outcome, schedule, guards) and
	// its test hooks; see feedauto.go.
	feedAuto feedAutoBox
	// follow keeps the addresses of the device groups' devices current; see devicefollow.go.
	follow deviceFollowBox
	// engineUpd is the cached "this build generates another configuration" verdict; see engineupdate.go.
	engineUpd engineUpdateBox
	// compAuto is the component updater's state (checks, automatic installs, the unapplied-changes
	// reminder) and its test hooks; see compupdate.go.
	compAuto compAutoBox
	// keeneticLeft records the WayHop-created KeeneticOS tunnels last found changed outside WayHop;
	// see keeneticleft.go.
	keeneticLeft keeneticLeftAsIs
	// The optional-module (Plugins/IPTV) subsystem is not part of this build.
	// deferred_features_test.go keeps it out: it asserts the routes 404 and the IPTV assets are not
	// embedded.
	// routingProbes holds each routing list source's last reachability answer (handleRoutingStatus).
	routingProbeMu sync.Mutex
	routingProbes  map[string]routingProbe
	// sourceFailures holds, per routing list ID, the last failed probe of its rule-set source; a
	// successful probe deletes it. Unlike routingProbes it does not expire, so Review still names a
	// failing source minutes after the Routing page showed it (see sourceFailureFindings).
	sourceFailures map[string]sourceFailure
	// dnsLists is what Review read of the lists DNS rules name (dnsreview.go).
	dnsLists listShapes

	cfgMu sync.Mutex // serializes all s.cfg field writes + Save() + reads
	// sbConfigPath mirrors s.cfg.SingBox.Config for readers that cannot take cfgMu (stateDir runs on
	// paths that may already hold it). Written under cfgMu by noteSingBoxPath after every s.cfg write.
	sbConfigPath atomic.Pointer[string]
	// dataDirPath mirrors s.cfg.DataDir the same way, for the one reader that needs it under the
	// apply-state lock (legacyAppliedSnapshotPath).
	dataDirPath atomic.Pointer[string]
	// coreRuleSets is the set of rule-set files last installed for the core (coreruleset.go): what
	// the supervisor's pre-start hook puts back before any start. nil until the first is known.
	coreRuleSets atomic.Pointer[[]executionRuleSetFileV1]
	applyMu      sync.Mutex // serializes Apply, confirm, rollback, boot converge and the reconcile loop
	// speedMu lets one throughput test run at a time, the panel's and the Telegram bot's alike: two
	// at once share the line, and each would report about half of it.
	speedMu sync.Mutex
	// speedRunOf is nil in production (the real run, see speedRun); tests answer for the panel's run,
	// so which path it took (through the core, straight out, or bound to the kernel tunnel link) and
	// what the answer calls that path can be checked without a network.
	speedRunOf func(ctx context.Context, viaProxy bool, link string, bytes int) (speedtest.Result, error)

	// nativeOperations names the exact NDM operations the Keenetic adapter implements (set at
	// StartApply on that platform); the capability evaluator offers native adoption/creation only
	// when it is populated.
	nativeOperations map[string]bool

	// applyState is the apply-state record (what WayHop last applied); applyStateDir is where it
	// lives once StartApply told us the startup config path. See applystate.go.
	applyState    applyStateStore
	applyStateDir string
	// bootDroppedPlan is the kernel plan of the Test state the previous process left installed;
	// convergeOnBoot moves its flows once the committed plane is back (see ctflush.go).
	bootDroppedPlan *pbr.Plan
	// bootLive is that Test state when it is still on the router and boot must roll it back rather
	// than discard it (liveNeedsRollbackOnBoot); nil otherwise.
	bootLive *appliedRevision
	// bootIDOf is nil in production (reads /proc/sys/kernel/random/boot_id); tests answer for it.
	bootIDOf func() string
	// failSafePingOf is nil in production (netdiag.Ping); tests answer for the fail-safe window's
	// connectivity ping, which would otherwise measure the developer host's own internet.
	failSafePingOf func(ctx context.Context, host string, count int) netdiag.PingResult
	// failSafeReachOf is nil in production (a request through the core's probe inbound); tests answer
	// whether the fail-safe's request through the default exit came back.
	failSafeReachOf func(tag string) (ok, ran bool)
	// applyStage / applyInProgress publish the running Apply's step for GET /api/apply/status.
	applyStage      atomic.Value
	applyInProgress atomic.Bool
	// ownCoreOf stands in for the core's state in tests (fastdns_routed.go, ownCoreRuns).
	ownCoreOf func() bool
	// ksb holds the kill switch backstop's routes (killswitchbackstop.go).
	ksb ksBackstop
	// ksl persists the learned members of kill-switched domain sets for the boot fill
	// (killswitchlearned.go).
	ksl ksLearned
	// ksn holds the addresses kill-switched names were reached at, for the nft guard's sets and
	// their file (killswitchnames.go).
	ksn ksNames
	// ksLearn is the plan the learn loop reads the core's connections for (killswitchlearn.go).
	ksLearn atomic.Pointer[ksLearnTarget]
	// offKeep walks the kill-switched names while routing is off (routingoffkeep.go).
	offKeep offKeepState
	// panelCert is the panel's HTTPS certificate (paneltls.go), nil without panel_tls; under cfgMu.
	panelCert *PanelCert
	// panelOwnMu is held while the pair added in Settings is written, put in service or removed: a removal and
	// an upload at the same time left a setting whose files were gone.
	panelOwnMu sync.Mutex
	// panelNonces back the plain page's move to HTTPS (panelupgrade.go).
	panelNonces panelNonces
	// panelACMEv is the panel certificate's renewal loop (panelacmeloop.go), made on first use.
	panelACMEOnce sync.Once
	panelACMEv    *panelACME
	// ksLocal is the router's own routes as the nft guard is told them (killswitchlocal.go).
	ksLocal ksLocal
	// ksRemote is the kill-switched remote lists' prefixes as the nft guard is told them
	// (killswitchremote.go).
	ksRemote ksRemote
	// fastDNS is the fast DNS plane's runtime state (fastdns.go): the remote rule-sets decompiled into
	// RAM and the dnsmasq snippet last written.
	fastDNS fastDNSRuntime
	// bg joins the goroutines started and not waited for (background.go).
	bg background
	// ksGuardTx is held over a load of the nft guard with its replay of the learned addresses, and
	// over a learn pass's change of them, so neither can fall between the other's two halves.
	ksGuardTx sync.Mutex
	// ksCoreSeen is whether the core ran at the last reconcile tick (killswitchnft.go coreReturned).
	ksCoreSeen atomic.Int32
	// coreRules watches the core's own routing rules (corerules.go); under applyMu.
	coreRules coreRulesWatch
	// tunnelRaise watches the devices of the tunnels WayHop made on OpenWrt (tunnelraise.go); under applyMu.
	tunnelRaise tunnelRaise
	// tunnelZoneRead is the router's firewall zones as last read (tunnelzone.go).
	tunnelZoneRead tunnelZoneRead
	nativeWG       nativeWG   // the packages for the router's own WireGuard being installed (nativewg.go)
	dnsFull        dnsFullJob // dnsmasq-full being put in dnsmasq's place (dnsmasqfull.go)
	// handshakes are the last answers of the servers of tunnels that are down (handshake.go); readHandshake
	// replaces the reading itself in tests.
	handshakes    handshakeReads
	readHandshake func(ctx context.Context, id, iface string) (health.Handshake, int64)
	// unitHeld is the device each group's table last held, by the unit's owner; under applyMu.
	unitHeld map[string]string
	// coreFW keeps the router's firewall in force over what the core captures (corefirewall.go).
	coreFW coreFirewall
	// hok keeps the route into the overlap hand-off TUN (handoffcore.go).
	hok handoffRouteKeeper
	// ctk keeps the routes into the core's TUNs of the lists sent to a proxy (coretuns.go).
	ctk coreTunKeeper
	// leaks resets flows that left by the WAN while the marking chain was rebuilt (leaksweep.go).
	leaks leakSweeper
	// kernelPlaneState is the last kernel-plane observation (postcheck / reconcile), for /api/state.
	kernelPlaneState atomic.Int32
	// execOps is nil in production (the real adapters); tests inject fakes. See applyexec.go.
	execOps *applyExecOps
	// hostProbeOf is nil in production (the real host probe); tests inject one so an Apply neither
	// shells out to the developer host nor is limited to the platform it happens to run on.
	hostProbeOf func(context.Context, DesiredSnapshot) (hostProbeV1, error)
	// dnsPlatformOf, dnsRunnerOf, chainHostOf and ifindexOf are nil in production (the real router's DNS
	// stack); tests inject them, because a dnsmasq and its tunnels cannot be arranged on the test host.
	dnsPlatformOf func() string
	dnsRunnerOf   nativedns.Runner
	chainHostOf   func() nativedns.ChainHost
	ifindexOf     func(string) int
	// The DNS check keeps one in-memory job. Its host operations are seams so tests never turn the
	// development machine into a router or send probes off it.
	dnsCheckMu            sync.Mutex
	dnsCheckRunning       bool
	dnsCheckCancel        context.CancelFunc
	dnsCheckProgress      dnscheck.Progress
	dnsCheckReport        *dnscheck.Report
	dnsCheckNetOf         func() dnscheck.Net
	dnsCheckProbeOf       func(context.Context, string, []byte) error
	dnsCheckWaitOf        func(context.Context, time.Duration) error
	dnsCheckRandomOf      func() string
	dnsCheckWANOf         func() (string, error)
	dnsCheckIfaceExistsOf func(string) bool
	// The encrypted-resolver quick list has one running job and a finished report per via. Its network
	// and election seams keep handler tests on fakes rather than the development host's routes.
	dnsFastMu           sync.Mutex
	dnsFastRunning      bool
	dnsFastCancel       context.CancelFunc
	dnsFastProgress     dnscheck.Progress
	dnsFastReports      map[string]*dnscheck.FastReport
	dnsFastNetOf        func() dnscheck.FastNet
	dnsServerTestMu     sync.Mutex // dnsservertest.go
	dnsFastMeasureOf    dnsFastMeasureFunc
	dnsFastGroupIfaceOf func(*model.Profile, *model.Group) (string, error)
	// dnsAuto is the Encrypted DNS card's opt-in daily switch to the fastest resolver (dnsauto.go).
	dnsAuto dnsAutoBox
	// binaryPresentOf is nil in production (the real engine-binary lookup); tests inject one because
	// the lookup ends in exec.LookPath, so a developer who happens to have `awg` installed would turn
	// every test about a missing-engine finding into a silent skip.
	binaryPresentOf func(string) bool

	// devNoAuth disables panel authentication for development. Set only by the --dev-no-auth process
	// flag; nothing in config.json can reach it, so it cannot outlive the process that asked for it.
	devNoAuth bool

	// pbrRunner is the kernel-PBR command runner; a non-ExecRunner (a test RecordRunner) marks a
	// test that wants the plane logic to run without touching the host (see kernelPBRAvailable).
	pbrRunner pbr.Runner
	// uciReader is nil in production (the real reader) and injected by tests; see netvpnplan.go.
	uciReader            uciReadFunc
	keeneticConfigReader keeneticConfigReadFunc
	// keeneticInterfacesReader reads `show interface` (each WireGuard interface's own public key);
	// nil means the real bounded ndmc read. Tests inject a stand-in.
	keeneticInterfacesReader keeneticConfigReadFunc
	// keeneticPolicyReader reads `show ip policy`; nil means the real bounded ndmc read. Tests inject
	// the measured shape.
	keeneticPolicyReader keeneticConfigReadFunc
	// discoverOf is nil in production (netvpn.DiscoverAll); tests give the native-tunnel discovery a
	// router. See vpndiscover.go.
	discoverOf func(context.Context) netvpn.Discovery
	// interfaceProbe is nil in production (probeExecutionInterface); tests give the router interfaces.
	interfaceProbe executionInterfaceProbe
	// offloadObserver is nil in production (the bounded/cancellable strict observer). Tests inject a
	// captured fixture so API truth can be checked without reading the development host's /proc.
	offloadObserver func(context.Context, string, string) (platform.OffloadState, []string)
	// dnsUpstreamsOf answers which resolvers this router's own lookups go to, and whether that could
	// be read; nil is the real reader. Injected by tests — a development host has no router
	// resolv.conf, and the cases worth asserting are exactly the ones it cannot produce.
	dnsUpstreamsOf func() ([]string, bool)
	// netifdProtosOf answers which netifd protocol handlers the router has; nil is the real probe.
	// Injected by tests: no development host has /lib/netifd/proto, so the real answer there is
	// "not probed", which refuses nothing and would make every capability assertion vacuous.
	netifdProtosOf func() netvpn.RouterProtos
	// pmCoreHook is the routing core as the package-manager delegation sees it; nil is the real one.
	// Injected by tests, which cannot make a *core.SingBox report Running() without a live process —
	// and a running core is the only state that guard is about. See updaterpm.go.
	pmCoreHook *pmCoreState
	// awgProbeOf is nil in production (awg.ProbeHost); tests give the AmneziaWG component a router.
	awgProbeOf func() awg.Probe
	// awgKernelReadsOf is nil in production (the netifd handler and /sys/module/amneziawg); tests give
	// the AmneziaWG kernel capture a router. See awgkernel.go.
	awgKernelReadsOf *awgKernelReads
	// netifdStaleOf and networkRestartOf are nil in production (/proc and the handler's ctime; the
	// detached /etc/init.d/network restart); tests inject. awgNetifdPending is what the last AmneziaWG
	// install reported about netifd, for when its state cannot be measured. See awgnetifd.go.
	netifdStaleOf    func() (stale, known bool)
	networkRestartOf func() error
	// detectCaps replaces the probe of the host in tests.
	detectCaps       func() platform.Capabilities
	awgNetifdPending atomic.Bool
	// awgUserspaceRunningOf is nil in production (the plugin manager's amneziawg-go procs); tests say
	// which AmneziaWG connections run on amneziawg-go now.
	awgUserspaceRunningOf func() []string
	// routeTables is nil in production (iproute2, see tableIO); tests replace how the list-routing
	// loop reads and writes table defaults and asks whether a device is up.
	routeTables *routeTableIO
	// unitElector is the kernel plane's runtime election (kernelelect.go), created on first use. It
	// holds per-table decision state and the log the Failover page reads.
	unitElectorOnce sync.Once
	unitElector     *failover.TableElector
	// coreOrder drives the core's "in order" groups (selectors) in order (coreorder.go), created on
	// first use.
	coreOrderOnce sync.Once
	coreOrder     *failover.CoreElector
	// coreOrderSel replaces the Clash API for coreOrderTick in tests; nil = s.clash.
	coreOrderSel coreOrderProxies
	// electedMemPath overrides the RAM file the elector remembers its members in (electedsticky.go);
	// tests point it into their temp dir. "" = /tmp/wayhop/elected.json on Linux, none elsewhere.
	electedMemPath string
	// fastest is the per-list "fastest tunnel" scheduler, probe cache and journal writer
	// (listfastest.go).
	fastest fastestState
	// throughput is the capped RAM result store, budget and serialized manual/scheduled work queue.
	throughput throughputState
	dataChecks dataChecks // datacheck.go
	// Test seams; nil selects the real interface-bound downloader, WAN discovery and clock.
	throughputRunOf    func(context.Context, model.Endpoint, string, speedtest.DownloadOptions) (speedtest.DownloadResult, error)
	throughputWANOf    func() (string, error)
	throughputNowOf    func() time.Time
	throughputJitterOf func(time.Duration) time.Duration
	throughputAliveOf  func(string) bool
	// throughputCoreRunningOf and throughputCoreRunOf are nil in production: whether the proxy core
	// runs, and the download through its probe inbound (throughputcore.go).
	throughputCoreRunningOf func() bool
	throughputCoreRunOf     func(context.Context, coreExit, speedtest.DownloadOptions) (speedtest.DownloadResult, error)
	// throughputMemAvailableOf is nil in production (ramdir.MemAvailable): the memory gate of a
	// measurement through the core.
	throughputMemAvailableOf func() (int64, bool)
	// tableRestoreErr is the last refusal per family/table the route restore logged (under
	// listFailoverErrMu), so a device that keeps failing is reported once, not every tick.
	tableRestoreErr map[string]string
	// platformOf is nil in production (platform.Detect); injected so the refusal paths below can be
	// exercised on a dev box, which is never OpenWrt and would otherwise stop every test at the door.
	platformOf func() platform.Platform
	// coreGuard is the core guard's bookkeeping (coreguard.go). coreGuardObserveOf and
	// coreGuardBuildOf are nil in production (the core manager and watchdog; the real derive and
	// materialize); tests answer for them.
	coreGuard coreGuardRuntime
	// guardBypass sends WayHop's own lookups past dnsmasq while the guard's form refuses every name
	// (coreguardrecovery.go); nil otherwise. guardFormLive is the guard record whose form is what the
	// router runs right now (no Test over it, routing on), nil otherwise: the bypass applies only while
	// its record is that one.
	guardBypass   atomic.Pointer[guardBypassState]
	guardFormLive atomic.Pointer[coreGuardRecord]
	// lookups answers WayHop's own lookups when the router's DNS does not (lookupfallback.go).
	lookups            lookupFallback
	demoHostKeys       sync.Map // host:port asked for in the demo (scanHostKey)
	coreGuardObserveOf func() coreObservation
	coreGuardBuildOf   func(context.Context, *appliedRevision) (*coreGuardForm, error)
	// coreVer remembers the configured sing-box's `version` answer per binary identity, for the
	// generator's schema gate (see coreversion.go). coreVersionOf is nil in production (runs the
	// binary); tests answer for it.
	coreVer       coreVersionCache
	coreVersionOf func(ctx context.Context, bin string) (string, error)
	ui            fs.FS
	etagOnce      sync.Once // computes the UI asset ETag lazily, once
	etag          string
	caps          capCache         // cached capability evaluation; see capabilitySet()
	hostVerdicts  hostVerdictCache // kernel-PBR and accelerator verdicts, as fresh as caps (see kernelPBRAvailable, accelKind)
	exitIP        exitIPState      // cached public-exit-IP lookup for the Dashboard hero
	exitTiles     exitTilesState   // cached per-egress exit grid (name + WAN IP + geo per endpoint)
	// markExitResolver cache: the connmark→exit-tag map (Dashboard live-connections table) is
	// derived from a full Profile() clone + pbr.Compile() that only changes on Apply, yet it was
	// recomputed on EVERY /api/conntrack poll. Cache the resolver and recompute at most once per
	// exitResolverTTL (a few seconds of staleness on a display label is harmless).
	exitResolverMu  sync.Mutex
	exitResolver    func(uint32) string
	exitResolverExp int64 // unix-ms; recompute the mark→exit resolver after this

	// nativeOnly datapath verdict cache: DatapathNativeOnly walks a full Profile() clone on
	// EVERY /api/health poll (~5s) even though it only changes when the profile or routing
	// mode does. Cache it keyed on (store gen, routing mode) — a hit skips both the clone and
	// the walk. Not a TTL cache: gen makes it exact, so there is no staleness window.
	nativeOnlyMu   sync.Mutex
	nativeOnlyGen  uint64
	nativeOnlyMode string
	nativeOnlyVal  bool
	nativeOnlyOK   bool

	subStatus subRefreshStatus // last subscription auto-refresh outcome (for the Settings card)
	// subStatuses are the refresh outcomes of the subscriptions after the first, by ID (subStatusFor).
	subStatusMu sync.Mutex
	subStatuses map[string]*subRefreshStatus

	updErrMu sync.Mutex        // guards updErrs
	updErrs  map[string]string // engine id -> last install-failure reason, so the Updater can show WHY it failed after the toast fades / a reload

	// Last write outcome per routing-list family/table, so the failover owner reports a refusal once
	// rather than every tick. See noteListFailoverWrite.
	listFailoverErrMu sync.Mutex
	listFailoverErr   map[string]string

	// tg is the Telegram bot manager, built on first use (see tgbot.go).
	tgOnce     sync.Once
	tgConf     chatConfig // what the chats' changes keep (tgconfig.go)
	tg         *tgbot.Manager
	tgBootOnce sync.Once
	tgBoot     tgbot.BootInfo
	// tgDigestDay is the demo's record of the last daily digest; a router keeps it in a file.
	tgDigestMu  sync.Mutex
	tgDigestDay string

	// tgBridge is what the last Telegram-bridge sync decided (tgbridge.go). tgBridgeAddrsOf and
	// tgBridgeRoutesOf are nil in production (the interface's addresses, /proc/net/route); tests
	// give the bridge a LAN.
	tgBridge         tgBridgeState
	tgBridgeAddrsOf  func(name string) ([]net.Addr, error)
	tgBridgeRoutesOf func() map[string]bool
	// tgBridgeReapOf replaces the start-up reap of a leftover bridge (reapTelegramBridge) in tests.
	tgBridgeReapOf func()

	allowInternalFetch bool // test-only: skip the subscription-fetch SSRF dial guard so httptest (loopback) servers can be used
	// updInit and updSpawn are the self-update supervisor's seams (selfupdate_tx.go): nil = the real
	// init script and the real detached spawn.
	updInit  func() string
	updSpawn func(etc string, args ...string) error
	// updPIDFile is the supervisor's pid file ("" = updatetx.SupervisorPIDFile) and updZone the zone
	// update times are named in, the in-flight refusal and the rollback note (nil =
	// localtz.Location()), as seams for the same reason.
	updPIDFile string
	updZone    func() *time.Location
	// selfSwap is the release-asset swap (updater.SelfUpdateWith), as a seam for the same reason.
	selfSwap func(ctx context.Context, repo, tag, exe string, before func(string) error) (string, error)
	// selfBusy is set while a release archive of WayHop itself is downloaded and swapped in.
	selfBusy atomic.Bool

	// underlay is the carrier failover of carried tunnels (underlay.go): one controller per tunnel on
	// KeeneticOS, or the demo's in-memory tunnels.
	underlay underlayRuntime
}

// New builds a Server.
func New(cfg *config.Config, hub *traffic.Hub, cl *clash.Client, sb *core.SingBox, st *store.Store, mon *health.Monitor, ss *serverstore.Store, ui fs.FS) *Server {
	up := updater.New(filepath.Dir(cfg.SingBox.Bin), cfg.Updater.Arch, cfg.Updater.Mirrors)
	up.FeedOnly = version.Channel != ""
	if cfg.Demo {
		// The package-manager delegation only renders for an engine opkg or apk OWNS, and the dev host
		// has neither — so without this the whole feature would appear on no page and every UI gate
		// would walk past a control that was never drawn. Reads are shaped like a real apk; the
		// mutating verbs return what they WOULD have run and change nothing, because demo mode must
		// not touch host state.
		up.WithPM(updater.DemoPM())
		// Release lookups answer from the built-in catalogue rather than api.github.com. The demo is
		// what everything risky is clicked through on, and what the verification suite drives, so it
		// must not depend on a third party being reachable — see internal/updater/offline.go.
		up.Offline = true
	}
	pdir := filepath.Join(filepath.Dir(cfg.SingBox.Config), "plugins")
	s := &Server{cfg: cfg, hub: hub, clash: cl, singbox: sb, store: st, updater: up, monitor: mon, cidrChecks: newCIDRCheckState(),
		failsafe: failsafe.New(failsafe.DefaultDurations()), plugins: plugin.New(pdir, filepath.Dir(cfg.SingBox.Bin)),
		servers: ss, jobs: initserver.NewJobManager(), ui: ui, pbrRunner: pbr.ExecRunner{}, updErrs: map[string]string{},
		startedAt: time.Now(), boundListen: cfg.Listen, keeneticConfigReader: readKeeneticRunningConfig}
	s.noteSingBoxPath()
	s.loadRestored()
	s.ksb.ready = ksBackstopReadyStamp // set once, before any goroutine reads it
	s.ksb.coreUp = s.ownCoreRuns
	s.auth = newAuthManager(s)
	// NDM owns KeeneticOS's AmneziaWG kernel module: the plugin must not add links on it behind NDM's
	// back, so every AmneziaWG endpoint it runs there runs on amneziawg-go.
	if platform.Detect() == platform.Keenetic && !cfg.Demo {
		s.plugins.FirmwareOwnsAWGKernel()
	}
	// Component downloads consult the chosen path per connection, so a saved choice applies from the
	// first fetch and a group follows its healthy member without waiting for a config write.
	up.BindVia(s.updaterDownloadIface)
	// Every start of the core (the watchdog's included) first puts the routing lists' rule-set files and
	// the tunnel servers' addresses in place; the config cannot start without them.
	if sb != nil {
		sb.SetPreStart(s.ensureCoreFiles)
	}
	// Crash-restart supervision for sing-box (and best-effort the engine plugins).
	wd := watchdog.New("sing-box", sb)
	wd.SetPluginSupervisor(s.plugins.Supervise)
	if mon != nil {
		pm := s.plugins
		mon.SetPluginStateResolver(func(id string) (health.PluginState, bool) {
			for _, st := range pm.Status() {
				if st.ID == id {
					return health.PluginState{Running: st.Running, NeedsBinary: st.NeedsBinary, Reason: st.Reason}, true
				}
			}
			return health.PluginState{}, false
		})
	}
	// Route crash-restart alerts through s.alert so they read the CURRENT NotifyURL (a
	// Settings change is honored, not frozen at startup) and share one notifier path with
	// the fail-safe rollback/reboot alerts. No-op when no URL is configured.
	wd.SetNotify(s.alert)
	s.watchdog = wd
	// ~7.5 min of history at the 5s sample cadence (matches the client's MAXG=90 graph window).
	s.ifaceHist = newIfaceRing(90)
	s.dayHist = newDayRing()
	s.outbound = newObSampler() // per-outbound (proxy-exit) rate sampler, refreshed by SampleInterfacesLoop
	s.exitHist = exithist.New()
	return s
}

// Watchdog exposes the crash-restart supervisor so the daemon can Run it.
func (s *Server) Watchdog() *watchdog.Watchdog { return s.watchdog }

// Plugins exposes the engine-plugin manager so the daemon can stop the engines
// (nfqws2 procs, AmneziaWG interfaces) cleanly on shutdown.
func (s *Server) Plugins() *plugin.Manager { return s.plugins }

// Handler returns the root http.Handler with all routes mounted.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes = nil
	// Public bootstrap surface. Static assets contain no runtime state and health is liveness only.
	// Every other route is explicitly session-protected below, and route registration panics on an
	// unknown classification.
	s.route(mux, authRoutePublic, "GET /api/auth/status", s.handleAuthStatus)
	s.route(mux, authRoutePublic, "POST /api/auth/setup", s.handleAuthSetup)
	s.route(mux, authRoutePublic, "POST /api/auth/login", s.handleAuthLogin)
	s.route(mux, authRoutePublic, "POST /api/auth/resume", s.handleAuthResume)
	s.route(mux, authRoutePublic, "DELETE /api/auth/resume", s.handleForgetThisBrowser)
	s.route(mux, authRouteSession, "POST /api/auth/logout", s.handleAuthLogout)
	s.route(mux, authRouteSession, "POST /api/auth/password", s.handleAuthPassword)
	s.route(mux, authRouteSession, "GET /api/auth/remembered", s.handleRememberedList)
	s.route(mux, authRouteSession, "DELETE /api/auth/remembered/{id}", s.handleRememberedForget)
	s.route(mux, authRouteSession, "POST /api/auth/signout-others", s.handleSignOutOthers)
	s.route(mux, authRoutePublic, "GET /api/health", s.handleHealth)
	// The plain page's move to HTTPS: asked before anyone signs in (panelupgrade.go).
	s.route(mux, authRoutePublic, "GET /api/panel/https", s.handlePanelHTTPS)
	s.route(mux, authRoutePublic, "GET /api/panel/probe", s.handlePanelProbe)
	// The panel's own certificate: the account's business, never an API token's.
	s.route(mux, authRouteSession, "GET /api/panel/tls", s.handleGetPanelTLS)
	s.route(mux, authRouteSession, "PUT /api/panel/tls", s.handlePutPanelTLS)
	s.route(mux, authRouteSession, "POST /api/panel/tls/renew", s.handleRenewPanelTLS)
	s.route(mux, authRouteSession, "PUT /api/panel/tls/cert", s.handlePutPanelOwnCert)
	s.route(mux, authRouteSession, "DELETE /api/panel/tls/cert", s.handleDeletePanelOwnCert)
	// API tokens (apitoken.go) and the API description made from this table.
	s.route(mux, authRouteSession, "GET /api/tokens", s.handleTokens)
	s.route(mux, authRouteSession, "POST /api/tokens", s.handleTokenCreate)
	s.route(mux, authRouteSession, "DELETE /api/tokens/{id}", s.handleTokenDelete)
	s.route(mux, authRouteRead, "GET /api/routes", s.handleRoutes)
	s.route(mux, authRouteRead, "GET /api/health/endpoints", s.handleHealthEndpoints)
	s.route(mux, authRouteRead, "GET /api/failover/state", s.handleFailoverState)
	// Fastest tunnel per routing list (listfastest.go): state reads, a measurement on demand, and the
	// pin/exclude settings (staged like any edit, run by Apply).
	s.route(mux, authRouteRead, "GET /api/lists/fastest", s.handleFastestLists)
	s.route(mux, authRouteRead, "GET /api/lists/{id}/fastest", s.handleFastestList)
	s.route(mux, authRouteProtected, "POST /api/lists/{id}/fastest/probe", s.handleFastestProbe)
	s.route(mux, authRouteProtected, "POST /api/lists/{id}/fastest/pin", s.handleFastestPin)
	s.route(mux, authRouteProtected, "POST /api/lists/{id}/fastest/unpin", s.handleFastestUnpin)
	s.route(mux, authRouteProtected, "POST /api/lists/{id}/fastest/exclude", s.handleFastestExclude)
	s.route(mux, authRouteRead, "GET /api/failover/events", s.handleFailoverEvents)
	// Carried tunnels' carrier failover (underlay.go): state, a carrier chosen by hand, a try of the first path.
	s.route(mux, authRouteRead, "GET /api/underlay", s.handleUnderlay)
	s.route(mux, authRouteProtected, "POST /api/underlay/{id}/select", s.handleUnderlaySelect)
	s.route(mux, authRouteProtected, "POST /api/underlay/{id}/retry", s.handleUnderlayRetry)
	s.route(mux, authRouteRead, "GET /api/underlay/observe", s.handleUnderlayObserve)      // any WG-family tunnel, carried or not
	s.route(mux, authRouteProtected, "POST /api/underlay/{id}/diag", s.handleUnderlayDiag) // on-demand tunnel test, one at a time
	s.route(mux, authRouteRead, "GET /api/wan", s.handleWAN)                               // provider channels a tunnel can be pinned to (Multi-WAN)
	s.route(mux, authRouteRead, "GET /api/warp", s.handleWarp)                             // the Cloudflare WARP registration, without its secrets
	s.route(mux, authRouteProtected, "POST /api/warp", s.handleWarpCreate)                 // register (once) and build the WARP connection
	s.route(mux, authRouteProtected, "DELETE /api/warp", s.handleWarpDelete)               // delete the registration at Cloudflare
	s.route(mux, authRouteRead, "GET /api/health/history", s.handleHealthHistory)
	s.route(mux, authRouteProtected, "POST /api/health/test/{id}", s.handleHealthTest)
	s.route(mux, authRouteProtected, "/api/traffic/recent", s.handleTrafficRecent)
	s.route(mux, authRouteProtected, "/api/traffic/stream", s.handleTrafficStream)
	s.route(mux, authRouteRead, "GET /metrics", s.handleMetrics)

	// Profile API (M2b). Go 1.22 method+wildcard routing.
	s.route(mux, authRouteProtected, "POST /api/import", s.handleImport)
	s.route(mux, authRouteProtected, "POST /api/import/file", s.handleImportFile)
	s.route(mux, authRouteProtected, "POST /api/subscription", s.handleSubscription)
	s.route(mux, authRouteProtected, "GET /api/profile", s.handleGetProfile)
	s.route(mux, authRouteProtected, "POST /api/profile", s.handleRestoreProfile)
	s.route(mux, authRouteProtected, "POST /api/endpoints", s.handleUpsertEndpoint)
	s.route(mux, authRouteProtected, "POST /api/endpoints/bulk", s.handleBulkEndpoints)
	s.route(mux, authRouteProtected, "DELETE /api/endpoints/{id}", s.handleDeleteEndpoint)
	// A connection's on/off switch: {"enabled": bool} and nothing else.
	s.route(mux, authRouteProtected, "PATCH /api/endpoints/{id}", s.handlePatchEndpoint)
	s.route(mux, authRouteProtected, "POST /api/groups", s.handleUpsertGroup)
	s.route(mux, authRouteProtected, "DELETE /api/groups/{id}", s.handleDeleteGroup)
	s.route(mux, authRouteProtected, "POST /api/groups/{id}/return", s.handleGroupReturn) // manual group: back to its pick
	s.route(mux, authRouteProtected, "POST /api/rules", s.handleUpsertRule)
	s.route(mux, authRouteProtected, "DELETE /api/rules/{id}", s.handleDeleteRule)
	// Routing lists (the "Routing" page): list CRUD + the preset catalog.
	s.route(mux, authRouteProtected, "POST /api/routing", s.handleUpsertRoutingList)
	s.route(mux, authRouteProtected, "DELETE /api/routing/{id}", s.handleDeleteRoutingList)
	s.route(mux, authRouteProtected, "PATCH /api/routing/{id}", s.handlePatchRoutingList) // the list's switch
	s.route(mux, authRouteProtected, "POST /api/device-groups", s.handleUpsertDeviceGroup)
	s.route(mux, authRouteProtected, "DELETE /api/device-groups/{id}", s.handleDeleteDeviceGroup)
	s.route(mux, authRouteProtected, "GET /api/routing/catalog", s.handleRoutingCatalog)
	s.route(mux, authRouteRead, "GET /api/routing/status", s.handleRoutingStatus)
	s.route(mux, authRouteRead, "GET /api/routing/traffic", s.handleRoutingTraffic)
	s.route(mux, authRouteProtected, "POST /api/routing/refresh", s.handleRoutingRefresh)
	// Feed status per list and "Apply source updates only" (feedauto.go).
	s.route(mux, authRouteProtected, "GET /api/routing/feeds", s.handleRoutingFeeds)
	s.route(mux, authRouteProtected, "POST /api/routing/feeds/apply", s.handleRoutingFeedsApply)
	s.route(mux, authRouteProtected, "POST /api/routing/reorder", s.handleRoutingReorder)
	// Undo of a routing-list delete: the tokens DELETE /api/routing/{id} answered (routingundo.go).
	s.route(mux, authRouteProtected, "POST /api/routing/restore", s.handleRoutingRestore)
	// Read-only previews of lists kept elsewhere (routingimport.go); the panel adds one via POST /api/routing.
	s.route(mux, authRouteProtected, "GET /api/routing/import/keenetic", s.handleRoutingImportKeenetic)
	// KeeneticOS's access policies a routing list can be sent to ("ndm-policy:<name>"); read-only.
	s.route(mux, authRouteProtected, "GET /api/keenetic/policies", s.handleKeeneticPolicies)
	s.route(mux, authRouteProtected, "POST /api/routing/import/hydraroute", s.handleRoutingImportHydraRoute)
	// The routing switch (routingswitch.go): WayHop's routing off / back on, configuration untouched.
	s.route(mux, authRouteRead, "GET /api/routing/switch", s.handleRoutingSwitchGet)
	s.route(mux, authRouteProtected, "POST /api/routing/switch", s.handleRoutingSwitchSet)
	// DNS section: DNS-plane CRUD + provider presets (dns.go). /api/dns/doh-resolvers stays below.
	s.route(mux, authRouteProtected, "GET /api/dns", s.handleGetDNS)
	s.route(mux, authRouteProtected, "PUT /api/dns", s.handleSetDNS)
	s.route(mux, authRouteProtected, "GET /api/dns/catalog", s.handleDNSCatalog)
	s.route(mux, authRouteProtected, "GET /api/dns/native", s.handleGetDNSNative)
	s.route(mux, authRouteProtected, "POST /api/dns/native/plan", s.handleDNSNativePlan)
	s.route(mux, authRouteProtected, "POST /api/dns/native/chain/plan", s.handleDNSChainPlan)
	s.route(mux, authRouteProtected, "POST /api/dns/native/chain", s.handleDNSChainSet)
	s.route(mux, authRouteProtected, "POST /api/dns/native/chain/restore", s.handleDNSChainRestore)
	s.route(mux, authRouteRead, "GET /api/dns/check", s.handleDNSCheckState)
	s.route(mux, authRouteProtected, "POST /api/dns/check", s.handleDNSCheckStart)
	s.route(mux, authRouteRead, "GET /api/dns/fast", s.handleDNSFastState)
	s.route(mux, authRouteProtected, "POST /api/dns/fast", s.handleDNSFastStart)
	s.route(mux, authRouteProtected, "POST /api/dns/server/test", s.handleDNSServerTest)
	s.route(mux, authRouteProtected, "GET /api/dns/fast/auto", s.handleDNSAutoState)
	s.route(mux, authRouteProtected, "PUT /api/dns/fast/auto", s.handleDNSAutoSet)

	s.route(mux, authRouteProtected, "POST /api/generate", s.handleGenerate)
	s.route(mux, authRouteProtected, "POST /api/endpoints/{id}/check", s.handleEndpointCheck) // per-connection config validation
	s.route(mux, authRouteProtected, "POST /api/apply", s.handleApply)
	// Per-connection share / QR plus imported-subscription refresh controls.
	s.route(mux, authRouteProtected, "GET /api/endpoints/{id}/export", s.handleEndpointExport)
	s.route(mux, authRouteProtected, "GET /api/subscription/info", s.handleSubInfo)
	s.route(mux, authRouteProtected, "POST /api/subscription/autorefresh", s.handleSubAutoRefresh)
	s.route(mux, authRouteProtected, "POST /api/subscription/refresh", s.handleSubRefreshNow)
	s.route(mux, authRouteProtected, "POST /api/subscription/options", s.handleSubOptions)
	s.route(mux, authRouteProtected, "POST /api/subscription/restore", s.handleRestoreSubscriptions) // the links of a settings file, after a yes
	s.route(mux, authRouteProtected, "POST /api/subscription/target", s.handleSubTarget)             // the group new servers join
	s.route(mux, authRouteProtected, "POST /api/subscription/name", s.handleSubRename)
	s.route(mux, authRouteRead, "GET /api/routehints", s.handleRouteHints)                   // sites that hang directly
	s.route(mux, authRouteProtected, "POST /api/routehints/check", s.handleRouteHintCheck)   // open one directly and through an exit
	s.route(mux, authRouteProtected, "POST /api/routehints/add", s.handleRouteHintAdd)       // into a list's own entries
	s.route(mux, authRouteProtected, "POST /api/routehints/ignore", s.handleRouteHintIgnore) // set aside, or hints off/on
	s.route(mux, authRouteProtected, "POST /api/awg/check", s.handleAWGCheck)                // AmneziaWG settings, checked before saving
	s.route(mux, authRouteProtected, "POST /api/awg/ipacket", s.handleAWGIPacket)            // an I1-I5 value of a common shape
	s.route(mux, authRouteProtected, "DELETE /api/subscription/{id}", s.handleSubDelete)
	s.route(mux, authRouteProtected, "POST /api/apply/confirm", s.handleApplyConfirm)
	s.route(mux, authRouteProtected, "POST /api/apply/rollback", s.handleApplyRollback)
	s.route(mux, authRouteProtected, "POST /api/apply/extend", s.handleApplyExtend)
	s.route(mux, authRouteRead, "GET /api/apply/status", s.handleApplyStatus)
	s.route(mux, authRouteProtected, "GET /api/apply/plan", s.handleApplyPlan)
	s.route(mux, authRouteProtected, "POST /api/apply/ack", s.handleApplyAck)
	s.route(mux, authRouteProtected, "POST /api/apply/previous", s.handleApplyPrevious)     // the settings from before the last Apply
	s.route(mux, authRouteRead, "GET /api/state", s.handleState)                            // saved vs applied vs pending (survives reload)
	s.route(mux, authRouteProtected, "POST /api/state/restored/seen", s.handleRestoredSeen) // settings that came back from a copy: read
	// Structured "what would Apply change?" review: per-field diff vs the applied baseline, grouped
	// by subsystem, secrets never included.
	s.route(mux, authRouteProtected, "GET /api/changeset", s.handleChangeSet)
	// Undo part of the pending set (field | object | subsystem | all) — reverts the REAL stored data.
	s.route(mux, authRouteProtected, "POST /api/changeset/undo", s.handleChangeSetUndo)
	s.route(mux, authRouteProtected, "POST /api/speedtest", s.handleSpeedtest)
	s.route(mux, authRouteRead, "GET /api/throughput", s.handleThroughput)
	s.route(mux, authRouteProtected, "POST /api/throughput/measure", s.handleThroughputMeasure)
	s.route(mux, authRouteProtected, "DELETE /api/throughput/measure", s.handleThroughputCancel)
	s.route(mux, authRouteProtected, "GET /api/plugins", s.handlePlugins)
	s.route(mux, authRouteProtected, "GET /api/watchdog", s.handleWatchdog)
	s.route(mux, authRouteProtected, "POST /api/watchdog/test", s.handleWebhookTest)
	s.route(mux, authRouteRead, "GET /api/system", s.handleSystem)
	s.route(mux, authRouteRead, "GET /api/system/recent", s.handleSystemRecent)         // RAM-only per-iface history (seeds the graph on load)
	s.route(mux, authRouteRead, "GET /api/traffic/outbounds", s.handleTrafficOutbounds) // per-outbound rates so proxy exits (VLESS/SOCKS) show a speed
	s.route(mux, authRouteRead, "GET /api/traffic/history", s.handleTrafficHistory)     // one exit's traffic over 5 min / 1 h / 24 h (RAM-only)
	s.route(mux, authRouteRead, "GET /api/connections", s.handleConnections)
	s.route(mux, authRouteProtected, "DELETE /api/connections/{id}", s.handleCloseConnection)
	s.route(mux, authRouteRead, "GET /api/conntrack", s.handleConntrack)
	s.route(mux, authRouteRead, "GET /api/exit-ip", s.handleExitIP)
	s.route(mux, authRouteRead, "GET /api/exit-ips", s.handleExitIPs)
	s.route(mux, authRouteProtected, "GET /api/pbr/preview", s.handlePBRPreview)
	s.route(mux, authRouteProtected, "GET /api/netvpn/plan", s.handleNetvpnPlan)
	// Native and kernel mutations happen only inside POST /api/apply.
	s.route(mux, authRouteRead, "GET /api/pbr/status", s.handlePBRStatus)
	s.route(mux, authRouteProtected, "GET /api/pbr/lists/memory", s.handlePBRListMemory)
	s.route(mux, authRouteProtected, "GET /api/vpn/discover", s.handleVPNDiscover)
	s.route(mux, authRouteProtected, "POST /api/vpn/adopt", s.handleVPNAdopt)
	s.route(mux, authRouteProtected, "POST /api/endpoints/{id}/replace-tunnel", s.handleReplaceTunnel)
	s.route(mux, authRouteProtected, "POST /api/endpoints/{id}/update-from", s.handleUpdateFromFile)
	s.route(mux, authRouteProtected, "POST /api/endpoints/{id}/start", s.handleStartTunnel)
	s.route(mux, authRouteProtected, "POST /api/drift/ignore", s.handleDriftIgnore)
	s.route(mux, authRouteProtected, "GET /api/native/capabilities", s.handleNativeCapabilities)
	s.route(mux, authRouteProtected, "GET /api/native/zones", s.handleTunnelZones)
	s.route(mux, authRouteProtected, "POST /api/native/wireguard", s.handleNativeWireGuard)
	s.route(mux, authRouteProtected, "GET /api/native/dnsmasq", s.handleDnsmasqFullState)
	s.route(mux, authRouteProtected, "POST /api/native/dnsmasq", s.handleDnsmasqFull)
	s.route(mux, authRouteRead, "GET /api/interfaces", s.handleInterfaces)
	s.route(mux, authRouteRead, "GET /api/devices", s.handleDevices)
	s.route(mux, authRouteProtected, "GET /api/clients/destinations", s.handleClientDestinations)
	s.route(mux, authRouteProtected, "GET /api/dns/doh-resolvers", s.handleDoHResolvers)

	// Diagnostics + error knowledgebase.
	s.route(mux, authRouteProtected, "GET /api/diagnostics", s.handleDiagnostics)
	s.route(mux, authRouteProtected, "GET /api/logs", s.handleLogs)
	s.route(mux, authRouteProtected, "POST /api/diagnostics", s.handleDiagnosticsAnalyze)
	s.route(mux, authRouteProtected, "GET /api/diagnostics/trace", ownPageOnly(s.handleTrace))
	s.route(mux, authRouteProtected, "GET /api/diagnostics/flash", s.handleFlashWrites) // flash writes per file class since start
	s.route(mux, authRouteProtected, "GET /api/healthcheck", s.handleHealthCheck)
	s.route(mux, authRouteProtected, "POST /api/netdiag", s.handleNetDiag)
	s.route(mux, authRouteProtected, "POST /api/netdiag/all", s.handleNetDiagAll)
	s.route(mux, authRouteProtected, "POST /api/netdiag/services", s.handleNetDiagServices)
	s.route(mux, authRouteProtected, "GET /api/netdiag/stream", ownPageOnly(s.handleNetDiagStream))
	s.route(mux, authRouteProtected, "POST /api/probe/tls", s.handleProbeTLS)
	s.route(mux, authRouteProtected, "GET /api/reality/dests", s.handleRealityDests)
	s.route(mux, authRouteProtected, "GET /api/kb", s.handleKB)

	// Init Server — multi-server registry, options, job-based provisioning,
	// hardening, and the smart-console job feed.
	s.route(mux, authRouteProtected, "GET /api/servers", s.handleServers)
	s.route(mux, authRouteProtected, "POST /api/servers", s.handleServers)
	s.route(mux, authRouteProtected, "DELETE /api/servers/{id}", s.handleDeleteServer)
	s.route(mux, authRouteProtected, "GET /api/server/options", s.handleServerOptions)
	s.route(mux, authRouteProtected, "GET /api/server/job/{id}", s.handleServerJob)
	s.route(mux, authRouteProtected, "POST /api/server/check", s.handleServerCheck)
	s.route(mux, authRouteProtected, "POST /api/server/hostkey", s.handleServerHostKey)
	s.route(mux, authRouteProtected, "POST /api/server/script", s.handleServerScript)
	s.route(mux, authRouteProtected, "POST /api/server/provision", s.handleServerProvision)
	s.route(mux, authRouteProtected, "POST /api/server/harden/keys", s.handleServerHardenKeys)
	s.route(mux, authRouteProtected, "POST /api/server/harden/lockdown", s.handleServerLockdown)
	s.route(mux, authRouteProtected, "POST /api/server/check-versions", s.handleServerCheckVersions)
	s.route(mux, authRouteProtected, "POST /api/server/update-binary", s.handleServerUpdateBinary)

	// Config (Settings).
	s.route(mux, authRouteProtected, "GET /api/config", s.handleGetConfig)
	s.route(mux, authRouteProtected, "PUT /api/config", s.handlePutConfig)
	s.route(mux, authRouteProtected, "GET /api/system/day", s.handleSystemDay)
	s.route(mux, authRouteProtected, "GET /api/config/defaults", s.handleConfigDefaults)
	s.route(mux, authRouteProtected, "GET /api/config/export", s.handleConfigExport)
	s.route(mux, authRouteProtected, "POST /api/config/import", s.handleConfigImport)
	s.route(mux, authRouteProtected, "POST /api/config/reset", s.handleConfigReset)
	// Whole-setup backup: download/restore profile+servers+routing knobs in one
	// file (e.g. before a firmware reflash). Restore never auto-applies and never
	// touches the access-critical config (see backup.go).
	s.route(mux, authRouteProtected, "GET /api/backup", s.handleBackupExport)
	s.route(mux, authRouteProtected, "POST /api/backup/restore", s.handleBackupRestore)
	s.route(mux, authRouteSession, "POST /api/backup/panel-tls", s.handleRestorePanelTLS)
	s.route(mux, authRouteProtected, "GET /api/support-bundle", s.handleSupportBundle)
	s.route(mux, authRouteProtected, "POST /api/service/restart", s.handleServiceRestart)

	// Telegram bot (tgbot.go): settings, token check, pairing, test message, chats and the chats that
	// asked to be let in. The token is write-only: no route returns it.
	s.route(mux, authRouteProtected, "GET /api/telegram", s.handleTelegramGet)
	s.route(mux, authRouteProtected, "PUT /api/telegram", s.handleTelegramPut)
	s.route(mux, authRouteProtected, "GET /api/telegram/actions", s.handleTelegramActions)
	s.route(mux, authRouteProtected, "POST /api/telegram/check", s.handleTelegramCheck)
	// Who the bot obeys is decided signed in: a chat an API token let in would stay after the token is gone.
	s.route(mux, authRouteSession, "POST /api/telegram/pair", s.handleTelegramPair)
	s.route(mux, authRouteProtected, "POST /api/telegram/test", s.handleTelegramTest)
	s.route(mux, authRouteSession, "PUT /api/telegram/chats/{id}", s.handleTelegramChatPut)
	s.route(mux, authRouteProtected, "DELETE /api/telegram/chats/{id}", s.handleTelegramChatDelete)
	s.route(mux, authRouteSession, "POST /api/telegram/strangers/{id}/allow", s.handleTelegramStrangerAllow)
	s.route(mux, authRouteProtected, "DELETE /api/telegram/strangers/{id}", s.handleTelegramStrangerDelete)
	s.route(mux, authRouteProtected, "GET /api/telegram-bridge", s.handleTelegramBridgeGet)
	s.route(mux, authRouteProtected, "PUT /api/telegram-bridge", s.handleTelegramBridgePut)

	// Engine version manager (Updater) + WayHop self-update.
	s.route(mux, authRouteProtected, "GET /api/updater/engines", s.handleUpdaterEngines)
	s.route(mux, authRouteRead, "GET /api/updater/self", s.handleSelfStatus)
	s.route(mux, authRouteProtected, "GET /api/updater/storage", s.handleUpdaterStorage)
	s.route(mux, authRouteProtected, "POST /api/updater/self/install", s.handleSelfUpdate)
	s.route(mux, authRouteProtected, "PUT /api/updater/self/auto", s.handleSelfAuto)
	s.route(mux, authRouteProtected, "GET /api/updater/auto", s.handleComponentUpdates)
	s.route(mux, authRouteProtected, "PUT /api/updater/auto", s.handleComponentUpdatesPut)
	s.route(mux, authRouteProtected, "GET /api/updater/{id}/versions", s.handleUpdaterVersions)
	s.route(mux, authRouteProtected, "GET /api/updater/{id}/fit", s.handleUpdaterFit)
	s.route(mux, authRouteProtected, "GET /api/updater/pm/refresh/plan", s.handleUpdaterPMRefreshPlan)
	s.route(mux, authRouteProtected, "POST /api/updater/pm/refresh/apply", s.handleUpdaterPMRefreshApply)
	// Native package-manager delegation. The plan is a GET because it runs nothing; the apply is a
	// POST because it mutates the system package database, and it only ever runs the argv the plan
	// already showed. See internal/server/updaterpm.go.
	s.route(mux, authRouteProtected, "GET /api/updater/{id}/pm/plan", s.handleUpdaterPMPlan)
	s.route(mux, authRouteProtected, "GET /api/updater/{id}/pm/candidates", s.handleUpdaterPMCandidates)
	s.route(mux, authRouteProtected, "POST /api/updater/{id}/pm/apply", s.handleUpdaterPMApply)
	// netifd reads AmneziaWG's handler only when it starts: the restart the AmneziaWG row offers after
	// a kernel-module install. See awgnetifd.go.
	s.route(mux, authRouteProtected, "POST /api/updater/awg/restart-network", s.handleAWGRestartNetwork)
	s.route(mux, authRouteProtected, "POST /api/updater/{id}/install", s.handleUpdaterInstall)
	s.route(mux, authRouteProtected, "DELETE /api/updater/{id}", s.handleUpdaterUninstall)

	// No route forwards to the sing-box Clash controller. Its bearer secret exists
	// so that only this daemon may drive it; a generic /api/clash/ reverse proxy
	// would re-publish that authority to any client the host guard admits — every
	// method, every suffix the controller understands (including ones a future
	// sing-box adds), and encoded traversals (..%2F) forwarded verbatim past the
	// mount. The panel does not need it: every
	// Clash-derived view is served by a typed endpoint above (traffic, health,
	// connections), and the UI has no /api/clash/* call. The boundary is pinned
	// by TestClashControllerNotReachableThroughPanel.
	// Unregistered API paths are a public 404 rather than falling through to the SPA. This keeps
	// retired mutation surfaces dark without turning a nonexistent endpoint into an auth oracle.
	s.route(mux, authRoutePublic, "/api/", func(w http.ResponseWriter, r *http.Request) {
		// API routes can appear after an upgrade. A cached negative response would strand an
		// otherwise-current panel on the old route map, and API responses should never inherit
		// intermediary cache policy from the surrounding LAN. Keep retired and unknown surfaces
		// dark while making the 404 explicitly non-cacheable.
		w.Header().Set("Cache-Control", "no-store")
		http.NotFound(w, r)
	})
	s.route(mux, authRoutePublic, "/", s.staticHandler().ServeHTTP)
	// Outer-to-inner: security headers (set even on Host-guard rejections) -> Host
	// allow-list (DNS-rebinding guard) -> proxy-on-the-router guard -> access log (sees only accepted hosts) ->
	// gzip -> same-origin guard on mutating methods ->
	// request-body size cap -> routes.
	// The proxy guard comes right after the Host guard: a visitor through KeenDNS while that way in
	// is off reaches nothing, the sign-in page included (proxyhdr.go).
	hosts := newHostDecider(s.allowedHosts, s.allowAnyHost)
	hosts.tlsOnly = s.panelCertHosts
	hosts.refused = func(w http.ResponseWriter, r *http.Request) bool { return s.hostRefused(hosts, w, r) }
	s.hostCheck = hosts
	chain := hostAllowGuard(hosts,
		routerProxyGuard(func() bool { return s.config().TrustProxyHeaders },
			logRequests(gzipMiddleware(sameOriginGuard(limitBody(mux))))))
	// Security headers are outermost so literally every response carries them, including a Host
	// rejection that intentionally never reaches the access log or route stack. Host accessors are
	// still read per request, so saved policy applies without a restart.
	return securityHeaders(chain)
}
