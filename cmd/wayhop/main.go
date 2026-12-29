// Command wayhop is the WayHop daemon: it serves the web panel and
// supervises the proxy cores (sing-box plus engine plugins).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"syscall"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/binstore"
	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/core"
	"wayhop/internal/health"
	"wayhop/internal/logring"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/ramdir"
	"wayhop/internal/server"
	"wayhop/internal/serverstore"
	"wayhop/internal/store"
	"wayhop/internal/traffic"
	"wayhop/internal/util"
	"wayhop/internal/version"
	"wayhop/internal/writebehind"
	"wayhop/web"
)

// listenOrDefault returns listen unless it is empty, in which case it falls back to the default bind.
// An empty listen would make net/http's ListenAndServe bind the unauthenticated panel on 0.0.0.0:80.
func listenOrDefault(listen string) string {
	if listen == "" {
		return config.Default().Listen
	}
	return listen
}

// routerConfigPathAllowed collapses every production router process onto one installation-wide
// ledger/lock domain. Custom paths remain available on development hosts and in demo mode, but a
// second --config directory on OpenWrt/Keenetic must never create an independent router writer.
// routerConfigDir is the one directory routerConfigPathAllowed accepts for a platform, or "" where
// any path is allowed. One definition, so the refusal cannot name a directory the predicate would
// then reject — two lists of the same paths is how a message starts sending people to the wrong one.
func routerConfigDir(got platform.Platform) string {
	switch got {
	case platform.OpenWrt:
		return "/etc/wayhop"
	case platform.Keenetic:
		return "/opt/etc/wayhop"
	default:
		return ""
	}
}

func routerConfigPathAllowed(got platform.Platform, configPath string) bool {
	if want := routerConfigDir(got); want != "" {
		return path.Dir(configPath) == want
	}
	// A platform with no fixed installation directory (development hosts) accepts any path. The
	// comparison above uses path.Dir, not filepath.Dir, deliberately: configPath describes the TARGET
	// router even when this predicate is exercised by a cross-platform gate, so its authority boundary
	// is POSIX rather than the host running the tests.
	return true
}

func main() {
	// First, before anything can spawn a child: see loaderenv.go for why a static daemon must not
	// hand Entware's library path to the firmware binaries it runs.
	dropInheritedLoaderPath()
	useEntwareRoots()
	// The panel's log view reads WayHop's own lines from memory (internal/logring).
	log.SetOutput(logring.Entries(io.MultiWriter(os.Stderr, logring.Daemon)))
	// Before anything resolves a name: the core guard may need WayHop's own lookups to leave dnsmasq.
	server.InstallRouterResolver()
	var (
		configPath = flag.String("config", "/opt/etc/wayhop/config.json", "path to the wayhop config file")
		listen     = flag.String("listen", "", "override the UI listen address (e.g. :8088)")
		demo       = flag.Bool("demo", false, "synthesize traffic for UI development without sing-box")
		showVer    = flag.Bool("version", false, "print version and exit")
		// Development scaffold. A process flag rather than a config field on purpose: it cannot be
		// left on by a file, so a router that reboots comes back authenticated.
		devNoAuth = flag.Bool("dev-no-auth", false,
			"DEVELOPMENT ONLY: disable panel authentication for this process")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("wayhop %s\n", version.Get())
		return
	}

	// Non-daemon subcommands: `wayhop import <link>`, `wayhop gen <link>`, `wayhop routing-off`,
	// `wayhop reset-password`.
	if args := flag.Args(); len(args) > 0 {
		if args[0] == "routing-off" {
			// Needs --config, which runTool's subcommands do not.
			if err := runRoutingOff(*configPath); err != nil {
				log.Fatalf("routing-off: %v", err)
			}
			return
		}
		if args[0] == "reset-password" {
			path := installedConfig(*configPath)
			flag.Visit(func(f *flag.Flag) {
				if f.Name == "config" {
					path = *configPath
				}
			})
			run := runResetPassword
			if len(args) > 1 && args[1] == "stopped" { // from its own script, resetScript
				run = func(path string) error { return storeNewPassword(path, os.Stdout) }
			}
			if err := run(path); err != nil {
				fmt.Fprintln(os.Stderr, "wayhop reset-password:", err)
				os.Exit(1)
			}
			return
		}
		if err := runTool(args); err != nil {
			log.Fatalf("%s: %v", args[0], err)
		}
		return
	}

	// Before anything creates a file. WayHop's own writes carry an explicit mode, but sing-box
	// creates its cache.db itself and it landed at 0644 on the router — the umask a child inherits is
	// the only control the daemon has over a file it never opens.
	util.RestrictNewFiles()

	// `wayhop --demo` with no explicit --config runs entirely from a throwaway temp
	// dir, so "try before you install" works for ANY user (non-root, Windows) — the
	// README's demo one-liner would otherwise MkdirAll("/opt/etc/wayhop") in
	// config.Load/store.Open and fatal for a non-root user.
	demoDir := "" // non-empty only for the zero-config throwaway demo (below)
	if *demo {
		configSet := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "config" {
				configSet = true
			}
		})
		if !configSet {
			d := filepath.Join(os.TempDir(), "wayhop-demo")
			if err := os.MkdirAll(d, 0o755); err == nil {
				demoDir = d
				*configPath = filepath.Join(d, "config.json")
				log.Printf("demo: throwaway state in %s (delete it to reset)", d)
			}
		}
	}
	startupConfigPath, err := filepath.Abs(*configPath)
	if err != nil || filepath.Clean(startupConfigPath) != startupConfigPath {
		log.Fatalf("config path: unsafe startup path %q", *configPath)
	}
	*configPath = startupConfigPath

	// Cap the daemon's heap with a memory soft-limit so a spike (bulk import,
	// config reload) can't OOM-kill it — and take routing down — on a low-RAM
	// router. No-op when GOMEMLIMIT is set or RAM can't be read (demo/non-Linux).
	applyMemSoftLimit()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	// Flags hold for this process only: a Settings save writes config.json's own values back
	// (config.OverrideListen / OverrideDemo), so a later start without them runs as the file says.
	if *listen != "" {
		cfg.OverrideListen(*listen)
	}
	// config.Load is intentionally lenient (it LOGS a Validate failure but proceeds, so a partially
	// bad config can't brick boot) — but an EMPTY listen is special: net/http's ListenAndServe
	// substitutes ":http" for an empty Addr, binding the UNAUTHENTICATED panel on 0.0.0.0:80. Fall
	// back to the documented default bind so a blanked listen can never silently become port 80.
	if def := listenOrDefault(cfg.Listen); def != cfg.Listen {
		log.Printf("config: empty listen address — using the default %q (an empty listen would otherwise bind 0.0.0.0:80)", def)
		cfg.Listen = def
	}
	if *demo {
		cfg.OverrideDemo()
		// Keep the throwaway demo fully self-contained: an Apply generates a
		// singbox.json, and without this it would MkdirAll the default
		// /opt/etc/wayhop (→ C:\opt on Windows) — the same non-root/Windows trap
		// the config redirect above avoids. Only for the zero-config demo; an
		// explicit --config keeps whatever SingBox.Config it declares.
		if demoDir != "" {
			cfg.SingBox.Config = filepath.Join(demoDir, "singbox.json")
			cfg.DataDir = demoDir // keep runtime state (e.g. scheduled auto-backups) off /opt too
		}
	}

	// Runtime platform detection (D-PLAT-2: one universal binary, behavior chosen at runtime rather
	// than per-platform builds). Apply dispatches native plans to the matching OpenWrt or Keenetic
	// adapter and runs the generic core/plugin path everywhere else.
	detectedPlatform := platform.Detect()
	log.Printf("platform: %s", detectedPlatform)
	if !cfg.Demo && !routerConfigPathAllowed(detectedPlatform, startupConfigPath) {
		// Name the directory that WOULD be accepted. The refusal used to state only the rejected path,
		// which tells the reader what failed and nothing about what to do — measured while trying to
		// bring a test binary up on a live OpenWrt box: "openwrt routers require the
		// installation config directory; refusing an independent apply-state record at
		// \"/tmp/wh-test\"" left the required directory to be found by reading the source.
		log.Fatalf("config path: %s routers require the installation config directory %q; refusing an independent apply-state record at %q. "+
			"Point --config at %s/config.json, or use --demo for a throwaway instance.",
			detectedPlatform, routerConfigDir(detectedPlatform), filepath.Dir(startupConfigPath), routerConfigDir(detectedPlatform))
	}

	hub := traffic.NewHub(300)
	sb := core.New(cfg.SingBox.Bin, cfg.SingBox.Config)
	cl, err := clash.New(cfg.Clash.Controller, cfg.Clash.Secret)
	if err != nil {
		log.Fatalf("clash client: %v", err)
	}

	// Flash wear (internal/ramdir, internal/writebehind): the RAM budget first, then the stores that
	// coalesce their writes under it.
	ramdir.Shared.Configure(int64(cfg.Flash.RAMBudgetMB)<<20, int64(cfg.Flash.MinFreeMB)<<20)
	if !cfg.Demo {
		if os.Geteuid() == 0 {
			if err := binstore.ClaimRunDir(binstore.DefaultRunDir); err != nil {
				log.Printf("wayhop: %v", err)
			}
		}
		if rd := ramdir.MustResolveOrLog(cfg.Flash.RuntimeDir); rd != "" {
			atomicfile.SetRAMDirs(rd, binstore.DefaultRunDir)
		}
	}
	cacheEvery := time.Duration(cfg.Flash.CacheFlushHours) * time.Hour
	if cacheEvery <= 0 {
		cacheEvery = 24 * time.Hour
	}
	profilePath := filepath.Join(filepath.Dir(*configPath), "profile.json")
	st, err := store.OpenWith(profilePath, store.Options{CacheFlushEvery: cacheEvery, CacheDebounce: time.Minute,
		Applied: func() (*model.Profile, int64) { return server.AppliedProfile(filepath.Dir(*configPath)) }})
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	// A fresh throwaway demo starts empty; seed a sample connection set (documentation IPs only) so
	// the Connections, Failover, and Routing pages render populated and the health monitor has
	// endpoints to synthesize state for. Demo + empty store only — a real profile is never touched.
	if cfg.Demo && len(st.Profile().Endpoints) == 0 {
		if err := st.Replace(server.DemoProfile()); err != nil {
			log.Printf("demo: seed profile failed: %v", err)
		}
	}

	serversPath := filepath.Join(filepath.Dir(*configPath), "servers.json")
	ss, err := serverstore.Open(serversPath)
	if err != nil {
		log.Fatalf("server store: %v", err)
	}
	leaveTerminal()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Background health monitor: probes endpoints/groups, accumulates stats,
	// attributes traffic, and derives failure causes from the sing-box log.
	mon := health.NewMonitor(cl, st, sb, cfg.Demo)
	// Without this the monitor can only guess from the engine log, and an endpoint whose engine was
	// never installed has no log to guess from: it was told to try another transport, which is
	// unreachable advice when every transport it names runs inside the engine that is missing.
	mon.SetCoreAvailable(sb.Available)

	srv := server.New(cfg, hub, cl, sb, st, mon, ss, web.FS())
	srv.UseRouterResolver()
	if *devNoAuth {
		srv.SetDevNoAuth(true)
		// Announced on every start, not once at the flag site: the panel binds all interfaces, so a
		// router left running this way is an unauthenticated control plane on the LAN and the log is
		// the only place that fact is visible afterwards.
		log.Printf("SECURITY: panel authentication is DISABLED by --dev-no-auth (development only)")
	}
	// The apply-state record lives next to the startup config. StartApply discards a stale unsaved
	// window, converges the router to the committed state in the background (never fatal), feeds the
	// health monitor the applied native interface names and runs the kernel-plane reconcile loop.
	// The fast path's remote lists from /tmp (a daemon restart), before the converge reinstalls the plane.
	// It stays before StartApply (and so before the listen): the converge compiles from these sets, and
	// a list loaded from flash is what lets the kernel hold it without pinning the core (Durable).
	srv.LoadFastDNSRemoteCache()
	srv.StartApply(ctx, startupConfigPath)
	if cfg.Demo {
		go runDemoTraffic(ctx, hub)
	} else {
		go runClashTraffic(ctx, cl, hub, sb.Running)
	}
	go mon.Run(ctx)
	go supervise(ctx, "subscription refresh", srv.SubscriptionRefreshLoop) // re-fetch an imported subscription when auto-refresh is opted in (off by default)
	go supervise(ctx, "backup", srv.BackupLoop)                            // scheduled local whole-setup backup when Backup.AutoHours>0 (opt-in, off by default)
	go supervise(ctx, "interface sampling", srv.SampleInterfacesLoop)      // RAM-only per-iface counter history so a fresh dashboard seeds recent throughput (no flash writes)
	go supervise(ctx, "fast DNS", srv.FastDNSLoop)                         // fast mode: new resolver-fed addresses, set warm-up, remote rule-sets
	go supervise(ctx, "list refresh", srv.CIDRRefreshLoop)                 // updates the saved routing-list caches only; activation is Apply
	go supervise(ctx, "DNS chain guard", srv.NativeDNSChainGuardLoop)
	go supervise(ctx, "native resolver", srv.NativeResolverLoop) // the DNS plane's DoH/DoT on a plan that runs no proxy core      // restarts dnsmasq when a tunnel its upstream chain binds to was recreated
	go supervise(ctx, "fakeip", srv.FakeIPLoop)                  // FakeIP lists: resolver on loopback and their DNAT mappings
	go supervise(ctx, "route hints", srv.RouteHintLoop)          // sites that hang directly: counted in RAM, checked a few times an hour
	srv.StartTelegram(ctx)                                       // the Telegram bot, when enabled in Settings (off by default)
	go supervise(ctx, "auto update", srv.AutoUpdateLoop)         // opt-in binary update, serialized with Apply
	go supervise(ctx, "panel certificate", srv.PanelACMELoop)    // the panel's own certificate, when WayHop obtains it
	// The Telegram bridge (tg-ws-proxy) on the LAN, when enabled (off by default); the shutdown below
	// waits for its loop before StopAll.
	bridgeDone := srv.StartTelegramBridge(ctx)
	// Crash-restart supervision for sing-box (+ best-effort engine plugins).
	wdDone := make(chan struct{})
	go func() { srv.Watchdog().Run(ctx); close(wdDone) }()
	handler := srv.Handler() // one chain for both listeners: their rate limits and sessions are shared
	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second, // bounds a slow-HEADERS slowloris
		// The panel's own requests carry a few hundred bytes of headers. The default of 1 MiB let one
		// request line hold a megabyte of path, which the daemon then parsed, cleaned and logged.
		MaxHeaderBytes: 32 << 10,
		// IdleTimeout closes a kept-alive connection that sits between requests instead of holding a
		// goroutine and a file descriptor open indefinitely. Without it (and with no ReadTimeout) an
		// unauthenticated LAN client can open many connections and simply keep them, exhausting a
		// ~256 MB router's descriptors. Slow BODIES are bounded per-request in limitBody, not here, so
		// this stays clear of the SSE streams (long-lived GET responses that carry no request body and
		// set their own per-frame write deadline). No global WriteTimeout, for the same SSE reason.
		IdleTimeout: 2 * time.Minute,
	}
	// Shutdown does not cancel request contexts, and an SSE stream ends only on client disconnect,
	// so an open dashboard would hold the drain below for its whole deadline. This ends the streams
	// as soon as Shutdown begins.
	httpSrv.RegisterOnShutdown(srv.BeginShutdown)

	// The panel's port also answers TLS (splitlisten.go): plain requests go to httpSrv, TLS to this
	// server, with the certificate in service at the handshake (none yet: the handshake fails and plain
	// HTTP is unaffected).
	samePortTLS := panelTLSServer(srv, handler, httpSrv, srv.PanelTLSConfig())
	// The full identity, not just the version: a router running a build nobody can trace back to a
	// commit is exactly what the audit found, and the log is where an operator looks first.
	log.Printf("wayhop %s listening on %s (demo=%v)", version.Get(), cfg.Listen, cfg.Demo)
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatalf("http server: %v", err)
	}
	// A bound on how many connections are held open, per client and in all, before the split, so a
	// connection that has not said which protocol it speaks counts too.
	plainLn, tlsLn := server.SplitTLS(server.LimitConns(ln), samePortTLS.TLSConfig)
	go func() {
		if err := httpSrv.Serve(plainLn); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server: %v", err)
		}
	}()
	go func() {
		// The listener hands over connections already wrapped in tls.Server: Serve, not ServeTLS.
		if err := samePortTLS.Serve(tlsLn); err != nil && err != http.ErrServerClosed {
			log.Printf("panel HTTPS on %s stopped: %v; the panel stays on plain HTTP", cfg.Listen, err)
		}
	}()
	tlsSrv := servePanelTLS(cfg, srv, handler, httpSrv)

	<-ctx.Done()
	log.Println("shutting down…")
	// What must reach disk goes first, before anything that can wait: procd SIGKILLs a daemon that
	// has not exited by its term_timeout, and an in-flight Apply can hold the HTTP drain below for
	// its whole deadline. The fast DNS plane's resolver-fed set elements are kept in RAM (/tmp) for
	// the next Apply after a restart; the write-behind caches are flushed again at the end for any
	// write a handler makes during the drain.
	srv.SaveFastDNSCache(context.Background())
	writebehind.FlushAll()
	// Well within the 20 s the init script gives. Returns at once when dnsmasq is not being replaced.
	srv.AwaitDNSSwap(12 * time.Second)
	srv.StopRouterDNS()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	_ = samePortTLS.Shutdown(shutCtx)
	if tlsSrv != nil {
		_ = tlsSrv.Shutdown(shutCtx)
	}
	// Wait for the watchdog to stop ticking before tearing down the engine: an in-flight tick could
	// otherwise (re)start sing-box right after we Stop it, orphaning a process that keeps the listen
	// ports bound. tick() is fast, so this returns promptly.
	<-wdDone
	// Shutdown (not Stop): it also marks the core "closed" so an in-flight HTTP apply
	// handler that outlived httpSrv.Shutdown's 5s deadline can't call singbox.Start()
	// after teardown and orphan a fresh core. httpSrv.Shutdown does not cancel a
	// running handler's context, and there is no WriteTimeout, so this is the only
	// backstop for that apply-vs-shutdown race.
	_ = sb.Shutdown()
	srv.CleanupCoreAtExit()
	// The bridge's loop too, for the same reason as the watchdog: a sync in flight could start a
	// bridge after StopAll below. StopAll also closes the manager, so a handler that outlived the
	// HTTP shutdown and syncs the bridge later starts nothing.
	<-bridgeDone
	// Retire only plugin processes tracked by WayHop so none survives the daemon and keeps an
	// interface or listener behind. Externally owned/adopted tunnels are not in this manager.
	srv.Plugins().StopAll()
	// Coalesced writes still pending (the routing-list feed caches) reach flash before exit.
	if err := st.Close(); err != nil {
		log.Printf("store: flush feed caches: %v", err)
	}
	writebehind.FlushAll()
}

// servePanelTLS puts config.PanelTLS's certificate in service. The panel's own port then answers
// TLS beside plain HTTP (which stays: the update verifier, the installers and the init scripts reach
// the daemon on it), and panel_tls.listen, when set, adds an HTTPS-only port of its own. A
// certificate that does not load, or a port that cannot be bound, leaves the panel as it was with a
// log line: a renewal gone wrong must not lock the operator out. nil when there is no separate port.
func servePanelTLS(cfg *config.Config, srv *server.Server, handler http.Handler, plain *http.Server) *http.Server {
	t := cfg.PanelTLS
	if t == nil {
		return nil
	}
	if t.ACME == nil {
		// The panel's own port serves it (SplitTLS above). Files that cannot be used yet are looked at
		// again by PanelACMELoop, which puts them in service with no restart; a certificate WayHop obtains
		// itself goes into service there too.
		if pc, err := server.LoadPanelCert(t.Cert, t.Key); err != nil {
			log.Printf("panel HTTPS is off: %v; the panel stays on plain HTTP (%s) until the files can be used", err, cfg.Listen)
		} else {
			srv.SetPanelCert(pc)
			log.Printf("panel HTTPS on %s for %v", cfg.Listen, pc.Names())
		}
	}
	// A separate port, when asked for, serves whatever is in service at the handshake.
	if t.Listen == "" {
		return nil
	}
	ln, err := net.Listen("tcp", t.Listen)
	if err != nil {
		log.Printf("panel HTTPS on %s is off: %v; it stays on the panel's own port (%s)", t.Listen, err, cfg.Listen)
		return nil
	}
	ts := panelTLSServer(srv, handler, plain, srv.PanelTLSConfig())
	log.Printf("panel HTTPS on %s too", t.Listen)
	go func() {
		if err := ts.Serve(tls.NewListener(server.LimitConns(ln), ts.TLSConfig)); err != nil && err != http.ErrServerClosed {
			log.Printf("panel HTTPS on %s stopped: %v", t.Listen, err)
		}
	}()
	return ts
}

// panelTLSServer is an HTTPS server for the panel with the plain server's bounds.
func panelTLSServer(srv *server.Server, handler http.Handler, plain *http.Server, conf *tls.Config) *http.Server {
	ts := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: plain.ReadHeaderTimeout,
		MaxHeaderBytes:    plain.MaxHeaderBytes,
		IdleTimeout:       plain.IdleTimeout,
		TLSConfig:         conf,
		// A browser that does not trust the certificate yet, a handshake while no certificate is in
		// service, or a plain-HTTP request to a TLS-only port fails the handshake: net/http logs each
		// one, which says nothing an operator can act on. Everything else it logs (a handler that
		// panicked, above all) still reaches the log.
		ErrorLog: log.New(handshakeNoiseFilter{}, "", 0),
	}
	ts.RegisterOnShutdown(srv.BeginShutdown)
	return ts
}

// handshakeNoiseFilter drops net/http's TLS handshake error lines and passes the rest to the log.
type handshakeNoiseFilter struct{}

func (handshakeNoiseFilter) Write(p []byte) (int, error) {
	if !bytes.Contains(p, []byte("TLS handshake error")) {
		log.Print(string(p))
	}
	return len(p), nil
}

// supervise runs a background loop that parses content from remote providers. A panic in one is
// logged and the loop is started again a minute later, so a malformed answer cannot take the
// whole daemon down; a loop that returns normally is not restarted.
func supervise(ctx context.Context, name string, loop func(context.Context)) {
	for ctx.Err() == nil {
		if !runRecovered(ctx, name, loop) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// runRecovered runs loop and reports whether it panicked.
func runRecovered(ctx context.Context, name string, loop func(context.Context)) (panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("%s loop panicked, restarting in a minute: %v", name, r)
			panicked = true
		}
	}()
	loop(ctx)
	return false
}

// runClashTraffic keeps the Clash /traffic stream connected, retrying on failure.
//
// The Clash API only exists while sing-box is running, so a failure here is
// normally just "no engine up yet" — the expected idle state, not a fault, and
// nothing is logged while the core is down: on a router that needs no sing-box the
// line read as a broken one. With the core up we log the first drop, then stay quiet
// while retrying so we don't flood the router log (logread) every few seconds. The
// next drop is logged again only after a stream that actually stayed connected.
// While the core is down (coreRunning false) the retries back off to trafficRetryMax, and the
// first poll that sees the core up cuts the wait short.
func runClashTraffic(ctx context.Context, cl *clash.Client, hub *traffic.Hub, coreRunning func() bool) {
	loggedDown := false
	var delay time.Duration
	for ctx.Err() == nil {
		start := time.Now()
		err := cl.StreamTraffic(ctx, hub.Push)
		if ctx.Err() != nil {
			return
		}
		// A stream that lasted longer than the retry interval was a real,
		// connected session that dropped — treat the next failure as fresh
		// news worth logging. A near-instant return is the idle "engine not
		// up" state, which we announce once and then suppress.
		if time.Since(start) > trafficRetryMin {
			loggedDown = false
		}
		running := coreRunning()
		delay = nextTrafficRetry(delay, running)
		if running && !loggedDown {
			log.Printf("sing-box traffic stream unavailable (%v); retrying every %s", err, trafficRetryMin)
			loggedDown = true
		}
		waitTrafficRetry(ctx, delay, running, coreRunning, trafficCorePoll)
	}
}

const (
	trafficRetryMin = 3 * time.Second  // between attempts while the core runs (its Clash API is starting)
	trafficRetryMax = 60 * time.Second // ceiling while the core is down: a router with no sing-box at all
	trafficCorePoll = time.Second      // how often a backed-off wait checks whether the core came up
)

// nextTrafficRetry is the wait before the next /traffic attempt. While the core runs the Clash API
// is a few seconds from answering, so the short interval holds. While it is down nothing answers on
// the API port, so the wait doubles up to trafficRetryMax instead of dialing every 3s forever.
func nextTrafficRetry(prev time.Duration, running bool) time.Duration {
	if running || prev < trafficRetryMin {
		return trafficRetryMin
	}
	if prev >= trafficRetryMax/2 {
		return trafficRetryMax
	}
	return prev * 2
}

// waitTrafficRetry sleeps d, but returns early when the core was down (wasRunning false) and is now
// running, so the dashboard graph reconnects within a poll of the core starting, not after the
// backed-off wait. Checking coreRunning is a local process check, no network.
func waitTrafficRetry(ctx context.Context, d time.Duration, wasRunning bool, coreRunning func() bool, poll time.Duration) {
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	var tick <-chan time.Time
	if !wasRunning {
		t := time.NewTicker(poll)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline.C:
			return
		case <-tick:
			if coreRunning() {
				return
			}
		}
	}
}

// runDemoTraffic synthesizes a believable up/down signal at 1 Hz so the UI and
// graph can be developed without a running sing-box.
func runDemoTraffic(ctx context.Context, hub *traffic.Hub) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var i float64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			i++
			down := 1.5e6 + 1.0e6*math.Sin(i/7) + 4.0e5*math.Sin(i/2.3)
			up := 5.0e5 + 3.0e5*math.Sin(i/5+1) + 1.5e5*math.Sin(i/1.7)
			if down < 0 {
				down = 0
			}
			if up < 0 {
				up = 0
			}
			hub.Push(traffic.Sample{T: time.Now().UnixMilli(), Up: int64(up), Down: int64(down)})
		}
	}
}
