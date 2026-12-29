// Package plugin runs the non-sing-box "engine" binaries wayhop orchestrates
// (AmneziaWG, nfqws2). It renders each engine's native config from the wayhop model
// and supervises the process. sing-box reaches an egress engine through its
// interface (AmneziaWG) or, for a chained-SOCKS engine, a local SOCKS port. Off-device
// (no binary) it degrades to needs_binary instead of failing.
package plugin

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/awg"
	"wayhop/internal/binstore"
	"wayhop/internal/model"
	"wayhop/internal/util"
)

// Spec is one plugin to run: the endpoint + the local SOCKS port sing-box chains.
type Spec struct {
	ID        string
	Endpoint  model.Endpoint
	SOCKSPort int
}

// Status is the JSON-facing plugin state.
type Status struct {
	ID          string `json:"id"`
	Engine      string `json:"engine"`
	Running     bool   `json:"running"`
	NeedsBinary bool   `json:"needs_binary"`
	SOCKSPort   int    `json:"socks_port"`
	Reason      string `json:"reason,omitempty"` // why it isn't running, if it failed to start
	Note        string `json:"note,omitempty"`   // what a running one does differently from its config, and why
}

// mtuStr / keepaliveStr prefer the typed Endpoint field (the UI's canonical home — it writes
// these there and drops the legacy Params copy on edit) and fall back to Params for not-yet-
// migrated configs, so a UI-edited AmneziaWG tunnel still has its MTU/keepalive applied at
// bring-up AND exported. Empty string = unset (omit the line).
func mtuStr(e model.Endpoint) string {
	if e.MTU > 0 {
		return strconv.Itoa(e.MTU)
	}
	return numStr(e.Params["mtu"])
}

// awgMTU is the MTU to set on an AmneziaWG kernel iface at bring-up (QW2): the configured
// value, or a safe 1280 floor when the config omits one. The kernel default (1500) fragments
// or PMTU-blackholes large packets once AmneziaWG's junk + WG encap overhead is added — a
// dominant slow-site / setup-latency cause. 1280 (the IPv6 minimum) fits a 1500-byte path with
// an S4 padding up to 160 and is otherwise only locally conservative; an explicit MTU still wins
// (amneziawg-go's device is lowered further when even that does not fit: awgUserspaceMTU). The
// importer deliberately leaves the model MTU unset when the .conf omits it, so this consumer-
// side default is where the floor is applied.
func awgMTU(e model.Endpoint) string {
	if m := mtuStr(e); m != "" {
		return m
	}
	return strconv.Itoa(awgDefaultMTU)
}

// awgDefaultMTU is awgMTU's floor for a config that names no MTU.
const awgDefaultMTU = 1280

func keepaliveStr(e model.Endpoint) string {
	if e.PersistentKeepalive > 0 {
		return strconv.Itoa(e.PersistentKeepalive)
	}
	return numStr(e.Params["persistent_keepalive"])
}

// awgKeepalive is the PersistentKeepalive to set on an AmneziaWG peer (L4): the configured value,
// or a 20s default when the config omits one. An idle WG/AmneziaWG tunnel with no keepalive lets
// its NAT/firewall UDP mapping expire, so the link silently dies until new traffic forces a
// re-handshake — a dropped call/flow. 20s is the wireguard-tools convention. The importer
// deliberately leaves the model keepalive unset when the .conf omits it (conf.go), so this
// consumer-side default is where the floor is applied — mirroring awgMTU.
func awgKeepalive(e model.Endpoint) string {
	if ka := keepaliveStr(e); ka != "" {
		return ka
	}
	return "20"
}

// NativeConfig renders the engine-native config text + filename for an endpoint. socksPort is the
// local port a chained-SOCKS engine would listen on; no engine WayHop ships today is one (olcRTC
// was, until its removal), so the AmneziaWG and nfqws2 renders ignore it.
func NativeConfig(e model.Endpoint, socksPort int) (string, string, error) {
	switch e.Engine {
	case model.EngineAmneziaWG:
		return awgConfig(e), e.ID + ".conf", nil
	case model.EngineNfqws:
		// nfqws2 is argv-driven (no config file); the joined args are the "config" used for
		// change detection, and start() spawns the process from nfqwsArgs(e) directly.
		return strings.Join(nfqwsArgs(e), " "), e.ID + ".nfqws", nil
	case model.EngineByeDPI:
		// ciadpi is argv-driven too: the listener the generator pointed sing-box at, then the strategy.
		args, err := byedpiArgs(e, socksPort)
		if err != nil {
			return "", "", err
		}
		return strings.Join(args, " "), e.ID + ".byedpi", nil
	default:
		return "", "", fmt.Errorf("no native config for engine %q", e.Engine)
	}
}

// awgOrder is the .conf line order for AmneziaWG's obfuscation params. Jc/Jmin/Jmax,
// S1/S2 and H1-H4 are AWG 1.x; S3/S4 and I1-I5 (hex "magic" packets) are the 2.0
// additions. H1-H4 may be a single value (1.x) or a "min-max" range (2.0) — numStr
// passes strings through unchanged, so both render correctly. All are optional:
// absent params emit nothing, so 1.x endpoints are unaffected.
var awgOrder = []struct{ key, name string }{
	{"jc", "Jc"}, {"jmin", "Jmin"}, {"jmax", "Jmax"},
	{"s1", "S1"}, {"s2", "S2"}, {"s3", "S3"}, {"s4", "S4"},
	{"h1", "H1"}, {"h2", "H2"}, {"h3", "H3"}, {"h4", "H4"},
	{"i1", "I1"}, {"i2", "I2"}, {"i3", "I3"}, {"i4", "I4"}, {"i5", "I5"},
}

// awgOrder3 are the 3.0 range-valued keys in amneziawg-tools' own order (src/config.c).
var awgOrder3 = []struct{ key, name string }{
	{"content_padding_addition", "ContentPaddingAddition"}, {"rekey_after_time", "RekeyAfterTime"},
	{"rekey_timeout", "RekeyTimeout"}, {"reject_after_time", "RejectAfterTime"},
	{"keepalive_timeout", "KeepaliveTimeout"}, {"max_handshake_attempts", "MaxHandshakeAttempts"},
}

// isIKey reports whether an awg param key is one of the I1-I5 magic-packet headers,
// which must be hex strings (never bare numbers) for `awg setconf`.
func isIKey(key string) bool {
	return len(key) == 2 && key[0] == 'i' && key[1] >= '1' && key[1] <= '5'
}

// confLine returns s truncated at the first ASCII control character (newline, CR, tab, …)
// so a crafted value can never inject extra lines into the line-based awg .conf that
// `awg setconf` parses. A key carrying "KEY\nPublicKey = <attacker>" thus collapses to the
// malformed single-line "KEY" — the tunnel fails to come up (drop-don't-brick) rather than
// smuggling in attacker-controlled cryptokey-routing directives. Validation only checks the
// key is non-empty, and a raw POST/hand-edited profile.json bypasses the importer, so this
// is the render-time guard.
func confLine(s string) string { return util.ConfLine(s) }

// normalizeWGKey re-encodes a WireGuard/AmneziaWG key (any base64 variant) as standard
// base64 WITH padding — the only form `awg`/`wg` accept. amneziawg-tools' key_from_base64
// requires exactly a 44-char std-base64 key ending in '=' (it rejects url-safe `-`/`_` AND
// unpadded keys via a std-alphabet decode), so a non-std key rendered verbatim makes the
// interface fail to come up ("awg setconf" / key parse error) while its bind_interface
// outbound still routes to the dead tunnel. A string that does not decode to a 32-byte key
// (a placeholder, or a confLine-guarded injection attempt) is returned unchanged for
// confLine to sanitize. Mirrors the generator's sing-box-side normalizeWGKey — both cores'
// WireGuard key decoders share the std-base64-with-padding rule.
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

// awgConfig is e as its .conf states it, server names and all: Sync compares it to tell a changed connection.
func awgConfig(e model.Endpoint) string {
	return awgConfText(e, awgPeers(e), func(p awgPeer) string { return net.JoinHostPort(confLine(p.host), strconv.Itoa(p.port)) })
}

func awgConfText(e model.Endpoint, peers []awgPeer, endpoint func(awgPeer) string) string {
	p := e.Params
	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString("PrivateKey = " + confLine(normalizeWGKey(str(p, "private_key"))) + "\n")
	if a := util.LocalAddr(p); a != "" {
		b.WriteString("Address = " + confLine(a) + "\n")
	}
	if mtu := mtuStr(e); mtu != "" {
		b.WriteString("MTU = " + mtu + "\n")
	}
	for _, j := range awgOrder {
		// I1-I5 are hex "magic-packet" strings (e.g. 0xa1b2c3d4…) with their own grammar;
		// a NUMERIC value (a raw POST /api/endpoints or a hand-edited profile.json — the
		// importer always stores I as a string) renders as a bare decimal that `awg
		// setconf` rejects, so the interface never comes up while its bind_interface
		// outbound still routes to it → silent dead tunnel. Emit I only when it is a
		// string; drop a numeric one (the iface comes up without that junk param rather
		// than failing). Jc/Jmin/Jmax/S1-S4/H1-H4 stay number-or-string (numStr).
		if isIKey(j.key) {
			if _, ok := p[j.key].(string); !ok {
				continue
			}
		}
		if v := numStr(p[j.key]); v != "" {
			b.WriteString(j.name + " = " + confLine(v) + "\n")
		}
	}
	// The 3.x keys, spelled as amneziawg-tools 3.1 reads them. They matter twice: the kernel path
	// hands this text to `awg setconf` once the loaded module is new enough to take them (awgDecide
	// keeps a 3.x config off an older module), and Sync compares this text to decide whether a
	// running tunnel must restart - without them, a changed header protection key would leave the
	// old one running. RandomTrailers and DisableCookies are written only when on: off is the
	// default everywhere, and tools older than 3.1 refuse the key outright.
	if k := confLine(normalizeWGKey(str(p, "header_protection_key"))); k != "" {
		b.WriteString("HeaderProtectionKey = " + k + "\n")
	}
	for _, t := range awgOrder3 {
		if v := numStr(p[t.key]); v != "" {
			b.WriteString(t.name + " = " + confLine(v) + "\n")
		}
	}
	for _, sw := range []struct{ key, name string }{{"random_trailers", "RandomTrailers"}, {"disable_cookies", "DisableCookies"}} {
		if on, set, err := uapiBool(p, sw.key, sw.name); set && err == nil && on {
			b.WriteString(sw.name + " = on\n")
		}
	}
	for _, peer := range peers {
		b.WriteString(awgPeerConf(peer, endpoint(peer)))
	}
	return b.String()
}

func str(p map[string]any, k string) string {
	if v, ok := p[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func numStr(v any) string {
	switch t := v.(type) {
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		// AmneziaWG H1-H4 are 32-bit magic values that routinely exceed 2^31. When such a
		// value reaches numStr as a JSON number (an AWG endpoint created/edited via the
		// API/UI rather than .conf-imported — the importer keeps H as a STRING, see the
		// conf.go fix), `int(t)` OVERFLOWS on a 32-bit build (mipsle/mips OpenWrt +
		// Keenetic): int is int32, and int32(float64(3e9)) saturates to -2147483648, so the
		// rendered `awg setconf` header is corrupted and the handshake fails. FormatInt on
		// int64 is correct on every arch; 64-bit output is unchanged.
		return strconv.FormatInt(int64(t), 10)
	case string:
		return t
	}
	return ""
}

// --- process manager ---

type proc struct {
	engine   model.Engine
	socks    int
	config   string // last rendered config (to detect changes)
	cfgPath  string
	iface    string        // AmneziaWG: the kernel interface we created (for teardown)
	binName  string        // engine binary to (re)resolve for a supervised long-running proc (nfqws2)
	runArgs  []string      // argv after the binary, for (re)launch
	runEnv   []string      // environment added over the daemon's own, for (re)launch (amneziawg-go's GOGC)
	runUID   int           // run as this uid/gid when the daemon is root (ByeDPI); 0 = as the daemon
	cmd      *exec.Cmd     // long-running (nfqws2)
	done     chan struct{} // closed when cmd exits (nil for one-shot awg-quick)
	running  bool
	needsBin bool
	reason   string // why it isn't running (config/exec error), surfaced in Status
	note     string // what it runs differently from its config (amneziawg-go's lowered MTU), surfaced in Status
	// awgUserspace is the endpoint's AWGUserspace when it started: Sync restarts the proc when it changes.
	awgUserspace bool
	managed      bool // a launched long-running proc (nfqws2) under Supervise crash-restart control
	restarts     int  // consecutive crash-restarts since the last stable run (drives backoff)
	cooldown     int  // Supervise ticks to wait before the next relaunch (crash-loop throttle)
	// launchedAt is when the current incarnation was spawned (launchProc). The throttle clears only
	// once it has stayed up pluginStableWindow from then.
	launchedAt time.Time
	// setup runs after every launch of a proc that needs configuring once it is up - userspace
	// AmneziaWG, whose settings live in the process and die with it. nil for the others.
	setup func(*proc) error
	// An AmneziaWG tunnel: its connection, its servers with what their names were found to be, and when the
	// names not found are asked for again (awgLookAgain).
	endpoint model.Endpoint
	peers    []awgPeer
	mtu      string
	looking  bool
	looks    int
	lookIn   int // Supervise ticks
	follow   int // Supervise ticks since the last look for a server that moved (awgFollow)
	lookedAt time.Time
	// The service fields (service.go): what RunService was asked to run, where the process's output
	// goes instead of the daemon's own log, and what its exits left behind for the API.
	svc       *ServiceSpec
	output    *tailWriter
	waitErr   error // how the last incarnation ended; written before done closes, read after
	exits     int   // unexpected exits since this spec was started
	lastExit  time.Time
	lastOut   string // the last line the process wrote before its last exit, scrubbed
	startedAt time.Time
}

// Manager supervises the running engine plugins.
type Manager struct {
	mu        sync.Mutex
	dir       string // where plugin configs are written
	binDir    string // where engine binaries live (e.g. /opt/sbin)
	runDir    string // tmpfs where a binary kept compressed is unpacked to run (binstore.DefaultRunDir)
	procs     map[string]*proc
	lastSpecs []Spec // the most recent desired set passed to Sync (for fail-safe baseline snapshot)
	// services are the processes the daemon runs for itself (RunService, service.go). Sync never
	// touches them; Supervise, StopByBin and StopAll do.
	services map[string]*proc
	// closed is set by StopAll and never cleared: RunService refuses to start anything afterwards
	// (service.go says why).
	closed bool
	// procRoot and killPID are what ReapStrays reads and signals: /proc and SIGKILL in production
	// (empty and nil mean those); tests give it a fixture.
	procRoot string
	killPID  func(pid int) error

	// The AmneziaWG path choice and the userspace path's socket and resolver; tests replace them.
	awgProbe  func() awg.Probe
	awgDial   func(p *proc) (awgSocket, error)
	awgLookup func(ctx context.Context, host string) ([]netip.Addr, error)
	// awgPathMTU is the MTU of the path to the server (awgRoutePathMTU), 0 when unknown.
	awgPathMTU func(ipBin string, peer netip.Addr) int

	// awgFirmwareKernel: the router's firmware manages the AmneziaWG kernel module (see
	// FirmwareOwnsAWGKernel), so the kernel path is never taken.
	awgFirmwareKernel bool
}

// FirmwareOwnsAWGKernel marks a router whose firmware manages the AmneziaWG kernel module itself, as
// KeeneticOS's NDM does. The plugin then never takes the kernel path: a link it added with
// `ip link add type amneziawg` would be one NDM does not know, on a module NDM configures, and
// nothing on that router has shown `awg setconf` against NDM's module to be safe. Every AmneziaWG
// endpoint the plugin runs there runs on amneziawg-go.
func (m *Manager) FirmwareOwnsAWGKernel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.awgFirmwareKernel = true
}

// New builds a Manager. dir is created on first Sync.
func New(dir, binDir string) *Manager {
	return &Manager{
		dir: dir, binDir: binDir, runDir: binstore.DefaultRunDir, procs: map[string]*proc{}, services: map[string]*proc{},
		awgProbe: awg.ProbeHost, awgDial: dialAWG, awgPathMTU: awgRoutePathMTU,
		awgLookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
	}
}

// Sync reconciles running plugins to the desired set: it stops removed/changed
// plugins and (re)starts new/changed ones. Idempotent for unchanged specs.
func (m *Manager) Sync(specs []Spec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// After StopAll (daemon shutdown) nothing may start again: an Apply or a Components install still
	// running past the HTTP server's shutdown would otherwise start plugins nobody stops, and they
	// would outlive the daemon holding their ports (services had the same gap, fixed in RunService).
	if m.closed {
		return
	}
	_ = os.MkdirAll(m.dir, 0o755)

	m.lastSpecs = append([]Spec(nil), specs...) // snapshot the desired set for Specs()

	desired := map[string]Spec{}
	for _, s := range specs {
		desired[s.ID] = s
	}

	// stop removed or changed
	for id, p := range m.procs {
		s, ok := desired[id]
		if !ok {
			m.stop(id, p)
			delete(m.procs, id)
			continue
		}
		// The config text alone misses a moved AmneziaWG connection: the same settings run on the
		// kernel module or on amneziawg-go, and the operator's choice between them is not in the text.
		if cfg, _, err := NativeConfig(s.Endpoint, s.SOCKSPort); err == nil && (cfg != p.config || s.Endpoint.AWGUserspace != p.awgUserspace) {
			m.stop(id, p)
			delete(m.procs, id)
			continue
		}
		// Kept unchanged. A NOT-running proc (crashed past supervision, throttled, or
		// needs_binary because its binary was absent at start / has since been
		// installed) is re-created so a deliberate re-Apply actually re-resolves the
		// binary and restarts it — the old code left it stale until a config change or
		// daemon restart. A running proc is untouched (don't kill a healthy plugin):
		// just clear its crash-loop throttle so a re-Apply retries a backed-off one promptly.
		if !p.running {
			m.stop(id, p)
			delete(m.procs, id)
			continue
		}
		p.restarts, p.cooldown = 0, 0
		// An Apply looks at once for a server name that was not found; one Apply syncs twice.
		if hosts := awgUnfound(p.peers); len(hosts) != 0 && time.Since(p.lookedAt) > awgLookPause {
			m.awgFound(p, m.awgAsk(hosts))
			p.looks, p.lookIn, p.lookedAt = 0, 0, time.Now()
		}
	}
	// start new/changed
	for id, s := range desired {
		if _, ok := m.procs[id]; !ok {
			m.procs[id] = m.start(id, s)
		}
	}
	m.sweepConfigs()
}

// sweepConfigs removes the rendered configs no running or wanted connection owns. stop removes one with
// its connection, but a power cut or a kill skips stop, and when that connection is gone by the next
// Sync nothing knew of the file any more: a deleted connection's private key stayed on the flash.
// Caller holds m.mu.
func (m *Manager) sweepConfigs() {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	owned := map[string]bool{}
	for _, p := range m.procs {
		if p.cfgPath != "" {
			owned[filepath.Base(p.cfgPath)] = true
		}
	}
	// A config's write a crash cut off is the same key under a temporary name.
	atomicfile.RemoveStaleMatching(m.dir, "*.[0-9]*.tmp")
	for _, e := range entries {
		switch filepath.Ext(e.Name()) {
		case ".conf", ".setconf", ".nfqws", ".byedpi": // what start and awgUp write here
		default:
			continue
		}
		if owned[e.Name()] || !e.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(m.dir, e.Name())); err != nil {
			log.Printf("wayhop: plugin cfg left behind: %v", err)
			continue
		}
		log.Printf("wayhop: removed %s, the config of a connection that is gone", e.Name())
	}
}

func (m *Manager) start(id string, s Spec) *proc {
	cfg, fname, err := NativeConfig(s.Endpoint, s.SOCKSPort)
	p := &proc{engine: s.Endpoint.Engine, socks: s.SOCKSPort, config: cfg, awgUserspace: s.Endpoint.AWGUserspace}
	if err != nil {
		p.reason = "native config: " + err.Error()
		return p
	}
	p.cfgPath = filepath.Join(m.dir, fname)
	if err := writeConfigIfChanged(p.cfgPath, []byte(cfg)); err != nil {
		p.reason = "write config: " + err.Error()
		return p
	}

	switch s.Endpoint.Engine {
	case model.EngineNfqws:
		bin, ok := m.resolve("nfqws2")
		if !ok {
			p.needsBin, p.binName = true, "nfqws2" // named, so installing it finds this proc (StopByBin)
			return p
		}
		// nfqws2 listens on the NFQUEUE; the iptables divert that feeds it is the `desync` routing
		// target (kernel-PBR), applied separately. Supervised long-running.
		p.binName, p.runArgs = "nfqws2", nfqwsArgs(s.Endpoint)
		if err := launchProc(p, bin); err != nil {
			p.reason = "start nfqws2: " + err.Error()
			return p
		}
	case model.EngineByeDPI:
		bin, ok := m.resolve("ciadpi")
		if !ok {
			p.needsBin, p.binName = true, "ciadpi" // named, so installing it finds this proc (StopByBin)
			return p
		}
		args, err := byedpiArgs(s.Endpoint, s.SOCKSPort)
		if err != nil {
			p.reason = "byedpi: " + err.Error()
			return p
		}
		// Its own uid, which the TUN excludes (generator): in tun and hybrid mode the router's own
		// sockets are captured too, and ciadpi's would be routed straight back into sing-box - and,
		// for a list sent to ByeDPI, back into ciadpi.
		p.binName, p.runArgs, p.runUID = "ciadpi", args, model.ByeDPIUID
		if err := launchProc(p, bin); err != nil {
			p.reason = "start ciadpi: " + err.Error()
			return p
		}
	case model.EngineAmneziaWG:
		// The kernel module when it is new enough for this config, amneziawg-go otherwise; the
		// reason is logged because it is the first thing to know when a tunnel misbehaves.
		d := m.awgDecide(s.Endpoint)
		switch d.Path {
		case awg.PathKernel:
			if err := m.awgUp(p, s.Endpoint); err != nil {
				p.reason = "awg up: " + err.Error()
				if errors.Is(err, errNoBinary) {
					p.needsBin = true
				}
				return p
			}
		case awg.PathUserspace:
			if err := m.awgUserspaceUp(p, s.Endpoint); err != nil {
				p.reason = "amneziawg-go: " + err.Error()
				if errors.Is(err, errNoBinary) {
					p.needsBin = true
				}
				return p
			}
		default:
			p.reason = d.Reason
			return p
		}
		log.Printf("wayhop: awg %s: %s path: %s", util.AWGIface(s.Endpoint.ID), d.Path, d.Reason)
	}
	return p
}

var errNoBinary = errors.New("required binary not found")

// awgUp brings up an AmneziaWG interface natively — `ip link add type amneziawg`
// + `awg setconf` + address + up — instead of `awg-quick`, which OpenWrt does not
// ship (it manages AmneziaWG via ip/netifd). We deliberately do NOT install the
// peer's AllowedIPs as routes: sing-box egresses through this interface via
// bind_interface, so a default-route here would hijack the whole host. The server names
// are looked up here rather than by the tools, which refuse the whole file over one that is
// not found, after asking for it for over a minute.
func (m *Manager) awgUp(p *proc, e model.Endpoint) error {
	ipBin, ok := m.resolve("ip")
	if !ok {
		return fmt.Errorf("%w: ip", errNoBinary)
	}
	awgBin, ok := m.resolve("awg")
	if !ok {
		return fmt.Errorf("%w: awg", errNoBinary)
	}
	iface := util.AWGIface(e.ID)
	peers := awgPeers(e)
	awgSettle(peers, m.awgAsk(awgUnfound(peers)))
	cfgText := awgConfText(e, peers, func(p awgPeer) string {
		if !p.addr.IsValid() {
			return ""
		}
		return p.addr.String()
	})
	// `awg setconf` only understands the WireGuard/AmneziaWG crypto + peer + junk
	// fields — strip the ip-layer lines (Address/DNS/MTU) awg-quick would consume.
	sf := filepath.Join(m.dir, iface+".setconf")
	if err := os.WriteFile(sf, []byte(awgStrip(cfgText)), 0o600); err != nil {
		return err
	}
	defer os.Remove(sf)

	_ = exec.Command(ipBin, "link", "del", iface).Run() // clear any stale interface
	if out, err := exec.Command(ipBin, "link", "add", "dev", iface, "type", "amneziawg").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link add %s: %v: %s", iface, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(awgBin, "setconf", iface, sf).CombinedOutput(); err != nil {
		_ = exec.Command(ipBin, "link", "del", iface).Run()
		return fmt.Errorf("awg setconf: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if err := awgLinkUp(ipBin, iface, e, awgMTU(e)); err != nil {
		_ = exec.Command(ipBin, "link", "del", iface).Run()
		return err
	}
	p.iface, p.running, p.endpoint, p.peers, p.lookedAt = iface, true, e, peers, time.Now()
	return nil
}

// awgLinkUp is the ip-layer half of an AmneziaWG bring-up, the same for the kernel module and for
// amneziawg-go: addresses, MTU, up. A failure to come up is returned for the caller to clean up its
// own way (delete the link, or end the process that owns it).
func awgLinkUp(ipBin, iface string, e model.Endpoint, mtu string) error {
	// Add each interface address with its own `ip addr add` — a single call rejects
	// a comma-joined argument ("inet prefix is expected"), so a dual-stack config
	// (10.x/32 + fd00::x/128) would otherwise come up with NO address (broken).
	others := otherNets(iface)
	for _, addr := range util.LocalAddrs(e.Params) {
		addr = util.TunnelAddr(addr, others)
		// The iface is brand new (re-created by the kernel path, or just made by a fresh
		// amneziawg-go), so a failure here is real — a missing address means a dead tunnel. Log
		// it instead of swallowing it silently;
		// don't abort, since a dual-stack config may legitimately add only one family.
		if out, err := exec.Command(ipBin, "addr", "add", addr, "dev", iface).CombinedOutput(); err != nil {
			log.Printf("wayhop: awg %s: ip addr add %s failed: %v: %s", iface, addr, err, strings.TrimSpace(string(out)))
		}
	}
	// MTU is stripped from the setconf input (awg setconf rejects it) but is a real ip-layer
	// setting; apply it here (QW2), or the tunnel uses the kernel default 1500 and large packets
	// fragment or blackhole over the AmneziaWG encap+junk overhead. The kernel path passes awgMTU
	// (the config's, or a 1280 floor); amneziawg-go gets awgUserspaceMTU, which also fits the path.
	if out, err := exec.Command(ipBin, "link", "set", iface, "mtu", mtu).CombinedOutput(); err != nil {
		log.Printf("wayhop: awg %s: set mtu %s failed: %v: %s", iface, mtu, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(ipBin, "link", "set", iface, "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set up: %v: %s", err, strings.TrimSpace(string(out)))
	}
	// As wg-quick does: with rp_filter on, an answer from the tunnel is judged by the route its mark takes,
	// not by the provider's, or it is dropped. Missing on a host without IPv4 settings to write.
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+iface+"/src_valid_mark", []byte("1"), 0o644)
	return nil
}

// otherNets are the networks on the host's interfaces other than iface.
func otherNets(iface string) []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, i := range ifs {
		if i.Name == iface {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.IsSingleIP() {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// awgStrip removes the ip-layer lines (Address/DNS/MTU) from an awg-quick .conf so
// the remainder is valid input for `awg setconf`.
func awgStrip(conf string) string {
	var b strings.Builder
	for _, ln := range strings.Split(conf, "\n") {
		k := strings.ToLower(strings.TrimSpace(ln))
		if strings.HasPrefix(k, "address") || strings.HasPrefix(k, "dns") || strings.HasPrefix(k, "mtu") {
			continue
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

func (m *Manager) stop(_ string, p *proc) {
	if p.cmd != nil && p.cmd.Process != nil {
		// os.ErrProcessDone means the process already exited (e.g. crashed or was
		// reaped by the supervise goroutine) — that's the benign expected case, not
		// a failure worth logging.
		if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			log.Printf("wayhop: plugin kill (engine=%s iface=%s): %v", p.engine, p.iface, err)
		}
		if p.done != nil {
			<-p.done // the exit-tracking goroutine owns Wait()
		}
	}
	if p.engine == model.EngineAmneziaWG && p.running && p.iface != "" {
		if ipBin, ok := m.resolve("ip"); ok {
			_ = exec.Command(ipBin, "link", "del", p.iface).Run()
		}
	}
	// Remove the rendered config — it holds secrets (WireGuard PrivateKey/PresharedKey)
	// and would otherwise linger 0600 on the router overlay across
	// add/remove cycles. Best-effort; ENOENT (one-shot already cleaned, or never written) is fine.
	if p.cfgPath != "" {
		if err := os.Remove(p.cfgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("wayhop: plugin cfg cleanup (engine=%s iface=%s): %v", p.engine, p.iface, err)
		}
	}
	p.running = false
}

// procDied reports whether a tracked long-running plugin process has exited.
func procDied(p *proc) bool {
	if p.done == nil {
		return false
	}
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// Crash-restart throttle for a supervised long-running process. The watchdog calls
// Supervise once per tick (3s), so these are expressed in ticks. The first
// pluginRestartGrace crash-restarts are immediate (transient-crash resilience);
// past that the wait between relaunches doubles each crash up to pluginMaxCooldown
// (~60s, mirroring the watchdog's maxBackoff). It never permanently gives up —
// a true crash loop is merely slowed so it stops spamming the router log.
//
// The counters clear only after an incarnation has stayed up pluginStableWindow (the watchdog's own
// stable window for the core). Clearing them on any tick that found the proc alive meant a proc that
// lived one tick and died on the next was always on its first crash, inside the grace, and was
// relaunched every other tick forever.
const (
	pluginRestartGrace = 3
	pluginMaxCooldown  = 20
	pluginStableWindow = 30 * time.Second
)

// pluginBackoffTicks maps a consecutive crash-restart count to the number of
// Supervise ticks to wait before the next relaunch.
func pluginBackoffTicks(restarts int) int {
	if restarts <= pluginRestartGrace {
		return 0
	}
	shift := restarts - pluginRestartGrace - 1
	if shift >= 31 { // guard the shift against a pathological counter
		return pluginMaxCooldown
	}
	if n := 1 << uint(shift); n < pluginMaxCooldown {
		return n
	}
	return pluginMaxCooldown
}

// Supervise restarts any long-running plugin process (nfqws2, userspace AmneziaWG's
// amneziawg-go) that has crashed, re-launching it from its stored binName + runArgs, with
// crash-loop backoff (see pluginBackoffTicks) so a plugin that dies every tick is throttled rather
// than relaunched ~20x/min (each relaunch would spam the router log). Kernel-path AmneziaWG is a
// one-shot bring-up (an interface, not a process), so it is left to M7 routing health.
// Best-effort and on-device only (no-op when binaries are absent).
func (m *Manager) Supervise() {
	// Non-blocking: Sync() holds m.mu across blocking external commands (ip/awg setconf)
	// and the process reap (<-p.done), which can take seconds during an Apply/rollback.
	// The watchdog drives this on the SAME tick that crash-restarts sing-box, so blocking
	// here would delay the core's crash recovery. If a Sync is in flight, skip this tick;
	// the next (~3s) one supervises. A skipped plugin relaunch waits one tick — harmless.
	if !m.mu.TryLock() {
		return
	}
	defer m.mu.Unlock()
	for id, p := range m.procs {
		m.superviseProc(p)
		m.awgLookAgain(id, p)
		m.awgFollow(id, p)
	}
	for _, p := range m.services {
		m.superviseProc(p)
	}
}

// superviseProc is one Supervise tick for one proc.
func (m *Manager) superviseProc(p *proc) {
	// Only launched long-running procs (nfqws2) are supervised here (AmneziaWG is
	// one-shot; needs_binary / failed-initial-start procs were never managed).
	if !p.managed {
		return
	}
	if p.running {
		if !procDied(p) {
			// Up for the stable window since its launch -> healthy -> clear the crash-loop throttle.
			// Alive on one tick is not enough (see pluginStableWindow).
			if time.Since(p.launchedAt) >= pluginStableWindow {
				p.restarts, p.cooldown = 0, 0
			}
			return
		}
		// Exited: retire the dead handle, then fall through to a throttled relaunch.
		noteExit(p)
		p.running = false
		p.cmd, p.done = nil, nil
	}
	// Crash-loop throttle: wait out the backoff window before relaunching, and
	// surface the throttled state so the UI doesn't read it as merely idle.
	if p.cooldown > 0 {
		p.cooldown--
		p.reason = fmt.Sprintf("%s crash-looping; backing off (restart #%d)", p.binName, p.restarts)
		return
	}
	m.relaunchProc(p)
}

// launchProc spawns a supervised long-running engine process (bin + p.runArgs, p.runEnv over the
// daemon's environment), wires the exit-tracking goroutine, and marks the proc running+managed.
// Shared by nfqws2 and amneziawg-go. On a Start error it leaves the proc not-running (the
// caller sets reason) — never running on failure.
func launchProc(p *proc, bin string) error {
	bin, err := reachableFor(bin, p.runUID)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, p.runArgs...)
	if len(p.runEnv) > 0 {
		cmd.Env = append(os.Environ(), p.runEnv...)
	}
	if p.svc != nil {
		runServiceAs(cmd, p.runUID)
	} else {
		runAs(cmd, p.runUID)
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if p.output != nil {
		cmd.Stdout, cmd.Stderr = p.output, p.output
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	p.cmd, p.running, p.managed = cmd, true, true
	p.launchedAt = time.Now()
	p.done = make(chan struct{})
	go func(c *exec.Cmd, done chan struct{}) { p.waitErr = c.Wait(); close(done) }(cmd, p.done)
	return nil
}

// relaunchProc re-spawns a managed long-running proc (nfqws2) from its stored binName +
// runArgs and arms the next backoff window. A binary that has vanished degrades the proc to
// needs_binary and drops it from supervision (a later re-Apply re-creates and re-resolves it); a
// failed Start is throttled like a crash so it keeps retrying without log spam.
func (m *Manager) relaunchProc(p *proc) {
	bin, ok := m.resolve(p.binName)
	if !ok {
		p.needsBin = true
		p.managed = false
		return
	}
	p.restarts++
	p.cooldown = pluginBackoffTicks(p.restarts)
	if err := launchProc(p, bin); err != nil {
		p.reason = "restart " + p.binName + ": " + err.Error()
		return
	}
	// A relaunched amneziawg-go comes up with a fresh TUN device and no settings; configure it like
	// the first launch. A failed setup ends the process and is throttled like a crash.
	if p.setup != nil {
		if err := p.setup(p); err != nil {
			killProc(p)
			p.reason = "restart " + p.binName + ": " + err.Error()
			return
		}
	}
	p.reason = ""
}

// resolve finds an engine binary in binDir, then on PATH. A binary the updater kept compressed on a
// flash too small for it (binstore) is unpacked into runDir first, its digest checked, and that copy
// is what runs - for the first start and for every crash-relaunch, which resolve again.
func (m *Manager) resolve(name string) (string, bool) {
	// amneziawg-go serves its configuration sockets, private keys included, under the run directory
	// (awg.uapiSocketDir), and creates the socket directory itself: the run directory must be WayHop's
	// before it starts, whether its binary is unpacked there or not.
	if name == "amneziawg-go" && m.runDir != "" {
		if err := binstore.EnsureRunDir(m.runDir); err != nil {
			log.Printf("wayhop: amneziawg-go not started: %v", err)
			return "", false
		}
	}
	if m.binDir != "" {
		pth := filepath.Join(m.binDir, name)
		if fi, err := os.Stat(pth); err == nil && !fi.IsDir() {
			return pth, true
		}
		if p, err := binstore.Unpack(m.binDir, name, m.runDir); err == nil {
			return p, true
		} else if !errors.Is(err, binstore.ErrNotStored) {
			log.Printf("wayhop: %s is kept compressed but cannot be unpacked to run: %v", name, err)
		}
	}
	if pth, err := exec.LookPath(name); err == nil {
		return pth, true
	}
	return "", false
}

// UserspaceAWGEndpoints lists, sorted, the ids of the AmneziaWG connections running on amneziawg-go
// now. The path is chosen when a connection starts and kept while it runs, so after a kernel module is
// installed these are the connections still on amneziawg-go until their next start - which the panel
// reports rather than restarting a working tunnel to move it.
func (m *Manager) UserspaceAWGEndpoints() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for id, p := range m.procs {
		if p.binName == "amneziawg-go" && p.running && p.cmd != nil && p.cmd.Process != nil && !procDied(p) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Status returns the current plugin states.
func (m *Manager) Status() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.procs))
	for id, p := range m.procs {
		running, reason, note := awgState(p)
		out = append(out, Status{ID: id, Engine: string(p.engine), Running: running, NeedsBinary: p.needsBin, SOCKSPort: p.socks, Reason: reason, Note: note})
	}
	return out
}

// Specs returns a copy of the most recent desired set passed to Sync. The daemon
// snapshots this at the start of a fail-safe window so a rollback can re-Sync the
// plugins that matched the pre-apply (restored) config — otherwise a rollback restores
// the sing-box config but leaves the plugins at the failed apply's set, so a restored
// outbound bind_interface'd to an awg device that the failed apply tore down runs dead.
func (m *Manager) Specs() []Spec {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Spec(nil), m.lastSpecs...)
}

// StopAll stops every plugin (daemon shutdown). It also closes the manager to services, so that no
// RunService after it starts a process nobody will stop (see RunService).
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for id, p := range m.procs {
		m.stop(id, p)
	}
	m.procs = map[string]*proc{}
	for name, p := range m.services {
		m.stop(name, p)
	}
	m.services = map[string]*proc{}
}

// StopByBin stops every supervised plugin proc launched from engine binary binName, so that binary
// can be removed/updated without leaving an orphaned process. Returns the count stopped. This is the
// plugin-side of the updater's stop-before-mutate (mirrors core.Stop for sing-box). No-op for "".
// RunningByBin is the connections running binName now, by id: what an install of that binary
// restarts, and so what has to run again after it.
func (m *Manager) RunningByBin(binName string) map[string]bool {
	out := map[string]bool{}
	if binName == "" {
		return out
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, p := range m.procs {
		if p.binName == binName && p.running {
			out[id] = true
		}
	}
	return out
}

func (m *Manager) StopByBin(binName string) int {
	if binName == "" {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, p := range m.procs {
		if p.binName == binName {
			m.stop(id, p)
			delete(m.procs, id)
			n++
		}
	}
	// A service is stopped and forgotten the same way; its owner runs it again once the binary is
	// back (or finds it missing), as Sync does for the connections above.
	for name, p := range m.services {
		if p.binName == binName {
			m.stop(name, p)
			delete(m.services, name)
			n++
		}
	}
	return n
}

// writeConfigIfChanged writes an engine config unless the file already holds exactly it. Every
// engine start (including each watchdog restart) rendered and rewrote the same file in the plugins
// directory, which sits on the router's flash.
func writeConfigIfChanged(path string, data []byte) error {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		atomicfile.NoteSkip(path, len(data))
		return nil
	}
	// Replaced, never truncated in place: a kill or a full flash during the write left the engine
	// without the known-good config its next start needs.
	return atomicfile.Write(path, data, 0o600)
}
