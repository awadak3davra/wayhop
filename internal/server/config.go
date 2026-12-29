package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"wayhop/internal/binstore"
	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
)

// config returns a value snapshot of the live config taken under cfgMu. ALL
// reads of s.cfg outside the write path must go through this, so they can't race
// handlePutConfig/subToken mutating the shared struct (a torn read of a string/
// slice header can crash). The copy is cheap and read-only for the caller.
// demoMode answers the one config question the handlers ask outside a fully-built Server.
//
// config() dereferences s.cfg unconditionally, which is right for the daemon — a Server without a
// config is not a thing that runs — but several handler tests construct a Server with only the field
// under test (&Server{updater: up}), and a handler that merely reports whether it is in demo mode
// should not be the reason such a test panics. Absent config means "not a demo": the demo is
// something you switch ON.
func (s *Server) demoMode() bool {
	if s == nil {
		return false
	}
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.cfg != nil && s.cfg.Demo
}

func (s *Server) config() config.Config {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	c := *s.cfg
	c.CloneSubs() // the subscription endpoints write MoreSubscriptions in place under cfgMu
	// A value copy ALIASES the Features map. Nothing writes it any more — the optional-module
	// (Plugins/IPTV) surface that did now sits in deferred/features/plugins-iptv/_go/ — but the field
	// stays for config-file compatibility, and the clone stays because aliasing a map across a
	// snapshot boundary is a bug waiting for the next writer, not a cost worth shaving
	// (under cfgMu). A caller that ranges/reads the aliased map after this lock is released would
	// then race that write — "concurrent map iteration and map write" is fatal. Clone it here (the
	// single read chokepoint) so every snapshot is truly independent; Features is tiny, the copy is cheap.
	if s.cfg.Features != nil {
		c.Features = make(map[string]config.FeatureConfig, len(s.cfg.Features))
		for k, v := range s.cfg.Features {
			c.Features[k] = v
		}
	}
	return c
}

// allowedHosts returns a copy of the live AllowedHosts list under cfgMu — a cheap read for the
// per-request hostAllowGuard. It avoids config()'s full-config snapshot (which clones the Features
// map on EVERY call), so the guard's disabled default (allowed_hosts unset) stays effectively
// zero-cost — just a lock + a len check + a nil return — as its contract promises, instead of
// allocating and copying the whole config purely to read one slice on every request.
func (s *Server) allowedHosts() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	// wayhop.lan, which the router's own DNS answers while WayHop keeps the panel's certificate, or
	// while the certificate in service carries that name or cannot be used (panelhosts.go): a name the
	// docs tell people to open must not be refused at the door. The certificate's own names are panelCertHosts, allowed
	// over TLS only.
	var names []string
	if t := s.cfg.PanelTLS; t != nil && (t.ACME != nil || s.panelCert == nil || slices.Contains(s.panelCert.Names(), panelLocalName)) {
		names = append(names, panelLocalName)
	}
	if len(s.cfg.AllowedHosts) == 0 && len(names) == 0 {
		return nil
	}
	return append(append([]string(nil), s.cfg.AllowedHosts...), names...)
}

// panelCertHosts is the HTTPS certificate's own names (paneltls.go), the operator's domain or the
// name service's wildcard, which they would otherwise have to repeat in allowed_hosts. The Host guard
// lets them in over TLS only (hostDecider.allowConn).
func (s *Server) panelCertHosts() []string {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return append(s.panelCert.Names(), s.panelCert.Wildcards()...)
}

// allowAnyHost reports the explicit compatibility opt-out from the Host allow-list. It is read per
// request so clearing it takes effect without a restart.
func (s *Server) allowAnyHost() bool {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.cfg.AllowAnyHost
}

// handleGetConfig returns the current daemon configuration. Settings can edit the
// Clash/webhook fields, but it never edits the imported subscription URL; exposing
// that provider credential here served no UI purpose. Keep it masked and use the
// dedicated /api/subscription/info display DTO for its redacted provider identity.
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	// The response still carries editable credential-bearing settings, so keep it out of any
	// browser/proxy cache, matching handleConfigExport / subscription / backup / job-snapshot.
	w.Header().Set("Cache-Control", "no-store")
	cfg := s.config()
	// The revision a save of these settings sends back in If-Match, of the copy being served
	// and before its secrets are masked.
	rev := configRev(&cfg)
	if cfg.Subscription.URL != "" {
		cfg.Subscription.URL = config.RedactedMark
	}
	for i := range cfg.MoreSubscriptions { // config() gave this copy its own slice
		if cfg.MoreSubscriptions[i].URL != "" {
			cfg.MoreSubscriptions[i].URL = config.RedactedMark
		}
	}
	// The HWIDs stay readable here: the Subscription tab shows the one it sends and the generated
	// one "Generate" would send, and on its own an ID opens nothing - the URL beside it is masked.
	if cfg.Auth.PasswordHash != "" {
		cfg.Auth.PasswordHash = config.RedactedMark
	}
	cfg.Auth.Tokens = nil // listed by GET /api/tokens, without their hashes
	cfg.Warp = nil        // GET /api/warp says what the panel needs, without the token and key
	cfg.Telegram = cfg.Telegram.Redacted()
	// GET /api/telegram-bridge is where the secret is shown, inside the link a client needs.
	cfg.TelegramBridge = cfg.TelegramBridge.Redacted()
	// GET /api/panel/tls shows the panel's certificate settings, without the DNS provider token. Not
	// masked but left out: a Settings save never writes panel_tls back (applyConfigFields).
	cfg.PanelTLS, cfg.PanelTLSKept = nil, false
	writeJSON(w, http.StatusOK, configWithRev{Config: cfg, Rev: rev})
}

// handleConfigDefaults returns the configuration a fresh install would start with.
//
// The Settings index offers a "not default" filter, and there is no honest way to compute that in
// the browser: hard-coding a copy of the defaults there would drift from config.Default() the first
// time a default changed, and the page would then quietly mislabel settings as customised (or, worse,
// as untouched). Serving the real thing keeps one source of truth.
//
// Secrets are cleared rather than shipped. A default config carries no user secrets today, but a
// field added later would otherwise leak through this route, and a defaults endpoint has no reason
// to be credential-bearing.
// EVERY field is present, including the ones whose default is the zero value. Marshalling the struct
// directly does not do that: most fields carry `omitempty`, so a default of "" or 0 vanished from the
// payload — and the Settings index, which reads this to answer "is this still the default", could
// then only say "cannot be compared". Observed on a router: `routing_mode`,
// `flow_offload` and `flow_offload_devices` were all absent, so the filter was blind to the routing
// mode, which is the most consequential setting on the page. Their defaults are not unknown; they are
// empty, and empty is an answer.
//
// The blanket rule also keeps the OTHER half working: a config path that is genuinely wrong (a typo
// in the page's metadata) is still absent from a complete payload, so it still reports honestly that
// it cannot be judged, instead of being silently compared against "".
func (s *Server) handleConfigDefaults(w http.ResponseWriter, r *http.Request) {
	d := config.DefaultAt(s.cfg.Path())
	d.Clash.Secret = ""
	d.Watchdog.NotifyURL = ""
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, completeJSONFields(d))
}

// completeJSONFields renders a struct as a map holding every json-tagged field, recursing into nested
// structs and dereferencing pointers, so `omitempty` cannot hide a zero-valued default.
//
// Reflection rather than a hand-written mirror of config.Config: a second declaration of a hundred
// fields is a second thing to keep in step, and the whole point of serving the defaults from the
// daemon is that there is one source of truth for them.
func completeJSONFields(value any) any {
	return completeValue(reflect.ValueOf(value))
}

func completeValue(rv reflect.Value) any {
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return completeValue(rv.Elem())
	case reflect.Struct:
		// time.Time and anything else that marshals itself must be left alone: walking its private
		// fields would produce an object where the JSON is a string.
		if rv.Type().Implements(reflect.TypeOf((*json.Marshaler)(nil)).Elem()) {
			return rv.Interface()
		}
		out := map[string]any{}
		t := rv.Type()
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			if !field.IsExported() {
				continue
			}
			tag := field.Tag.Get("json")
			if tag == "-" {
				continue
			}
			name := field.Name
			if comma := strings.IndexByte(tag, ','); comma >= 0 {
				if comma > 0 {
					name = tag[:comma]
				}
			} else if tag != "" {
				name = tag
			}
			// An embedded struct with no json name is inlined by encoding/json; mirror that, or its
			// fields would appear one level too deep and every path into them would break.
			if field.Anonymous && tag == "" {
				if inner, ok := completeValue(rv.Field(i)).(map[string]any); ok {
					for k, v := range inner {
						out[k] = v
					}
					continue
				}
			}
			out[name] = completeValue(rv.Field(i))
		}
		return out
	default:
		return rv.Interface()
	}
}

// handlePutConfig validates and saves a new configuration. The response reports
// whether a daemon restart is required for the change to take effect (see
// restartNeeded); hot fields apply on the next Apply or immediately.
func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	old := s.config() // snapshot BEFORE persist (cfgMu is non-reentrant) for the restart diff
	// If-Match, when sent, is the configRev the page's copy was read at. Checked here so a
	// stale page hears that before any complaint about the values it holds, and again under cfgMu
	// where the save commits.
	want := ifMatchValue(r)
	if want == "*" {
		want = ""
	}
	if want != "" && want != configRev(&old) {
		writeStale(w, "The settings")
		return
	}
	in, err := decodeConfigBody(r, old)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name := widensPanelAccess(old, *in); name != "" && byAPIToken(r) {
		writeAuthError(w, http.StatusForbidden, AuthCodeTokenScope, "an API token may not change who can reach the panel ("+name+"): do it in Settings, signed in")
		return
	}
	if name := choosesRootProgram(old, *in); name != "" && byAPIToken(r) {
		writeAuthError(w, http.StatusForbidden, AuthCodeTokenScope, "an API token may not choose the programs this router runs ("+name+"): do it in Settings, signed in")
		return
	}
	if code, msg := s.gateRoutingMode(r.Context(), old, *in); code != 0 {
		writeErr(w, code, msg)
		return
	}
	// An emptied path keeps the stored one: an empty core path is no setting, and it used to be stored
	// as one.
	if in.SingBox.Bin == "" {
		in.SingBox.Bin = old.SingBox.Bin
	}
	if in.SingBox.Config == "" {
		in.SingBox.Config = old.SingBox.Config
	}
	if in.DataDir == "" {
		in.DataDir = old.DataDir
	}
	// Switching the proxy way in off from a page opened through it would cut the very session that
	// asked: the next request is refused. Done from the local network instead.
	if old.TrustProxyHeaders && !in.TrustProxyHeaders && viaRouterProxy(r) {
		writeErr(w, http.StatusBadRequest, "this page is open through a proxy on the router (KeenDNS), and switching that access off would cut this session; switch it off from the local network")
		return
	}
	// Nor on while the panel asks nobody for a password: KeenDNS would then hand every visitor from the
	// internet the whole router. A router that has both already keeps them (its proxy may ask for a
	// sign-in of its own) and is warned instead, in Settings and in the full check (openPanelRows).
	if in.TrustProxyHeaders && !old.TrustProxyHeaders && s.openWithoutPassword() {
		writeErr(w, http.StatusBadRequest, "this panel has no password: set one first, or anyone on the internet could control your router")
		return
	}
	if in.Updater.SelfRepo != old.Updater.SelfRepo {
		in.Updater.SelfRepo = githubRepo(in.Updater.SelfRepo)
		if in.Updater.SelfRepo != "" && !repoName.MatchString(in.Updater.SelfRepo) {
			writeErr(w, http.StatusBadRequest, "updater.self_repo: enter a GitHub repository as owner/name")
			return
		}
	}
	if in.RuleSetDetour != old.RuleSetDetour {
		in.RuleSetDetour = strings.TrimSpace(in.RuleSetDetour)
		if d := in.RuleSetDetour; d != "" && d != model.OutboundDirect && s.store != nil {
			if p := s.store.Profile(); p.EndpointByID(d) == nil && p.GroupByID(d) == nil {
				writeErr(w, http.StatusBadRequest, fmt.Sprintf("rule_set_detour: there is no connection or exit group %q", d))
				return
			}
		}
	}
	if why := changedPathProblem(old, *in); why != "" {
		writeErr(w, http.StatusBadRequest, why)
		return
	}
	if why := changedListenProblem(old, *in); why != "" {
		writeErr(w, http.StatusBadRequest, why)
		return
	}
	if why := loopbackListenProblem(old, *in, r); why != "" {
		writeErr(w, http.StatusBadRequest, why)
		return
	}
	if in.GatewayAddr != old.GatewayAddr && !usableTunAddress(in.GatewayAddr, old.GatewayAddr) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("gateway_address: %s cannot be the address of WayHop's own interface: use a private IPv4 address outside this router's networks with two free ones after it, such as %s", in.GatewayAddr, generator.DefaultTunAddr))
		return
	}
	if why := s.takenListenProblem(old, *in); why != "" {
		writeErr(w, http.StatusBadRequest, why)
		return
	}
	// The fail-safe pings this after every Apply: a target that cannot be pinged ("exa mple") never
	// answers, so every Apply was rolled back, and with auto-reboot on the router rebooted. Only a
	// change is examined, as for the paths: a stored one never blocks other saves.
	// Nor does the ping run for one it takes for an option of its own ("-c5"): no Apply was then guarded.
	if t := in.FailSafe.Target; t != old.FailSafe.Target && t != "" && (!plausibleServer(t) || t[0] == '-' || strings.ContainsRune(t, ':') && net.ParseIP(t) == nil) {
		writeErr(w, http.StatusBadRequest, "failsafe target: enter a valid host or IP address")
		return
	}
	silent := false
	if t := in.FailSafe.Target; t != old.FailSafe.Target && t != "" {
		if s.homeTarget(r.Context(), t) {
			writeErr(w, http.StatusBadRequest, "failsafe target: "+t+" is inside your home, so it cannot show whether the internet works. Use 1.1.1.1")
			return
		}
		silent = !in.Demo && s.silentTarget(r.Context(), t)
	}
	// Validate asks the webhook only for its scheme, so "https://" or "https://hook .test/h" was
	// saved and every crash alert then failed unseen. A change must name a host; a stored one is left
	// alone, as above.
	if u := in.Watchdog.NotifyURL; u != old.Watchdog.NotifyURL && u != "" && !config.HTTPURLWithHost(u) {
		writeErr(w, http.StatusBadRequest, "watchdog notify_url: enter a full address such as https://hook.example.com/path, with no spaces")
		return
	}
	if u := in.Watchdog.NotifyURL; u != old.Watchdog.NotifyURL && u != "" {
		if err := webhookProblem(u); err != nil {
			writeErr(w, http.StatusBadRequest, "watchdog notify_url: "+err.Error())
			return
		}
	}
	// A save without If-Match is held to the settings it was read over: the fail-safe's checks above take
	// seconds, and what another save changed meanwhile would be put back by a body that never named it.
	if want == "" {
		want = configRev(&old)
	}
	rev, err := s.persistConfigAt(in, want, nil)
	if err != nil {
		if errors.Is(err, errStaleConfig) {
			writeStale(w, "The settings")
			return
		}
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	if in.NativeFirewallZone != old.NativeFirewallZone || in.SingBox.Bin != old.SingBox.Bin {
		s.switchOnHeld(r.Context(), true) // who runs the tunnels changed: what waited for that goes on
	}
	// rev is what the page's next save sends: its own save moved the revision on.
	resp := map[string]any{"saved": true, "restart_needed": restartNeeded(old, *in), "rev": rev}
	if silent {
		resp["failsafe_silent"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// widensPanelAccess names the setting by which a save lets in more than the saved settings do, or "".
// An API token may not do that, as it may not touch the panel's certificate or its account: the way in
// it opened (any Host, KeenDNS, another address) would stay open after the token is deleted.
func widensPanelAccess(old, in config.Config) string {
	_ = reconcileListen(&old) // as in was: the port written in one place only is not a change
	switch {
	case in.Listen != old.Listen:
		return "listen"
	case in.AllowAnyHost && !old.AllowAnyHost:
		return "allow_any_host"
	case in.TrustProxyHeaders && !old.TrustProxyHeaders:
		return "trust_proxy_headers"
	case slices.ContainsFunc(in.AllowedHosts, func(h string) bool { return !slices.Contains(old.AllowedHosts, h) }):
		return "allowed_hosts"
	}
	return ""
}

// choosesRootProgram names the setting by which a save decides what runs on this router as root, or "": whose
// builds WayHop installs as itself, which file it starts as sing-box, a core override that has the core
// write files or start a program. Like the way in above, it would outlive the API token that set it.
func choosesRootProgram(old, in config.Config) string {
	switch {
	case in.Updater.SelfRepo != old.Updater.SelfRepo && in.Updater.SelfRepo != "":
		return "updater.self_repo"
	case in.SingBox.Bin != old.SingBox.Bin:
		return "singbox.bin"
	case in.CoreOverride != old.CoreOverride && len(generator.OverrideWrites(in.CoreOverride)) > 0:
		return "core_override"
	}
	return ""
}

// repoName is GitHub's owner/name; it goes into the address the update is read from.
var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_-][A-Za-z0-9._-]*$`)

// githubRepo reads owner/name out of a repository's address as the browser shows it.
func githubRepo(v string) string {
	v = strings.TrimSpace(v)
	for _, p := range []string{"https://", "http://", "www.", "github.com/"} {
		v = strings.TrimPrefix(v, p)
	}
	return strings.TrimSuffix(strings.TrimSuffix(v, "/"), ".git")
}

// changedPathProblem says why a path a Settings save CHANGES cannot be taken, or "". The daemon
// runs as root and uses these paths as given: the next Apply writes the generated core config over
// singbox.config, creating its directory, and nothing looked at the value. "/etc/passwd" was
// stored, and so was "/etc/board.json"; where the operator runs the panel without a password that
// was anyone on the LAN writing a file of their choice as root. Only a change is examined, so a
// path already stored (a demo's relative one, an odd but working one) never blocks other saves.
func changedPathProblem(old, in config.Config) string {
	abs := func(p string) bool { return strings.HasPrefix(p, "/") || filepath.IsAbs(p) }
	// Where the daemon's own files already are. A path is not checked for what it names alone: a
	// new .json file in a directory the system runs scripts from (OpenWrt sources every file in
	// /etc/uci-defaults and /etc/hotplug.d) is a script the daemon would write there as root, and
	// its text holds whatever the profile holds.
	roots := []string{old.DataDir, filepath.Dir(old.SingBox.Config), filepath.Dir(old.Path()), binstore.DefaultRunDir}
	own := func(p string) bool {
		c := filepath.Clean(p)
		for _, r := range roots {
			if r == "" || r == "." {
				continue
			}
			if r = filepath.Clean(r); c == r || strings.HasPrefix(c, strings.TrimRight(r, `/\`)+string(filepath.Separator)) ||
				strings.HasPrefix(c, strings.TrimRight(r, `/\`)+"/") {
				return true
			}
		}
		return false
	}
	const where = " inside WayHop's own directory (the data directory, or beside the present config)"
	if p := in.SingBox.Config; p != old.SingBox.Config {
		switch {
		case !abs(p):
			return "the sing-box config path must be a full path"
		case !strings.HasSuffix(strings.ToLower(p), ".json"):
			return "the sing-box config path must name a .json file: WayHop writes the generated config there at every Apply"
		case !own(p):
			return "the sing-box config must stay" + where + ": WayHop writes it as root at every Apply"
		}
		// A file already there must be a core config, or the Apply would overwrite something else.
		if b, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(b)) > 0 {
			var doc map[string]json.RawMessage
			isCore := false
			if json.Unmarshal(b, &doc) == nil {
				_, hasOut := doc["outbounds"]
				_, hasIn := doc["inbounds"]
				isCore = hasOut || hasIn
			}
			if !isCore {
				return "a file that is not a sing-box config is already at " + p + "; the next Apply would overwrite it"
			}
		}
	}
	if p := in.SingBox.Bin; p != old.SingBox.Bin {
		if !abs(p) {
			return "the sing-box binary path must be a full path"
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			return p + " is a directory, not the sing-box binary"
		}
		// The daemon runs this file as root. The name is all a save can be held to, and it keeps a
		// shell or another program from being chosen in its place.
		if !strings.HasPrefix(strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/"))), "sing-box") {
			return "the sing-box binary path must name a sing-box executable"
		}
	}
	if in.DataDir != old.DataDir {
		return "the data directory is set in config.json and by the installer, not from the panel"
	}
	if p := in.Backup.Dir; p != old.Backup.Dir && p != "" && (!abs(p) || !own(p)) {
		return "the backup directory must be a full path" + where
	}
	return ""
}

// changedListenProblem says why the address a Settings save moves the panel to cannot be taken, or
// "". An address that is not on this router was stored, the daemon could not bind it at the next
// start and exited, and the panel was gone until someone edited config.json over SSH. Every
// interface, loopback and an address the router holds now are accepted; a host name is not, since
// nothing says what it will resolve to at start. Only a change is examined.
func changedListenProblem(old, in config.Config) string {
	if in.Listen == old.Listen {
		return ""
	}
	host, _, err := net.SplitHostPort(in.Listen)
	if err != nil || host == "" {
		return "" // every interface; a malformed value is reconcileListen's to refuse
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "the panel address must be an IP address of this router (or empty for all of them), not a name"
	}
	if ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	if _, ok := localAddrs()[normalizeHost(ip.String())]; !ok {
		return host + " is not an address of this router: the panel could not start on it"
	}
	return ""
}

// loopbackListenProblem refuses to move the panel to 127.0.0.1 or ::1 for a request that did not come
// over loopback itself. Copied from a guide "for safety", it left the panel answering the router alone,
// and the way back was SSH. Over an SSH tunnel or a proxy on the router that address keeps working.
func loopbackListenProblem(old, in config.Config, r *http.Request) string {
	host, _, _ := net.SplitHostPort(in.Listen)
	was, _, _ := net.SplitHostPort(old.Listen)
	if ip := net.ParseIP(host); host == was || ip == nil || !ip.IsLoopback() {
		return ""
	}
	if peer := peerIP(r); peer != nil && peer.IsLoopback() {
		return ""
	}
	return "the panel address must be one your computer can open, and " + host + " opens on the router only: leave it empty"
}

// panelListen opens the panel's new address for takenListenProblem; a test seam.
var panelListen = net.Listen

// takenListenProblem says why the daemon could not open the panel's new address at its next start, or
// "". It exits when it cannot, so a port another program holds took the panel away until someone edited
// config.json over SSH. Asked by opening the address and closing it at once. Only a change is examined:
// with -listen the page sends the file's port back with every save. The port the daemon answers on now
// is its own, whatever has been saved since.
func (s *Server) takenListenProblem(old, in config.Config) string {
	host, _, _ := net.SplitHostPort(in.Listen)
	was, _, _ := net.SplitHostPort(old.Listen)
	if host == was && in.Ports.UI == old.Ports.UI {
		return ""
	}
	bound := s.boundListen
	if bound == "" {
		bound = old.Listen
	}
	if _, port, err := net.SplitHostPort(bound); err == nil && port == strconv.Itoa(in.Ports.UI) {
		return ""
	}
	ln, err := panelListen("tcp", in.Listen)
	if err == nil {
		ln.Close()
		return ""
	}
	if errors.Is(err, syscall.EADDRINUSE) {
		return fmt.Sprintf("ports.ui: port %d is already in use on this router, choose another one", in.Ports.UI)
	}
	return fmt.Sprintf("ports.ui: WayHop could not open port %d on this router, choose another one", in.Ports.UI)
}

// gateRoutingMode refuses a SWITCH to a routing mode this host cannot run. The mode decides which
// planes Apply builds, and nothing on the server consulted the capability for it: a PUT (or a curl)
// naming hybrid on a box with no kernel PBR was stored 200, and the panel then showed a mode the
// datapath would never realise.
//
// The subject is the TRANSITION, not the stored value. A host that loses a capability — a package
// removed, a firmware downgrade — must still accept saves of every unrelated setting, or the mode it
// is already in would lock the operator out of Settings entirely.
func (s *Server) gateRoutingMode(ctx context.Context, old, next config.Config) (int, string) {
	// A demo instance configures nothing real — handlePBRApply short-circuits on the same flag before
	// it touches the kernel — so a capability verdict about the host running it is not the subject.
	// Enforcing it here would leave the demo panel unable to show the modes it exists to show. Only
	// while it STAYS a demo: a request that turns demo off is a request to start meaning it.
	if old.Demo && next.Demo {
		return 0, ""
	}
	from, to := s.routingMode(old), s.routingMode(next)
	if from == to {
		return 0, ""
	}
	cap, ok := s.capabilitySet(ctx, false).Items["routing.mode."+to]
	if !ok {
		return 0, "" // a mode this build does not evaluate has no verdict to enforce
	}
	switch gateState(cap.State) {
	case 0:
		return 0, ""
	case http.StatusServiceUnavailable:
		return http.StatusServiceUnavailable, "this host has not finished reporting whether it can run " +
			to + " routing, so switching to it now would be a guess. Retry once the capability probe completes."
	default:
		msg := "this host cannot run " + to + " routing"
		if cap.Detail != "" {
			msg += ": " + cap.Detail
		}
		if cap.Remedy != "" {
			msg += " " + cap.Remedy
		}
		return http.StatusUnprocessableEntity, msg
	}
}

// decodeConfigBody decodes, reconciles, and validates a config request body,
// returning a 400-worthy error for malformed JSON, a bad listen, or any value
// that would not start (config.Validate). old is the saved config (see keepSavedBlocks).
//
// A body that carries the revision it was read at ("rev", as GET /api/config gives it, or If-Match) is
// the whole of the settings: what it lacks was taken out. Any other is read over a copy of the saved
// ones, so what it leaves out stays as it is. Read over an empty config, a script that sent the one
// setting it knows (with listen and ports, which a save refused to be without) also switched the gateway
// off and wiped the webhook, the fail-safe's address, the core's controller and the download mirrors,
// with a 200.
func decodeConfigBody(r *http.Request, old config.Config) (*config.Config, error) {
	var in config.Config
	var body json.RawMessage
	var read struct {
		Rev string `json:"rev"`
	}
	if decodeJSONBody(r.Body, &body) != nil || json.Unmarshal(body, &read) != nil {
		return nil, fmt.Errorf("invalid JSON body")
	}
	if read.Rev == "" && ifMatchValue(r) == "" {
		saved, err := json.Marshal(old) // through JSON: a decode must not write into slices and maps old shares
		if err == nil {
			err = json.Unmarshal(saved, &in)
		}
		if err != nil {
			return nil, fmt.Errorf("the saved settings could not be read: %w", err)
		}
	}
	if json.Unmarshal(body, &in) != nil {
		return nil, fmt.Errorf("invalid JSON body")
	}
	keepSavedBlocks(&in, old)
	if err := reconcileListen(&in); err != nil {
		return nil, err
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	// An allow-list entry that can never match a Host header (a space, a scheme or a path in it) is
	// refused when it is added; one already in config.json is left to load as it did.
	had := make(map[string]bool, len(old.AllowedHosts))
	for _, h := range old.AllowedHosts {
		had[h] = true
	}
	var added []string
	for _, h := range in.AllowedHosts {
		if !had[h] {
			added = append(added, h)
		}
	}
	if bad := config.BadAllowedHost(added); bad != "" {
		return nil, fmt.Errorf("allowed host %q is not a host name or an IP address. Type it as wayhop.home, 10.0.0.1 or wayhop.home:8088, without http:// or a path", strings.TrimSpace(bad))
	}
	return &in, nil
}

// persistConfig applies in's user-settable fields onto the live config and saves
// it durably, under cfgMu so it can't race handleGetConfig() or the
// config.json.tmp file.
//
// applyConfigFields MUTATES the shared live config in place, but Save() can fail
// (full overlay / EROFS / IO). To avoid a memory/disk divergence — the live
// daemon using the new values while config.json on disk still holds the old ones,
// which a later reboot would silently revert to — we snapshot the live config
// BEFORE applying and restore it if Save() fails. A failed Save then leaves the
// live config UNCHANGED and consistent with the (atomically-untouched) disk file.
func (s *Server) persistConfig(in *config.Config) error {
	return s.persistConfigThen(in, nil)
}

// persistConfigThen is persistConfig with then run on the live config, under cfgMu, between the
// merge and the save, and rolled back with it: for a block applyConfigFields never copies that has
// to change in the same write (a reset turning off a Telegram bridge its default ports land on).
func (s *Server) persistConfigThen(in *config.Config, then func(live *config.Config)) error {
	_, err := s.persistConfigAt(in, "", then)
	return err
}

// persistConfigAt is persistConfigThen committed only while the saved settings are still at rev, a
// configRev ("" commits whatever they are), checked under the same cfgMu hold as the save so no
// other write can land between the two. It returns the revision the save produced.
func (s *Server) persistConfigAt(in *config.Config, rev string, then func(live *config.Config)) (string, error) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	defer s.noteSingBoxPath() // runs before the unlock, after any write or rollback below
	if rev != "" && configRev(s.cfg) != rev {
		return "", errStaleConfig
	}
	snap := cloneConfig(s.cfg)
	applyConfigFields(s.cfg, in)
	if then != nil {
		then(s.cfg)
	}
	if err := s.cfg.Save(); err != nil {
		*s.cfg = snap // roll back the in-memory mutation: keep memory == disk
		return "", err
	}
	return configRev(s.cfg), nil
}

// cloneConfig returns a fully independent value copy of c suitable for restoring
// the live config after a failed Save. The struct value-copy carries every value
// field (and the unexported path); the reference fields that applyConfigFields
// replaces — OffloadDevices, AllowedHosts, and Updater.Mirrors — are deep-copied
// so the restored snapshot shares no backing array with c or with the incoming
// request config. (applyConfigFields only REPLACES these slices, so a plain
// value-copy would already restore correctly, but deep-copying keeps the snapshot
// self-contained and immune to any future element-wise mutation.)
func cloneConfig(c *config.Config) config.Config {
	snap := *c
	snap.OffloadDevices = cloneStrings(c.OffloadDevices)
	snap.AllowedHosts = cloneStrings(c.AllowedHosts)
	snap.Throughput.Sources = cloneStrings(c.Throughput.Sources)
	snap.Updater.Mirrors = cloneStrings(c.Updater.Mirrors)
	return snap
}

// cloneStrings returns a copy of s with its own backing array, preserving nil
// (so a round-tripped config marshals identically to the original).
func cloneStrings(s []string) []string {
	if s == nil {
		return nil
	}
	out := make([]string, len(s))
	copy(out, s)
	return out
}

// reconcileListen forces Listen's port to equal Ports.UI so the two encodings of
// the panel port can't diverge — editing the UI port in Settings MOVES the bind
// (the documented escape from the lighttpd :8088 conflict). Listen keeps its
// host/interface. A malformed Listen is rejected here, not at the next restart.
func reconcileListen(in *config.Config) error {
	host, _, err := net.SplitHostPort(in.Listen)
	if err != nil {
		return fmt.Errorf(`listen must be host:port (e.g. ":8088" or "192.168.50.1:8088")`)
	}
	in.Listen = net.JoinHostPort(host, strconv.Itoa(in.Ports.UI))
	return nil
}

// applyConfigFields copies the user-settable exported fields from in onto dst,
// preserving dst's unexported file path. Subscription is deliberately NOT copied:
// its token is rotated through its own path, never the bulk Settings PUT, so a
// Settings save can't invalidate a client's subscription URL.
// TestApplyConfigFields_CopiesEveryExportedField fails if a new exported config
// field is added without a copy line here (the silent-drop class that once hit
// the gateway flag and the offload fields).
func applyConfigFields(dst, in *config.Config) {
	dst.Listen = in.Listen
	dst.DataDir = in.DataDir
	dst.Demo = in.Demo
	dst.Gateway = in.Gateway
	dst.GatewayMTU = in.GatewayMTU
	dst.GatewayAddr = in.GatewayAddr
	dst.RoutingMode = in.RoutingMode
	dst.Offload = in.Offload
	// Absent from a client that does not know the field: kept, so a save from such a page does not
	// turn an operator's explicit false back into the default.
	if in.FastDNSEnforce != nil {
		v := *in.FastDNSEnforce
		dst.FastDNSEnforce = &v
	}
	if in.NativeResolver != nil {
		v := *in.NativeResolver
		dst.NativeResolver = &v
	}
	dst.KillSwitchBackstopMax = in.KillSwitchBackstopMax
	dst.KillSwitchBootHoldLift = in.KillSwitchBootHoldLift
	dst.RuleSetDetour = in.RuleSetDetour
	dst.BlockQUIC = in.BlockQUIC
	dst.CoreRestart = in.CoreRestart
	dst.CoreOverride = in.CoreOverride
	dst.NativeFirewallZone = in.NativeFirewallZone
	dst.OffloadDevices = in.OffloadDevices
	dst.Throughput = in.Throughput
	dst.ExperimentalHandoff = in.ExperimentalHandoff
	dst.Ports = in.Ports
	dst.Clash = in.Clash
	dst.SingBox = in.SingBox
	dst.Updater = in.Updater
	dst.FailSafe = in.FailSafe
	dst.Watchdog = in.Watchdog
	dst.AllowedHosts = in.AllowedHosts
	dst.AllowAnyHost = in.AllowAnyHost
	dst.TrustProxyHeaders = in.TrustProxyHeaders
	dst.Backup = in.Backup
	// NOT copied: Telegram (its own /api/telegram/* endpoints and the bot's pairing write it; the
	// Settings page sends a masked token, so copying it would store "***" as the token), nor
	// TelegramBridge (PUT /api/telegram-bridge; the page holds its masked secret the same way).
	// NOT copied: Auth (credential setup/rotation only) + Subscription (managed by its import settings endpoint) + Features (per-plugin
	// toggles/settings persisted via PUT /api/features/{id}, never the bulk Settings PUT)
	// + Flash (flash-wear tuning, hand-edited in config.json and read at start; the page never sends it)
	// + PanelTLS (the panel's HTTPS listener, the same: hand-edited, read at start)
	// + IgnoredDrift (dismissed drift warnings, written by setIgnoredDrift). The Settings page
	// never sends `ignored_drift`, so copying it here would silently wipe every dismissal on the
	// next save of an unrelated setting — the same silent-drop class from the other direction.
}

// keepSavedBlocks puts the saved Telegram bridge, bot and panel HTTPS into a Settings save or an import before it is
// validated. The body's own telegram_bridge is never saved (applyConfigFields does not copy it), so
// validating it checked something that would not exist: the page's copy, loaded whenever the page
// was and possibly stale, with a masked secret. A stale copy refused saves for a bridge setting that
// was no longer saved, and missed a new WayHop port landing on the bridge that was. With the saved
// block in place, Validate's port check (config.TelegramBridgePortConflict) is the saved bridge
// against the new ports. The bot's block and panel_tls are the same case: not copied either, and a
// settings file was refused whole over the other router's HTTPS port or bot.
func keepSavedBlocks(in *config.Config, old config.Config) {
	in.TelegramBridge, in.Telegram = old.TelegramBridge, old.Telegram
	in.PanelTLS, in.PanelTLSKept = old.PanelTLS, old.PanelTLSKept
}

// restartNeeded reports whether moving old->nw requires a daemon restart to take
// effect. Only fields consumed at startup — the bind, the reserved ports, the
// proxy-core wiring, and demo synthesis — need one; the rest (failsafe target,
// watchdog URL, updater mirrors, routing_mode, and allowed_hosts now that the
// host guard is evaluated per request) apply on the next Apply or immediately.
func restartNeeded(old, nw config.Config) bool {
	return old.Listen != nw.Listen ||
		old.Ports != nw.Ports ||
		old.SingBox != nw.SingBox ||
		old.Clash != nw.Clash ||
		old.Demo != nw.Demo
}

// validatePorts is retained as a thin wrapper over config.Ports.Validate for the
// existing port-validation test; new code validates via config.Validate.
func validatePorts(p config.Ports) error { return p.Validate() }

// handleConfigExport returns the daemon config as a downloadable JSON attachment.
// Secrets (clash secret, subscription URL and HWIDs, watchdog webhook) are REDACTED by
// default so a backup shared for support can't leak credentials; ?secrets=1
// includes them for a full personal backup. Read-only.
func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request) {
	cfg := s.config()
	if r.URL.Query().Get("secrets") != "1" {
		cfg = cfg.Redacted()
	} else {
		// Never the account's: an import does not take them, so in the file they serve only whoever
		// finds it, to guess the password from its hash with no lockout in the way.
		cfg.Auth = cfg.Redacted().Auth
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "marshal failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="wayhop-config.json"`)
	// With ?secrets=1 this is the unredacted config (clash secret, subscription URL, webhook);
	// keep it out of any browser/proxy cache, matching the QR/subscription/backup handlers.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleConfigImport replaces the daemon config from an uploaded backup. The body
// is reconciled/validated exactly like PUT, and a secret still equal to the
// redaction sentinel means "keep the current value" so importing a redacted
// backup doesn't wipe secrets. Most changes need a restart.
func (s *Server) handleConfigImport(w http.ResponseWriter, r *http.Request) {
	var in config.Config
	if err := decodeJSONBody(r.Body, &in); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	old := s.config()
	secretsKept := unredactImport(&in, old)
	subs := fileSubs{Subscription: in.Subscription, MoreSubscriptions: in.MoreSubscriptions}
	if subs.linksMasked() {
		secretsKept = append(secretsKept, "subscription.url")
	}
	// Subscription is never applied (see applyConfigFields), so its sentinel is moot - except the
	// two HWIDs, which the provider knows this router by: a router restored after a reflash with a
	// new one would take another device slot. Checked here, before anything is saved. Nor is the
	// backup's telegram, telegram_bridge or panel_tls applied: the saved ones get checked (keepSavedBlocks).
	hwid, genHWID, herr := restoredHWIDs(in.Subscription.HWID, in.Subscription.GeneratedHWID, old.Subscription)
	if herr != nil {
		writeErr(w, http.StatusBadRequest, herr.Error())
		return
	}
	kept := keepThisRouters(&in, old)
	keepSavedBlocks(&in, old)
	if err := reconcileListen(&in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := in.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if code, msg := s.gateRoutingMode(r.Context(), old, in); code != 0 {
		writeErr(w, code, msg)
		return
	}
	if err := s.persistConfigThen(&in, func(live *config.Config) {
		live.Subscription.HWID, live.Subscription.GeneratedHWID = hwid, genHWID
		restoreSwitches(live, switchesOf(in))
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	out := map[string]any{"saved": true, "restart_needed": restartNeeded(old, in)}
	if links := subs.offered(s.config()); len(links) > 0 {
		out["subscriptions_available"] = links // asked about, not taken: subrestore.go
	}
	if len(secretsKept) > 0 {
		// Said, not silent (U-F2): the restored state is not the file's for these fields.
		out["secrets_kept"] = secretsKept
	}
	if len(kept) > 0 {
		out["kept"] = kept
		out["kept_note"] = "The file's " + strings.Join(kept, ", ") + " differ from this router's and were not imported: they say where this router's panel listens, where its files are and where its updates come from."
	}
	writeJSON(w, http.StatusOK, out)
}

// unredactImport puts the current value back for every secret a redacted backup carries only as the
// mask (a sentinel means "unchanged": the mask is never persisted) and returns the names of those
// fields, so the restore can say which settings were kept as they are.
func unredactImport(in *config.Config, old config.Config) []string {
	var kept []string
	if in.Clash.Secret == config.RedactedMark {
		in.Clash.Secret = old.Clash.Secret
		kept = append(kept, "clash.secret")
	}
	if in.Throughput.CustomURL == config.RedactedMark {
		in.Throughput.CustomURL = old.Throughput.CustomURL
		kept = append(kept, "throughput.custom_url")
	}
	if slices.Contains(in.Throughput.Sources, config.RedactedMark) {
		in.Throughput.Sources = cloneStrings(old.Throughput.Sources)
		kept = append(kept, "throughput.sources")
	}
	if in.Watchdog.NotifyURL == config.RedactedMark {
		in.Watchdog.NotifyURL = old.Watchdog.NotifyURL
		kept = append(kept, "watchdog.notify_url")
	}
	if in.CoreOverride == config.RedactedMark {
		in.CoreOverride = old.CoreOverride
		kept = append(kept, "core_override")
	}
	if config.MirrorsRedacted(in.Updater.Mirrors) {
		in.Updater.Mirrors = cloneStrings(old.Updater.Mirrors)
		kept = append(kept, "updater.mirrors")
	}
	return kept
}

// keepThisRouters puts into an imported config the settings that describe THIS router and not the
// setup: where the panel listens and who may reach it, where the data, the core and its config are,
// where backups go, and whether this is a demo. It returns the names of those the file had
// differently.
//
// An exported config is carried between routers, and these came along. A listen address of the
// other router was stored, the daemon could not bind it at the next start and exited, and the way
// back was SSH and a hand edit; a core path of the other platform pointed at a file that is not
// there. The reset and the backup restore leave the panel's address alone for the same reason. They
// stay settings: the Settings page still changes them here.
func keepThisRouters(in *config.Config, old config.Config) []string {
	var kept []string
	note := func(name string, differs bool) {
		if differs {
			kept = append(kept, name)
		}
	}
	note("listen", in.Listen != old.Listen || in.Ports.UI != old.Ports.UI)
	in.Listen, in.Ports.UI = old.Listen, old.Ports.UI
	note("allowed_hosts", !slices.Equal(in.AllowedHosts, old.AllowedHosts) || in.AllowAnyHost != old.AllowAnyHost)
	in.AllowedHosts, in.AllowAnyHost = cloneStrings(old.AllowedHosts), old.AllowAnyHost
	note("trust_proxy_headers", in.TrustProxyHeaders != old.TrustProxyHeaders)
	in.TrustProxyHeaders = old.TrustProxyHeaders
	note("data_dir", in.DataDir != old.DataDir)
	in.DataDir = old.DataDir
	note("singbox", in.SingBox != old.SingBox)
	in.SingBox = old.SingBox
	note("backup.dir", in.Backup.Dir != old.Backup.Dir)
	in.Backup.Dir = old.Backup.Dir
	if in.GatewayAddr != old.GatewayAddr && !usableTunAddress(in.GatewayAddr, old.GatewayAddr) {
		note("gateway_address", true) // free on the other router, inside a network of this one
		in.GatewayAddr = old.GatewayAddr
	}
	note("demo", in.Demo != old.Demo)
	in.Demo = old.Demo
	// Not in an import at all (keepSavedBlocks), and said when the file has one and this router none: a
	// new router's owner took the bot and the panel's HTTPS for restored with the rest.
	note("telegram", in.Telegram.Token != "" && old.Telegram.Token == "")
	note("panel_tls", in.PanelTLS != nil && old.PanelTLS == nil)
	// Whose builds this router installs as itself, as root: a file from someone else, with automatic
	// updates on, replaced WayHop with their program the same night, without an Apply.
	note("updater.self_repo", in.Updater.SelfRepo != old.Updater.SelfRepo)
	in.Updater.SelfRepo = old.Updater.SelfRepo
	// A core override that names files for the core to write, or a program for it to start (as root), stays out of an import. Typed in
	// Settings it is the operator's own; the rest of an imported override is shown by Review.
	if in.CoreOverride != old.CoreOverride && len(generator.OverrideWrites(in.CoreOverride)) > 0 {
		note("core_override", true)
		in.CoreOverride = old.CoreOverride
	}
	return kept
}

// handleConfigReset restores default settings while PRESERVING the fields that
// keep the operator reachable: the bind (Listen + Ports.UI) and Host allow-list, and the routing mode.
// Without that carve-out a reset could move the UI port or strand the user with
// no way back into the panel. Most changes need a restart.
func (s *Server) handleConfigReset(w http.ResponseWriter, r *http.Request) {
	old := s.config()
	def := config.DefaultAt(old.Path())
	def.Listen = old.Listen
	def.Ports.UI = old.Ports.UI
	def.AllowedHosts = old.AllowedHosts
	def.AllowAnyHost = old.AllowAnyHost
	// Kept like the Host allow-list: a reset made through KeenDNS would otherwise lock out the page
	// that asked for it.
	def.TrustProxyHeaders = old.TrustProxyHeaders
	// The routing mode and the gateway stay: their default is "local proxy only" on OpenWrt, so a reset
	// made to fix something else left every device at home without its lists and tunnels at the next
	// Apply. A mode only a hand-edited file could hold is not kept: the reset must give a valid config.
	def.Gateway = old.Gateway
	if probe := (config.Config{RoutingMode: old.RoutingMode}); probe.RoutingModeKnown() {
		def.RoutingMode = old.RoutingMode
	}
	// So does the firewall zone the router's own tunnels are in: without it the next Apply hands them to
	// sing-box, which such a router may not have.
	if probe := (config.Config{NativeFirewallZone: old.NativeFirewallZone}); probe.NativeFirewallZoneValid() {
		def.NativeFirewallZone = old.NativeFirewallZone
	}
	def.Subscription = old.Subscription // moot (Subscription not copied) but explicit
	// A process started with -demo stays a demo: the reset turned demo off in memory, /api/config
	// then offered a Restart the demo cannot do (503). config.json keeps its own value either way.
	if old.DemoFromFlag() {
		def.Demo = true
	}
	// Preserve the Clash-API secret: it authenticates the daemon's own Clash client to the
	// live (still-running, old-secret) sing-box, so regenerating it on reset would break the
	// Dashboard/health views until the next Apply+restart. It's an internal secret (not a
	// panel-access vector), so preserving it is invisible to the user and avoids that outage.
	def.Clash.Secret = old.Clash.Secret
	// The Telegram bridge is not reset (applyConfigFields never copies it), so the defaults are
	// validated with the saved bridge in place. Without it, a reset from Mixed 7891 with the bridge
	// on 7890 saved Mixed 7890 beside the bridge on 7890, and from then on every unchanged Settings
	// save was refused for a port clash the operator never made in Settings.
	//
	// Where a default port lands on the bridge's, the bridge is turned off rather than the reset
	// refused. A reset is the way back from a broken configuration and must not hinge on an optional
	// LAN service (the same reason the AllowedHosts fallback below drops entries rather than fail);
	// the default ports are what the routing plane is built on, and of the two only the bridge can
	// yield without breaking an Apply. Off keeps its secret and port, so it is one save to turn it
	// back on elsewhere, and the reset's answer says it happened.
	def.TelegramBridge = old.TelegramBridge
	if def.TelegramBridge.Validate() != nil {
		// Only a hand-edited config.json holds a bridge its own endpoint would refuse. The daemon does
		// not run it and the reset does not write the block, so it is no reason to refuse the reset;
		// the port decision below is made on the live block either way.
		def.TelegramBridge = config.TelegramBridge{}
	} else if def.TelegramBridgePortConflict() != nil {
		def.TelegramBridge.Enabled = false
	}
	if err := reconcileListen(def); err != nil {
		def.Listen = fmt.Sprintf(":%d", def.Ports.UI) // old listen was malformed; fall back to default host + preserved port
	}
	// Reset is a recovery action, so it must always produce a VALID config. The only
	// other preserved user-data that could be invalid is AllowedHosts (e.g. a blank entry
	// from a hand-edited config.json); if it makes the reset config invalid, drop it
	// rather than refuse to reset. A final Validate guards against any other surprise.
	if err := def.Validate(); err != nil {
		def.AllowedHosts = nil
		if err := def.Validate(); err != nil {
			writeErr(w, http.StatusInternalServerError, "reset produced an invalid config: "+err.Error())
			return
		}
	}
	bridgeOff := false
	err := s.persistConfigThen(def, func(live *config.Config) {
		// Decided on the live block, under the lock: a bridge save may have landed since old was read.
		if live.TelegramBridgePortConflict() != nil {
			live.TelegramBridge.Enabled = false
			bridgeOff = true
		}
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "save failed: "+err.Error())
		return
	}
	resp := map[string]any{"saved": true, "restart_needed": restartNeeded(old, *def)}
	if bridgeOff {
		log.Printf("wayhop: reset to defaults turned the Telegram bridge off: its port %d is one of the default ports now", old.TelegramBridge.EffectivePort())
		resp["telegram_bridge_disabled"] = true
		s.syncTelegramBridge() // a bridge save takes effect at once; so does this one
	}
	writeJSON(w, http.StatusOK, resp)
}
