package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/platform"
)

// cfgFileServer builds a *Server whose config is backed by a fresh file (so
// Save() works) seeded with defaults.
func cfgFileServer(t *testing.T) *Server {
	t.Helper()
	cfg, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{cfg: cfg}
	cfgCapableHost(s)
	return s
}

// cfgCapableHost states the host these tests mean: a router that can run the modes they configure.
// Without it the mode gate answers 503 on the developer box — correctly, since a Windows host cannot
// report whether it has kernel PBR, and a config test would then be measuring that instead of the
// config writer. Only the four routing-mode ids are seeded; every other capability stays absent, and
// an absent id is an absence of measurement, not a verdict.
func cfgCapableHost(s *Server) {
	items := map[string]platform.Capability{}
	for _, id := range []string{platform.CapRoutingModeTun, platform.CapRoutingModeMixed,
		platform.CapRoutingModeHybrid, platform.CapRoutingModeFast} {
		items[id] = platform.Capability{ID: id, State: platform.CapSupported}
	}
	s.caps.mu.Lock()
	s.caps.set = platform.CapabilitySet{Items: items, ProbedAt: time.Now()}
	s.caps.mu.Unlock()
}

func getRec(t *testing.T, h http.HandlerFunc, url string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, url, nil)
	w := httptest.NewRecorder()
	h(w, req)
	return w
}

// TestApplyConfigFields_CopiesEveryExportedField is the guard against the
// silently-dropped-field class (gateway, then offload, then IgnoredDrift): every exported config
// field must be copied by applyConfigFields except the three written by their own endpoints —
// Subscription, MoreSubscriptions, Features and IgnoredDrift — each of which is asserted here to stay UNcopied.
func TestApplyConfigFields_CopiesEveryExportedField(t *testing.T) {
	in := &config.Config{
		Listen: ":9999", DataDir: "/x", Demo: true, Gateway: true,
		GatewayMTU: 1280, GatewayAddr: "172.31.3.1/30", RoutingMode: "fast",
		Offload: "sw", OffloadDevices: []string{"wan", "br-lan"}, KillSwitchBackstopMax: 1234, KillSwitchBootHoldLift: 900,
		ExperimentalHandoff: true, FastDNSEnforce: new(bool), NativeResolver: new(bool),
		Throughput: config.Throughput{Scheduled: true, ScheduleHours: 8, MaxBytes: 50_000_000, MaxDurationSec: 30,
			MonthlyBudgetMB: 4096, WANIdleKbps: 2048, Sources: []string{"https://example.com/file"}, CustomURL: "https://example.net/file", TelegramChannel: "https://t.me/s/example"},
		// RuleSetDetour IS copied by applyConfigFields; unset here, its coverage would be the same
		// nil-equals-nil the zero-value guard below rejects. Copied-and-untested is a weaker
		// failure than uncopied, and equally invisible.
		RuleSetDetour: "wg0", BlockQUIC: true, CoreRestart: "04:30", NativeFirewallZone: "vpn",
		CoreOverride:      `{"log":{"level":"info"}}`,
		Ports:             config.Ports{UI: 1, Clash: 2, DNS: 3, Mixed: 4},
		Clash:             config.Clash{Controller: "127.0.0.1:9090", Secret: "s"},
		SingBox:           config.SingBox{Bin: "/b", Config: "/c"},
		Updater:           config.Updater{Arch: "arm64", Mirrors: []string{"m"}, SelfRepo: "o/r", AutoUpdate: true},
		FailSafe:          config.FailSafe{Target: "8.8.8.8", AutoReboot: true},
		Watchdog:          config.Watchdog{NotifyURL: "https://x"},
		Auth:              config.Auth{Username: "operator", PasswordHash: "hash"},
		Subscription:      config.Subscription{URL: "https://provider.example/sub", RefreshHours: 6},
		MoreSubscriptions: []config.Subscription{{ID: "sub-two", URL: "https://other.example/sub"}},
		AllowedHosts:      []string{"router.lan"},
		AllowAnyHost:      true,
		TrustProxyHeaders: true,
		Features:          map[string]config.FeatureConfig{"iptv": {Enabled: true}},
		Backup:            config.Backup{AutoHours: 6, KeepN: 5, Dir: "/bk"},
		Flash:             config.Flash{RuntimeDir: "/tmp/x", RAMBudgetMB: 2, MinFreeMB: 16, CacheFlushHours: 12},
		PanelTLS:          &config.PanelTLS{Listen: ":8443", Cert: "/etc/wayhop/tls/fullchain.pem", Key: "/etc/wayhop/tls/key.pem"},
		PanelTLSKept:      true,
		IgnoredDrift:      []string{"ep1"},
		Telegram:          config.Telegram{Enabled: true, Token: "123456:abcdefghijklmnopqrstuvwxyz"},
		TelegramBridge:    config.TelegramBridge{Enabled: true, Port: 2443, Secret: "0123456789abcdef0123456789abcdef"},
		DNSAutoFastest:    &config.DNSAutoFastest{Enabled: true, LastTo: "Google"},
		RouteHints:        &config.RouteHints{Off: true, Ignore: []string{"example.com"}},
		Warp:              &config.WarpAccount{ID: "dev", Token: "tok", PrivateKey: "key", Created: 1},
	}
	dst := &config.Config{}

	vIn := reflect.ValueOf(*in)
	tp := vIn.Type()

	// Every exported field must be NON-ZERO in the fixture, checked BEFORE the copy runs.
	//
	// Without this the test's reflection is decoration. It walks every exported field, so the name
	// "CopiesEveryExportedField" reads as a structural guarantee, and the production comment leans
	// on it in those words; but the input is a hand-written literal, so a field missing from it would
	// be zero on both sides and DeepEqual would pass, even for a field applyConfigFields drops (a
	// drift dismissal that answers 200 and is never stored). A guard on the fixture makes the field
	// walk mean what its name says: an unset field cannot pass by being equally empty on both sides,
	// so the NEXT field added to config.Config fails here loudly whether or not somebody remembered
	// this file.
	for i := 0; i < tp.NumField(); i++ {
		f := tp.Field(i)
		if !f.IsExported() {
			continue
		}
		if vIn.Field(i).IsZero() {
			t.Fatalf("the fixture leaves %s at its zero value, so this test cannot tell a copied field "+
				"from an uncopied one — set it to something non-zero", f.Name)
		}
	}

	applyConfigFields(dst, in)
	vDst := reflect.ValueOf(*dst)
	for i := 0; i < tp.NumField(); i++ {
		f := tp.Field(i)
		if !f.IsExported() {
			continue
		}
		gotIn := vIn.Field(i).Interface()
		gotDst := vDst.Field(i).Interface()
		if f.Name == "MoreSubscriptions" {
			if gotDst != nil && !reflect.ValueOf(gotDst).IsNil() {
				t.Errorf("MoreSubscriptions must NOT be copied (the subscription endpoints write it), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "Subscription" {
			if !reflect.DeepEqual(gotDst, config.Subscription{}) {
				t.Errorf("Subscription must NOT be copied (dedicated import settings endpoint), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "Telegram" {
			// The bot's block is written by /api/telegram/* and by pairing. The Settings page holds a
			// masked token, so a bulk copy would store the mask as the token and drop paired chats.
			if !reflect.DeepEqual(gotDst, config.Telegram{}) {
				t.Errorf("Telegram must NOT be copied (its own endpoints), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "TelegramBridge" {
			// Written by PUT /api/telegram-bridge. The Settings page holds the masked secret, so a
			// bulk copy would store the mask as the secret and break every client's link.
			if !reflect.DeepEqual(gotDst, config.TelegramBridge{}) {
				t.Errorf("TelegramBridge must NOT be copied (its own endpoint), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "DNSAutoFastest" {
			// Written by PUT /api/dns/fast/auto and by the switch it stages (dnsauto.go); a Settings
			// save sending back an older copy must not undo either.
			if dst.DNSAutoFastest != nil {
				t.Errorf("DNSAutoFastest must NOT be copied (its own endpoint), got %+v", dst.DNSAutoFastest)
			}
			continue
		}
		if f.Name == "RouteHints" {
			// Written by /api/routehints/ignore (routehints.go); a Settings save sending back an older
			// copy must not bring a set-aside site back.
			if dst.RouteHints != nil {
				t.Errorf("RouteHints must NOT be copied (its own endpoint), got %+v", dst.RouteHints)
			}
			continue
		}
		if f.Name == "Warp" {
			// Written by /api/warp (warp.go); a Settings save or a restored backup carries the masked
			// token and key, which must never replace the registration.
			if dst.Warp != nil {
				t.Errorf("Warp must NOT be copied (its own endpoint), got %+v", dst.Warp)
			}
			continue
		}
		if f.Name == "Auth" {
			if !reflect.DeepEqual(gotDst, config.Auth{}) {
				t.Errorf("Auth must NOT be copied (credential endpoint only), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "Features" {
			// Features must NOT be copied by the bulk PUT — toggled via /api/features/{id}.
			if dst.Features != nil {
				t.Errorf("Features must NOT be copied (per-plugin toggles via /api/features), got %+v", dst.Features)
			}
			continue
		}
		if f.Name == "Flash" {
			// Hand-edited in config.json and read at start; the Settings page never sends it, so a
			// copy would reset it to the defaults on every unrelated save.
			if !reflect.DeepEqual(gotDst, config.Flash{}) {
				t.Errorf("Flash must NOT be copied (not a Settings field), got %+v", gotDst)
			}
			continue
		}
		if f.Name == "PanelTLS" {
			// Hand-edited in config.json and read at start, like Flash: a Settings save that copied the
			// page's (absent) value would switch the panel's HTTPS off.
			if dst.PanelTLS != nil {
				t.Errorf("PanelTLS must NOT be copied (not a Settings field), got %+v", dst.PanelTLS)
			}
			continue
		}
		if f.Name == "PanelTLSKept" {
			continue // Save writes it from PanelTLS (config/paneltlskeep.go); nothing sets it
		}
		if f.Name == "IgnoredDrift" {
			// Dismissed drift warnings are written by setIgnoredDrift, never by the bulk Settings
			// PUT — which does not send the field at all, so copying it here would wipe every
			// dismissal on the next unrelated save.
			if dst.IgnoredDrift != nil {
				t.Errorf("IgnoredDrift must NOT be copied (written via setIgnoredDrift), got %+v", dst.IgnoredDrift)
			}
			continue
		}
		if !reflect.DeepEqual(gotIn, gotDst) {
			t.Errorf("applyConfigFields did not copy field %s: in=%v dst=%v", f.Name, gotIn, gotDst)
		}
	}
}

func TestRestartNeeded(t *testing.T) {
	base := *config.Default()
	cases := []struct {
		name string
		mut  func(*config.Config)
		want bool
	}{
		{"no change", func(*config.Config) {}, false},
		{"listen", func(c *config.Config) { c.Listen = ":9000" }, true},
		{"ui port", func(c *config.Config) { c.Ports.UI = 9001 }, true},
		{"singbox bin", func(c *config.Config) { c.SingBox.Bin = "/x" }, true},
		{"clash secret", func(c *config.Config) { c.Clash.Secret = "x" }, true},
		{"demo", func(c *config.Config) { c.Demo = !c.Demo }, true},
		{"failsafe target (hot)", func(c *config.Config) { c.FailSafe.Target = "9.9.9.9" }, false},
		{"watchdog url (hot)", func(c *config.Config) { c.Watchdog.NotifyURL = "https://x" }, false},
		{"routing mode (apply)", func(c *config.Config) { c.RoutingMode = "fast" }, false},
		{"allowed hosts (hot)", func(c *config.Config) { c.AllowedHosts = []string{"x"} }, false},
		{"updater mirrors (hot)", func(c *config.Config) { c.Updater.Mirrors = []string{"x"} }, false},
	}
	for _, tc := range cases {
		nw := base
		tc.mut(&nw)
		if got := restartNeeded(base, nw); got != tc.want {
			t.Errorf("%s: restartNeeded=%v want %v", tc.name, got, tc.want)
		}
	}
}

// TestPutConfig_PersistsOffload covers the confirmed bug: the old handler dropped
// Offload/OffloadDevices, so fast-mode flow-offload was unsettable via the API.
func TestPutConfig_PersistsOffload(t *testing.T) {
	s := cfgFileServer(t)
	cfg := s.config()
	cfg.RoutingMode = "fast"
	cfg.Offload = "sw"
	cfg.OffloadDevices = []string{"wan", "br-lan"}
	body, _ := json.Marshal(cfg)
	if w := putConfig(t, s, string(body)); w.Code != http.StatusOK {
		t.Fatalf("PUT = %d: %s", w.Code, w.Body.String())
	}
	got := s.config()
	if got.Offload != "sw" || len(got.OffloadDevices) != 2 {
		t.Fatalf("offload not persisted: offload=%q devices=%v", got.Offload, got.OffloadDevices)
	}
}

// TestPutConfig_AccurateRestartNeeded: a hot-only change reports restart_needed
// false; a restart-affecting change reports true.
func TestPutConfig_AccurateRestartNeeded(t *testing.T) {
	s := cfgFileServer(t)

	hot := s.config()
	hot.FailSafe.Target = "9.9.9.9" // hot field only
	body, _ := json.Marshal(hot)
	w := putConfig(t, s, string(body))
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != http.StatusOK || resp["restart_needed"] != false {
		t.Fatalf("hot-only change should not need restart: code=%d resp=%v", w.Code, resp)
	}

	warm := s.config()
	warm.Ports.DNS = 5354 // restart-affecting
	body, _ = json.Marshal(warm)
	w = putConfig(t, s, string(body))
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if w.Code != http.StatusOK || resp["restart_needed"] != true {
		t.Fatalf("port change should need restart: code=%d resp=%v", w.Code, resp)
	}
}

func TestConfigExport_RedactsByDefault(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.Clash.Secret = "supersecret"
	s.cfg.Watchdog.NotifyURL = "https://hook.test/abc"
	s.cfg.Auth = config.Auth{Username: "operator", PasswordHash: "argon2-record", Tokens: []config.APIToken{{ID: "t", Name: "n", Scope: "read", Hash: "token-hash"}}}

	w := getRec(t, s.handleConfigExport, "/api/config/export")
	if w.Code != http.StatusOK {
		t.Fatalf("export = %d", w.Code)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Errorf("missing attachment disposition: %q", cd)
	}
	var red config.Config
	if err := json.Unmarshal(w.Body.Bytes(), &red); err != nil {
		t.Fatal(err)
	}
	if red.Clash.Secret != config.RedactedMark || red.Watchdog.NotifyURL != config.RedactedMark || red.Auth.PasswordHash != config.RedactedMark {
		t.Fatalf("export leaked a secret: %+v", red)
	}

	w = getRec(t, s.handleConfigExport, "/api/config/export?secrets=1")
	var full config.Config
	if err := json.Unmarshal(w.Body.Bytes(), &full); err != nil {
		t.Fatal(err)
	}
	if full.Clash.Secret != "supersecret" {
		t.Fatalf("secrets=1 should include real secrets: %+v", full)
	}
	if full.Auth.Username != "operator" || full.Auth.PasswordHash != config.RedactedMark || strings.Contains(w.Body.String(), "token-hash") {
		t.Fatalf("secrets=1 carries the account's hashes, which no import takes: %+v", full.Auth)
	}
}

func TestConfigImport_UnredactsAndValidates(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.Clash.Secret = "keepme"

	// A redacted backup that changes routing_mode but leaves the secret masked.
	imp := s.config()
	imp.RoutingMode = "fast"
	imp.Clash.Secret = config.RedactedMark
	body, _ := json.Marshal(imp)
	if w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body)); w.Code != http.StatusOK {
		t.Fatalf("import = %d: %s", w.Code, w.Body.String())
	}
	got := s.config()
	if got.RoutingMode != "fast" {
		t.Errorf("import did not apply routing_mode: %q", got.RoutingMode)
	}
	if got.Clash.Secret != "keepme" {
		t.Errorf("redacted import wiped the secret: %q", got.Clash.Secret)
	}

	// An invalid backup is rejected (fail-closed).
	bad := `{"listen":":8088","ports":{"ui":8088,"clash":70000,"dns":5353,"mixed":7890}}`
	if w := opshandlers_post(s.handleConfigImport, "/api/config/import", bad); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid import should be 400, got %d", w.Code)
	}
}

func TestConfigReset_PreservesReachability(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.Listen = "192.168.50.1:8090"
	s.cfg.Ports = config.Ports{UI: 8090, Clash: 9099, DNS: 5399, Mixed: 7899}
	s.cfg.AllowedHosts = []string{"router.lan"}
	s.cfg.RoutingMode, s.cfg.NativeFirewallZone = "fast", "vpn"

	if w := opshandlers_post(s.handleConfigReset, "/api/config/reset", ""); w.Code != http.StatusOK {
		t.Fatalf("reset = %d: %s", w.Code, w.Body.String())
	}
	got := s.config()
	// Preserved reachability.
	if got.Listen != "192.168.50.1:8090" || got.Ports.UI != 8090 {
		t.Errorf("reset moved the bind: listen=%q ui=%d", got.Listen, got.Ports.UI)
	}
	if len(got.AllowedHosts) != 1 || got.AllowedHosts[0] != "router.lan" {
		t.Errorf("reset dropped allowed_hosts: %v", got.AllowedHosts)
	}
	// Reset to defaults (the point of reset).
	if got.Ports.Clash != 9090 || got.Ports.DNS != 5353 {
		t.Errorf("non-UI ports not reset: %+v", got.Ports)
	}
	if got.RoutingMode != "fast" {
		t.Errorf("reset changed the routing mode: %q", got.RoutingMode)
	}
	if got.NativeFirewallZone != "vpn" {
		t.Errorf("reset dropped the firewall zone the router's tunnels are in: %q", got.NativeFirewallZone)
	}
}

// TestConfigReset_DropsInvalidPreservedAllowList: reset is a recovery action, so a
// pre-existing invalid AllowedHosts (e.g. a blank entry hand-edited into config.json)
// must not block it — reset drops the bad list and still yields a valid config.
func TestConfigReset_DropsInvalidPreservedAllowList(t *testing.T) {
	s := cfgFileServer(t)
	s.cfg.AllowedHosts = []string{"  "} // blank → fails config.Validate
	if w := opshandlers_post(s.handleConfigReset, "/api/config/reset", ""); w.Code != http.StatusOK {
		t.Fatalf("reset must succeed despite a pre-existing invalid allow-list, got %d: %s", w.Code, w.Body.String())
	}
	got := s.config()
	if len(got.AllowedHosts) != 0 {
		t.Fatalf("reset should have dropped the invalid allow-list, got %v", got.AllowedHosts)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("reset produced an invalid config: %v", err)
	}
}

// unwritableCfgServer builds a *Server whose config is seeded with defaults but
// whose backing file CANNOT be written: after Load creates the config dir, it
// replaces that dir with a regular file of the same name, so the next Save() ->
// atomicfile.Write -> os.MkdirAll fails (ENOTDIR / "not a directory") on every
// platform. Used to exercise the failed-Save rollback path.
func unwritableCfgServer(t *testing.T) *Server {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "cfgdir")
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, []byte("not a dir"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Sanity: a Save must now fail, otherwise the test would be vacuous.
	if err := cfg.Save(); err == nil {
		t.Fatal("setup: Save unexpectedly succeeded; rollback test would be vacuous")
	}
	return &Server{cfg: cfg}
}

// TestPersistConfig_RollbackOnSaveFailure: when Save() fails, persistConfig must
// leave the live config byte-identical to before (no memory/disk divergence) and
// return the error. Covers the bug where applyConfigFields mutated s.cfg in place
// before a failed Save, so the daemon used new values while disk kept the old.
func TestPersistConfig_RollbackOnSaveFailure(t *testing.T) {
	s := unwritableCfgServer(t)
	before := s.config()
	beforeJSON, _ := json.Marshal(before)

	in := before // start from the live config so only the edits below differ
	in.RoutingMode = "fast"
	in.Offload = "sw"
	in.OffloadDevices = []string{"wan", "br-lan"}
	in.AllowedHosts = []string{"router.lan"}
	in.Updater.Mirrors = []string{"https://example.test/"}

	if err := s.persistConfig(&in); err == nil {
		t.Fatal("persistConfig should have returned the Save error")
	}

	after := s.config()
	afterJSON, _ := json.Marshal(after)
	if string(afterJSON) != string(beforeJSON) {
		t.Fatalf("live config diverged after a failed Save:\n before=%s\n  after=%s", beforeJSON, afterJSON)
	}
	// The restored snapshot must not alias the rejected request's backing arrays:
	// mutating in's slices afterward must not change the live config.
	if len(in.OffloadDevices) > 0 {
		in.OffloadDevices[0] = "MUTATED"
	}
	if len(in.AllowedHosts) > 0 {
		in.AllowedHosts[0] = "MUTATED"
	}
	if reAfter := s.config(); reflect.DeepEqual(reAfter, after) == false {
		t.Fatalf("restored config aliased the rejected request's slices: %+v", reAfter)
	}
}

// TestConfigImport_RollbackOnSaveFailure: the import handler shares persistConfig,
// so a failed Save must leave the live config unchanged and reply 500.
func TestConfigImport_RollbackOnSaveFailure(t *testing.T) {
	s := unwritableCfgServer(t)
	cfgCapableHost(s) // the subject here is the failed Save, not what this box can route
	before := s.config()
	beforeJSON, _ := json.Marshal(before)

	imp := before
	imp.RoutingMode = "fast"
	imp.AllowedHosts = []string{"router.lan"}
	body, _ := json.Marshal(imp)

	w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("failed Save should be 500, got %d: %s", w.Code, w.Body.String())
	}
	afterJSON, _ := json.Marshal(s.config())
	if string(afterJSON) != string(beforeJSON) {
		t.Fatalf("import diverged the live config after a failed Save:\n before=%s\n  after=%s", beforeJSON, afterJSON)
	}
}

// The hot-reload case for the Host allow-list lives in hostallow_test.go
// (TestHostAllowGuard_HotReload). The version that stood here asserted "an empty allow-list must
// allow any host" and "clearing the list restores access", which was the pre-WH-SEC-002 contract:
// both are now false by design, because an empty list means "the addresses this router actually
// has", not "everything". Recoverability is still covered, by TestHostAllowGuard_NoLockout.
