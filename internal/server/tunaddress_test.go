package server

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/generator"
)

func ifaceAddrs(t *testing.T, cidrs ...string) []net.Addr {
	t.Helper()
	var out []net.Addr
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
	}
	return out
}

// dockerNet is the whole /16 the capture interface's default lies in, as a Docker bridge holds it.
var dockerNet = strings.TrimSuffix(generator.DefaultTunAddr, "/30") + "/16"

// A router with a network of its own where the capture interface's default is lost what lies there, its WAN's
// gateway or its tunnel's server, as soon as the TUN came up.
func TestFreeTunAddress(t *testing.T) {
	docker := dockerNet
	for _, c := range []struct {
		name string
		have []string
		want string
	}{
		{"an ordinary router", []string{"127.0.0.1/8", "192.168.77.1/24", "203.0.113.5/24", "fd00::1/64"}, ""},
		{"the TUN itself, running", []string{"192.168.77.1/24", generator.DefaultTunAddr}, ""},
		{"a Docker network there", []string{"192.168.77.1/24", docker}, spareTunAddrs[0]},
		{"both, the TUN running", []string{generator.DefaultTunAddr, docker}, spareTunAddrs[0]},
		{"a wide network over the first spares", []string{docker, "10.44.0.1/8"}, spareTunAddrs[2]},
		{"nothing free", []string{docker, "10.44.0.1/8", "192.168.4.1/16", "172.16.0.1/12"}, ""},
	} {
		if got := freeTunAddress(ifaceAddrs(t, c.have...)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The address taken is a saved setting: the next look, a restart, and the network's going away leave it.
func TestSettleTunAddressSavesOneOnce(t *testing.T) {
	busy, quiet := ifaceAddrs(t, "192.168.77.1/24", dockerNet), ifaceAddrs(t, "192.168.77.1/24")
	onDisk := func(s *Server) string {
		t.Helper()
		c, err := config.Load(s.cfg.Path())
		if err != nil {
			t.Fatal(err)
		}
		return c.GatewayAddr
	}
	for _, mode := range []string{"tun", "hybrid"} {
		s := cfgFileServer(t)
		s.cfg.RoutingMode = mode
		s.settleTunAddressAmong(quiet)
		if got := s.config().GatewayAddr; got != "" {
			t.Errorf("%s: a free default was changed to %q", mode, got)
		}
		s.settleTunAddressAmong(busy)
		if got := s.config().GatewayAddr; got != spareTunAddrs[0] || onDisk(s) != got {
			t.Errorf("%s: %q in memory, %q on disk", mode, got, onDisk(s))
		}
		s.settleTunAddressAmong(ifaceAddrs(t, dockerNet, spareTunAddrs[0]))
		s.settleTunAddressAmong(quiet)
		if got := s.config().GatewayAddr; got != spareTunAddrs[0] {
			t.Errorf("%s: moved on to %q", mode, got)
		}
	}
	for name, set := range map[string]func(*config.Config){
		"fast mode has no TUN": func(c *config.Config) { c.RoutingMode = "fast" },
		"demo":                 func(c *config.Config) { c.RoutingMode, c.Demo = "tun", true },
	} {
		s := cfgFileServer(t)
		set(s.cfg)
		if s.settleTunAddressAmong(busy); s.config().GatewayAddr != "" {
			t.Errorf("%s: %q", name, s.config().GatewayAddr)
		}
	}
	s := cfgFileServer(t)
	s.cfg.RoutingMode, s.cfg.GatewayAddr = "tun", generator.DefaultTunAddr
	if s.settleTunAddressAmong(busy); s.config().GatewayAddr != generator.DefaultTunAddr {
		t.Errorf("an address its owner named was changed to %q", s.config().GatewayAddr)
	}

	// Not saved, not used: the plan and config.json must not part.
	s = cfgFileServer(t)
	s.cfg.RoutingMode = "tun"
	if err := os.Remove(s.cfg.Path()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(s.cfg.Path()+"/x", 0o700); err != nil {
		t.Fatal(err)
	}
	if s.settleTunAddressAmong(busy); s.config().GatewayAddr != "" {
		t.Errorf("used without being saved: %q", s.config().GatewayAddr)
	}
}

// sing-box takes the address after its own too. On any other it exited at start; inside the home network it
// took the router's own devices.
func TestUsableTunAddress(t *testing.T) {
	was := tunNeighbours
	defer func() { tunNeighbours = was }()
	tunNeighbours = func() ([]net.Addr, error) {
		return ifaceAddrs(t, "127.0.0.1/8", "192.168.77.1/24", "10.44.0.1/30", generator.DefaultTunAddr), nil
	}
	for addr, want := range map[string]bool{"": true, "10.77.0.1/30": true, "10.77.0.5/24": true, "10.44.0.1/29": true, generator.DefaultTunAddr: true,
		"10.77.0.1/32": false, "10.77.0.1/31": false, "10.77.0.0/30": false, "10.77.0.2/30": false, "10.77.0.3/30": false, "10.77.0.254/24": false, "10.0.0.1/7": false,
		"127.0.0.1/8": false, "203.0.113.1/30": false, "224.0.0.1/30": false, "0.0.0.0/0": false, "fd00::1/64": false, "::ffff:10.77.0.1/126": false,
		"192.168.77.9/29": false, "192.168.200.1/16": false, "10.77.0.1": false} {
		if got := usableTunAddress(addr, "10.44.0.1/30"); got != want {
			t.Errorf("%q: %v, want %v", addr, got, want)
		}
	}
}

func TestSettingsRefuseAnAddressTheCoreCannotStartOn(t *testing.T) {
	s := cfgFileServer(t)
	put := func(addr string) (int, string) {
		c := s.config()
		c.GatewayAddr = addr
		b, _ := json.Marshal(c)
		w := putConfig(t, s, string(b))
		return w.Code, w.Body.String()
	}
	if code, body := put("10.77.0.2/30"); code != http.StatusBadRequest || !strings.Contains(body, "gateway_address: 10.77.0.2/30") {
		t.Errorf("%d %s", code, body)
	}
	s.cfg.GatewayAddr = "10.77.0.2/30" // written by hand before: other settings can still be saved
	if code, body := put("10.77.0.2/30"); code != http.StatusOK {
		t.Errorf("stored: %d %s", code, body)
	}
	c := s.config()
	c.GatewayAddr = "10.77.0.0/30"
	b, _ := json.Marshal(c)
	w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(b))
	if w.Code != http.StatusOK || s.config().GatewayAddr != "10.77.0.2/30" || !strings.Contains(w.Body.String(), "\"gateway_address\"") {
		t.Errorf("import: %d %s, address %q", w.Code, w.Body, s.config().GatewayAddr)
	}
	c = s.config()
	c.FailSafe.Target = "-c5"
	b, _ = json.Marshal(c)
	if w := putConfig(t, s, string(b)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "failsafe target") {
		t.Errorf("an option of ping as its target: %d %s", w.Code, w.Body)
	}
}

// A pasted address of the update source was put into the API's path as it was; a connection that is not
// there stopped the core at its next start.
func TestSettingsReadARepositoryAndADownloadExit(t *testing.T) {
	s := cfgFileServer(t)
	s.store = bindTestServer(t, feedProfile(), "").store
	put := func(mut func(*config.Config)) int {
		c := s.config()
		mut(&c)
		b, _ := json.Marshal(c)
		return putConfig(t, s, string(b)).Code
	}
	for in, want := range map[string]string{"owner/name": "owner/name", " https://github.com/owner/my-name.git ": "owner/my-name", "github.com/owner/name/": "owner/name",
		"owner": "-", "../x": "-", "a b/c": "-", "owner/name/tree": "-", "https://lists.example/a/b": "-", "owner/..": "-"} {
		s.cfg.Updater.SelfRepo = "was/this"
		code := put(func(c *config.Config) { c.Updater.SelfRepo = in })
		if got := s.config().Updater.SelfRepo; want == "-" && (code != http.StatusBadRequest || got != "was/this") || want != "-" && (code != http.StatusOK || got != want) {
			t.Errorf("repository %q: %d, saved %q", in, code, got)
		}
	}
	id := s.store.Profile().Endpoints[0].ID
	for in, want := range map[string]int{id: 200, " " + id + " ": 200, "direct": 200, "gone": 400, "block": 400} {
		s.cfg.RuleSetDetour = "stored"
		if code := put(func(c *config.Config) { c.RuleSetDetour = in }); code != want || want == 200 && s.config().RuleSetDetour != strings.TrimSpace(in) {
			t.Errorf("download exit %q: %d, saved %q", in, code, s.config().RuleSetDetour)
		}
	}
	s.cfg.RuleSetDetour = "stored"
	if code := put(func(c *config.Config) { c.BlockQUIC = !c.BlockQUIC }); code != http.StatusOK {
		t.Errorf("one stored before stopped another save: %d", code)
	}
}
