package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"wayhop/internal/awg"
	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/updater"
	"wayhop/internal/version"
)

// The handlers of a build from a distribution's own feed (version.Channel): what they refuse, and
// what they tell the operator to run instead.
func TestAFeedBuildSendsTheOperatorToThePackageManager(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	s := updaterinstall_serverWithUpdater(t, "arm64")
	s.updater.FeedOnly = true

	w := updaterinstall_postWithID(s.handleUpdaterInstall, "sing-box", `{"version":"v1.12.17"}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "package manager") {
		t.Errorf("install: %d %s", w.Code, w.Body)
	}
	if s.updErr("sing-box") != "" {
		t.Error("the refusal was kept as a failed install")
	}
	r := httptest.NewRequest(http.MethodGet, "/api/updater/sing-box/versions", nil)
	r.SetPathValue("id", "sing-box")
	w = httptest.NewRecorder()
	if s.handleUpdaterVersions(w, r); w.Code != http.StatusConflict {
		t.Errorf("versions: %d %s", w.Code, w.Body)
	}
	if code, out := s.selfInstall(context.Background(), ""); code != http.StatusConflict || !strings.Contains(out["error"].(string), "apk update && apk upgrade wayhop") {
		t.Errorf("self-update: %d %v", code, out)
	}
	if code, _ := s.selfAutoRefusal(context.Background()); code != http.StatusConflict {
		t.Errorf("automatic self-update: %d", code)
	}
	st := s.selfStatus(context.Background())
	if st["feed_only"] != true || st["no_channel"] != true || st["error"] != nil {
		t.Errorf("self status: %v", st)
	}
	var list struct {
		Engines []struct {
			ID       string `json:"id"`
			FeedOnly bool   `json:"feed_only"`
		} `json:"engines"`
	}
	if err := json.Unmarshal(updaterinstall_get(s.handleUpdaterEngines).Body.Bytes(), &list); err != nil || len(list.Engines) == 0 {
		t.Fatalf("engines: %v", err)
	}
	for _, e := range list.Engines {
		if !e.FeedOnly {
			t.Errorf("%s: the row is not told that no release of it is offered", e.ID)
		}
	}
	if modes := s.awgFeedModes(); len(modes) != 0 {
		t.Errorf("WayHop's AmneziaWG installer is offered: %v", modes)
	}
	w = httptest.NewRecorder()
	s.handleAWGPlan(w, httptest.NewRequest(http.MethodGet, "/api/updater/awg/fit", nil))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "kmod-amneziawg") {
		t.Errorf("AmneziaWG plan: %d %s", w.Code, w.Body)
	}
}

// The daily check of a program put there by hand has nothing to compare it with: it says nothing,
// rather than report a failed check every day.
func TestAFeedBuildsDailyCheckIsQuiet(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	s := updaterinstall_serverWithUpdater(t, "arm64")
	s.updater.FeedOnly, s.updater.BinDir = true, bin
	if err := os.WriteFile(filepath.Join(bin, "sing-box"), []byte("#!/bin/sh\necho sing-box version 1.12.17\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := s.compCheck(context.Background(), "sing-box")
	if err != nil || st.Available || st.Latest != "" || st.Current != "1.12.17" {
		t.Fatalf("check = %+v, %v", st, err)
	}
	if st, err := s.compCheck(context.Background(), compSelfID); err != nil || st.Available {
		t.Fatalf("WayHop's own check = %+v, %v", st, err)
	}
}

// The channel the feed's recipe stamps is what makes a Server a feed build.
func TestTheChannelMakesAFeedBuild(t *testing.T) {
	was := version.Channel
	t.Cleanup(func() { version.Channel = was })
	for _, channel := range []string{"", "openwrt"} {
		version.Channel = channel
		b, _ := sharehandlers_server(t)
		s := New(b.cfg, nil, nil, nil, b.store, nil, nil, nil)
		if s.feedOnly() != (channel != "") {
			t.Errorf("channel %q: feed only = %v", channel, s.feedOnly())
		}
	}
}

// WayHop's own AmneziaWG installer adds WayHop's feed and key to the router: not in a feed build, on
// the very router where another build offers it.
func TestAFeedBuildDoesNotOfferTheAWGInstaller(t *testing.T) {
	s := awgComponentServer(platform.OpenWrt, platform.CapabilitySet{}, awg.Probe{TUN: true}, false)
	s.updater = updater.New(t.TempDir(), "arm64", nil)
	if got := s.awgComponent(context.Background(), model.Profile{}).FeedModes; len(got) == 0 {
		t.Fatal("the project's own build offers no path here, so this test proves nothing")
	}
	s.updater.FeedOnly = true
	if got := s.awgComponent(context.Background(), model.Profile{}).FeedModes; len(got) != 0 {
		t.Errorf("offered: %v", got)
	}
}

// An update found by the build that was here before the feed's is held, never installed.
func TestAFeedBuildInstallsNoUpdateByItself(t *testing.T) {
	h := newCompHarness(t)
	h.s.updater = updater.New(t.TempDir(), "arm64", nil)
	h.s.updater.FeedOnly = true
	c := *h.s.cfg
	c.Updater.AutoUpdate = true
	h.s.cfg = &c
	self := 0
	h.s.compAuto.self = func(context.Context, string) (bool, string) { self++; return false, "" }
	h.s.compAuto.check = func(context.Context, string) (compState, error) {
		return compState{Current: "v2.5.8", Latest: "v2.5.9", Available: true}, nil
	}
	h.s.compStep(context.Background())
	if h.installs != 0 || self != 0 {
		t.Fatalf("installed: %d components, WayHop %d times", h.installs, self)
	}
	for _, id := range []string{tgBridgeEngineID, compSelfID} {
		if st := h.s.compGet(id); st.Outcome != compHeld || st.Reason != compHoldManaged {
			t.Errorf("%s: %+v", id, st)
		}
	}
}

// What the panel looks up for a server the operator sets up over SSH stays possible: nothing of it
// lands on the router. Each lookup in those files has to say that it is one.
func TestAFeedBuildStillLooksUpAServersPrograms(t *testing.T) {
	calls := regexp.MustCompile(`s\.updater\.(?:Latest|ReleaseDirect|List)\(([^)]*\)?)`)
	for _, f := range []string{"sbpin.go", "initserver.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := calls.FindAllStringSubmatch(string(b), -1)
		if len(found) == 0 {
			t.Errorf("%s: no lookup found", f)
		}
		for _, m := range found {
			if !strings.HasPrefix(m[1], "updater.ForServer(ctx)") {
				t.Errorf("%s: %s is refused in a feed build", f, m[0])
			}
		}
	}
}

// `wayhop routing-off` ends with the sweep on OpenWrt, and only there.
func TestUninstallRoutingSweepsOnOpenWrt(t *testing.T) {
	was := sweepRouter
	t.Cleanup(func() { sweepRouter = was })
	for _, p := range []platform.Platform{platform.OpenWrt, platform.Unknown} {
		swept := 0
		sweepRouter = func(context.Context, ...string) error { swept++; return nil }
		s, _, _ := routingtest_server(t)
		s.platformOf = func() platform.Platform { return p }
		if err := s.UninstallRouting(context.Background(), s.applyStateDir+"/config.json"); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if (swept == 1) != (p == platform.OpenWrt) {
			t.Errorf("%s: swept %d times", p, swept)
		}
	}
}

// uninstallsweep.sh on a router's files: everything of WayHop goes, and nothing else does.
func TestUninstallSweepRemovesOnlyWayHopsLeftovers(t *testing.T) {
	root, bin := t.TempDir(), t.TempDir()
	log := filepath.Join(bin, "log")
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	gone := []string{"etc/rc.d/S18wayhop-guard", "etc/init.d/wayhop-guard", "etc/wayhop/ks-guard.nft", "etc/wayhop/ks-learned.nft",
		"tmp/hosts/wayhop-panel", "etc/dnsmasq.d/wayhop-fastpath.conf", "tmp/dnsmasq.d/wayhop-fastpath.conf",
		"tmp/dnsmasq.cfg01411c.d/wayhop-fastpath.conf", "mnt/dns/wayhop-fastpath.conf", "var/run/dnsmasq/nftset.wayhop-fastpath"}
	for _, p := range gone {
		write(filepath.Join(root, p), "x", 0o644)
	}
	kept := []string{"etc/wayhop/config.json", "etc/wayhop/profile.json", "tmp/hosts/dhcp.cfg01411c", "tmp/dnsmasq.cfg01411c.d/other.conf", "etc/init.d/firewall"}
	for _, p := range kept {
		write(filepath.Join(root, p), "x", 0o644)
	}
	redirect := "etc/nftables.d/0-sing-box-auto-redirect.nft"
	write(filepath.Join(root, redirect), `iifname "whtun0" accept`, 0o644)
	write(filepath.Join(root, "etc/init.d/dnsmasq"), "#!/bin/sh\necho dnsmasq $1 >>"+log+"\n", 0o755)
	write(filepath.Join(bin, "uci"), "#!/bin/sh\necho \"dhcp.lan.confdir='/mnt/dns'\"\n", 0o755)
	write(filepath.Join(bin, "pidof"), "#!/bin/sh\n[ -e "+bin+"/core-runs ]\n", 0o755)
	write(filepath.Join(bin, "nft"), `#!/bin/sh
case "$1" in
-a) printf 'table inet fw4 {\n\tchain input { # handle 1\n\t\ttcp dport 1 accept comment "!wayhop: TCP" # handle 41\n\t\ttcp dport 2 accept comment "!fw4: x" # handle 42\n\t}\n}\n' ;;
-f) sed 's/^/nft: /' >>`+log+` ;;
*) echo "nft $*" >>`+log+` ;;
esac
`, 0o755)
	run := func() string {
		t.Helper()
		_ = os.Remove(log)
		if err := sweepOpenWrt(context.Background(), "WAYHOP_ROOT="+root, "PATH="+bin+":/usr/sbin:/usr/bin:/sbin:/bin"); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(log)
		return string(b)
	}
	// The core still runs: its own table and rules are not touched under it.
	write(filepath.Join(bin, "core-runs"), "", 0o644)
	if out := run(); strings.Contains(out, "inet sing-box") {
		t.Fatalf("the running core's table was deleted:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(root, redirect)); err != nil {
		t.Fatal("the running core's firewall rules were removed")
	}
	_ = os.Remove(filepath.Join(bin, "core-runs"))
	for _, p := range gone {
		if _, err := os.Stat(filepath.Join(root, p)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", p)
		}
		write(filepath.Join(root, p), "x", 0o644)
	}
	out := run()
	for _, want := range []string{"nft delete table inet wayhop_dns", "nft delete table inet wayhop_pbr", "nft delete table inet wayhop_ks",
		"nft delete table inet wayhop_fw", "nft: delete rule inet fw4 input handle 41", "nft delete table inet sing-box", "dnsmasq restart"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "handle 42") {
		t.Errorf("a rule of the router's own was deleted:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(root, redirect)); !os.IsNotExist(err) {
		t.Error("sing-box's rules for the TUN are still there")
	}
	for _, p := range kept {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("%s was removed", p)
		}
	}
	// Nothing left: a second run changes nothing and leaves dnsmasq alone.
	if out := run(); strings.Contains(out, "dnsmasq") {
		t.Errorf("dnsmasq restarted for nothing:\n%s", out)
	}
}

// The project's own package removes the same things by name (packaging/feed/prerm.apk), for a binary
// that may be older than the sweep. A name added to one belongs in the other.
func TestUninstallSweepNamesWhatThePackageScriptNames(t *testing.T) {
	b, err := os.ReadFile("../../packaging/feed/prerm.apk")
	if err != nil {
		t.Fatal(err)
	}
	names := regexp.MustCompile(`wayhop_[a-z]+|S18wayhop-guard|ks-[a-z]+\.nft|wayhop-(?:panel|guard|fastpath)[a-z.]*|0-sing-box-auto-redirect\.nft|!wayhop: `)
	seen := 0
	for _, n := range names.FindAllString(string(b), -1) {
		seen++
		if !strings.Contains(uninstallSweep, n) {
			t.Errorf("%q is removed by the package script and not by routing-off", n)
		}
	}
	if seen < 10 {
		t.Fatalf("only %d names found in the package script", seen)
	}
}
