package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/pm"
	"wayhop/internal/updater"
)

// dnsRouter is an OpenWrt router with one dnsmasq package or none. A package brings settings of its own over
// the user's, and leaves a copy beside them, as the managers do at their worst.
type dnsRouter struct {
	t              *testing.T
	pkg            string
	did            []string
	fail           string
	silent, plain  bool // dnsmasq-full does not answer; it has no nftset
	forwards       bool // whether names from outside resolve
	fullForwards   bool
	settings       string
	restartedWith  []string
	settingsServed string // what dnsmasq was last started with
	owner          int    // how often it was asked whose the program is
	onUpdate       func() // called while the downloads run
	onRemove       func() // called while the first package is being taken away
}

func (r *dnsRouter) Run(_ context.Context, name string, args ...string) (string, error) {
	if len(args) > 2 && args[0] == "--cache" {
		if !strings.HasPrefix(args[1], fastDNSRunDir) {
			r.t.Errorf("downloads go to %q", args[1])
		}
		args = args[2:]
	}
	cmd := strings.Join(args, " ")
	switch cmd {
	case "search /usr/sbin/dnsmasq":
		if r.owner++; r.pkg == "" {
			return "", nil
		}
		return r.pkg + " - 2.90-r4\n", nil
	case "status dnsmasq", "status dnsmasq-dhcpv6", "status dnsmasq-full":
		if args[1] == r.pkg {
			return "Package: " + r.pkg + "\nVersion: 2.90-r4\nStatus: install user installed\n", nil
		}
		return "", nil
	}
	if i := strings.Index(cmd, "install /"); i >= 0 {
		cmd = cmd[:i] + "install " + filepath.Base(cmd[i:])
	}
	r.did = append(r.did, cmd)
	if cmd == "update" && r.onUpdate != nil {
		r.onUpdate()
	}
	if slices.Contains(strings.Split(r.fail, "|"), cmd) {
		return "Collected errors", errors.New("exit status 255")
	}
	arrives := func(pkg string) {
		r.pkg = pkg
		for _, file := range []string{r.settings, r.settings + "-opkg"} {
			if err := os.WriteFile(file, []byte("the package's own"), 0o644); err != nil {
				r.t.Error(err)
			}
		}
	}
	switch {
	case strings.HasPrefix(cmd, "--force-depends remove "):
		if r.pkg = ""; r.onRemove != nil {
			r.onRemove()
		}
	case cmd == "install dnsmasq-full":
		arrives("dnsmasq-full")
	case strings.HasPrefix(strings.TrimPrefix(cmd, "--force-reinstall "), "install dnsmasq"):
		file, _, _ := strings.Cut(cmd[strings.LastIndex(cmd, " ")+1:], "_")
		arrives(file)
	}
	return "", nil
}

func (r *dnsRouter) RunIn(ctx context.Context, dir, name string, args ...string) (string, error) {
	out, err := r.Run(ctx, name, args...)
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, args[1]+"_2.90-r4_x86_64.ipk"), []byte("x"), 0o600)
	}
	return out, err
}

func (r *dnsRouter) answers() error {
	if r.pkg == "" || r.pkg == "dnsmasq-full" && r.silent {
		return errors.New("dnsmasq is not running")
	}
	return nil
}

func dnsFullServer(t *testing.T, r *dnsRouter) *Server {
	t.Helper()
	r.t = t
	s := gateSeed(t)
	cfg := s.config()
	cfg.Demo = false
	s.cfg = &cfg
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.updater = updater.New(t.TempDir(), "amd64", nil).WithPM(pm.Manager{Kind: pm.Opkg, Runner: r})
	s.applyStateDir = t.TempDir()
	verify, retry, release, enable := fastDNSVerifyStep, dnsSwapRetry, dnsReleaseFile, dnsEnable
	dnsSwapRetry, dnsReleaseFile = time.Millisecond, filepath.Join(t.TempDir(), "release")
	dnsEnable = func(context.Context) error { t.Error("the service was enabled"); return nil }
	free, step, dir, files, version, alive, up, restart, identity, wait := wgFreeBytes, wgWaitStep, fastDNSRunDir, dnsSettingsFiles, fastDNSVersion,
		fastDNSAlive, fastDNSUpstream, fastDNSRestart, dnsmasqIdentity, dnsNamesWait
	t.Cleanup(func() {
		s.stopBackground()
		fastDNSVerifyStep, dnsSwapRetry, dnsReleaseFile, dnsEnable = verify, retry, release, enable
		wgFreeBytes, wgWaitStep, fastDNSRunDir, dnsSettingsFiles, fastDNSVersion = free, step, dir, files, version
		fastDNSAlive, fastDNSUpstream, fastDNSRestart, dnsmasqIdentity, dnsNamesWait = alive, up, restart, identity, wait
	})
	fastDNSVerifyStep = time.Millisecond
	wgFreeBytes, wgWaitStep, dnsNamesWait = func(string) (uint64, bool) { return 8 << 20, true }, time.Millisecond, 10*time.Second
	fastDNSRunDir, r.settings = filepath.Join(t.TempDir(), "run"), filepath.Join(t.TempDir(), "dhcp")
	dnsSettingsFiles = []string{r.settings, r.settings + ".missing"}
	if err := os.WriteFile(r.settings, []byte("the user's"), 0o640); err != nil {
		t.Fatal(err)
	}
	dnsmasqIdentity = func() string { return "/usr/sbin/dnsmasq of " + r.pkg }
	fastDNSVersion = func(context.Context) (string, error) {
		if r.pkg == "dnsmasq-full" && !r.plain {
			return "Compile time options: IPv6 nftset auth", nil
		}
		return "Compile time options: IPv6 no-nftset auth", nil
	}
	fastDNSRestart = func(context.Context) error {
		b, _ := os.ReadFile(r.settings)
		r.restartedWith, r.settingsServed = append(r.restartedWith, r.pkg), string(b)
		return nil
	}
	fastDNSAlive = func(context.Context, bool) error { return r.answers() }
	fastDNSUpstream = func(context.Context) error {
		if r.answers() != nil || !r.forwards || r.pkg == "dnsmasq-full" && !r.fullForwards {
			return errors.New("no answer")
		}
		return nil
	}
	return s
}

func dnsFullPost(s *Server) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.handleDnsmasqFull(w, httptest.NewRequest(http.MethodPost, "/api/native/dnsmasq", nil))
	return w
}

func dnsFullState(t *testing.T, s *Server) (offer, busy bool, failed string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.handleDnsmasqFullState(w, httptest.NewRequest(http.MethodGet, "/api/native/dnsmasq", nil))
	var got struct {
		Offer, Busy bool
		Failed      string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	return got.Offer, got.Busy, got.Failed
}

func TestDnsmasqFullIsPutInDnsmasqsPlace(t *testing.T) {
	const update, keep, get, remove, install = "update", "download dnsmasq", "--download-only install dnsmasq-full",
		"--force-depends remove dnsmasq", "install dnsmasq-full"
	const out, back = "--force-depends remove dnsmasq-full", "install dnsmasq_2.90-r4_x86_64.ipk"
	fetch, swap := []string{update, keep, get}, []string{update, keep, get, remove, install}
	undone := append(slices.Clone(swap), out, back)
	for _, c := range []struct {
		name   string
		r      dnsRouter
		free   uint64
		did    []string
		pkg    string
		failed string
	}{
		{"as OpenWrt ships it", dnsRouter{forwards: true, fullForwards: true}, 8 << 20, swap, "dnsmasq-full", ""},
		{"no Internet names before, none after", dnsRouter{}, 8 << 20, swap, "dnsmasq-full", ""},
		{"no room", dnsRouter{}, 2 << 20, nil, "dnsmasq", "room"},
		{"one package list is out of reach", dnsRouter{fail: update}, 8 << 20, swap, "dnsmasq-full", ""},
		{"nothing to put back", dnsRouter{fail: keep}, 8 << 20, []string{update, keep}, "dnsmasq", "install"},
		{"not in the source", dnsRouter{fail: get}, 8 << 20, fetch, "dnsmasq", "install"},
		{"the removal is refused", dnsRouter{fail: remove}, 8 << 20, append(slices.Clone(fetch), remove), "dnsmasq", "back"},
		{"the new one does not install", dnsRouter{fail: install}, 8 << 20, append(slices.Clone(swap), back), "dnsmasq", "back"},
		{"the new one does not answer", dnsRouter{silent: true}, 8 << 20, undone, "dnsmasq", "back"},
		{"the new one resolves nothing", dnsRouter{forwards: true}, 8 << 20, undone, "dnsmasq", "back"},
		{"the new one is as plain", dnsRouter{plain: true}, 8 << 20, undone, "dnsmasq", "back"},
		{"neither", dnsRouter{fail: install + "|" + back}, 8 << 20, append(slices.Clone(swap), back), "", "lost"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := c.r
			r.pkg = "dnsmasq"
			s := dnsFullServer(t, &r)
			wgFreeBytes = func(string) (uint64, bool) { return c.free, true }
			if offer, busy, _ := dnsFullState(t, s); !offer || busy {
				t.Fatalf("offer %v, busy %v", offer, busy)
			}
			if w := dnsFullPost(s); w.Code != http.StatusAccepted {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			s.bg.wg.Wait()
			offer, busy, failed := dnsFullState(t, s)
			if !slices.Equal(r.did, c.did) || r.pkg != c.pkg || failed != c.failed || busy || offer != (c.pkg == "dnsmasq") {
				t.Fatalf("did %q, has %q, failed %q, busy %v, offer %v", r.did, r.pkg, failed, busy, offer)
			}
			if b, _ := os.ReadFile(r.settings); string(b) != "the user's" {
				t.Errorf("the settings are %q now", b)
			}
			if st, err := os.Stat(r.settings); err != nil || st.Mode().Perm() != 0o640 {
				t.Errorf("the settings' mode: %v %v", st, err)
			}
			if left, _ := filepath.Glob(r.settings + "?*"); len(left) != 0 {
				t.Errorf("left beside the settings: %q", left)
			}
			if left, _ := os.ReadDir(fastDNSRunDir); len(left) != 0 {
				t.Errorf("downloads left: %v", left)
			}
			// Whoever took the old one away started the one there is, with the user's settings.
			if touched := slices.Contains(r.did, remove) && r.fail != remove; touched != (len(r.restartedWith) > 0) {
				t.Errorf("restarted with %q after %q", r.restartedWith, r.did)
			} else if touched && (r.restartedWith[len(r.restartedWith)-1] != c.pkg || r.settingsServed != "the user's") {
				t.Errorf("runs %q with %q", r.restartedWith, r.settingsServed)
			}
			if !s.applyMu.TryLock() || !pmMu.TryLock() {
				t.Fatal("a lock is held after the end")
			}
			s.applyMu.Unlock()
			pmMu.Unlock()
		})
	}
}

// Where there is nothing to swap, or no way to, nothing is offered and nothing is started.
func TestDnsmasqFullIsOfferedOnlyWhereItCanBePut(t *testing.T) {
	for _, c := range []struct {
		name  string
		pkg   string
		set   func(*Server)
		offer bool
	}{
		{"plain", "dnsmasq", nil, true},
		{"with DHCPv6", "dnsmasq-dhcpv6", nil, true},
		{"full already", "dnsmasq-full", nil, false},
		{"somebody else's build", "my-dns", nil, false},
		{"no package at all", "", nil, false},
		{"KeeneticOS", "dnsmasq", func(s *Server) { s.platformOf = func() platform.Platform { return platform.Keenetic } }, false},
		{"demo", "dnsmasq", func(s *Server) { cfg := s.config(); cfg.Demo = true; s.cfg = &cfg }, false},
		{"no package manager", "dnsmasq", func(s *Server) {
			s.updater = updater.New(t.TempDir(), "amd64", nil).WithPM(pm.Manager{Kind: pm.None})
		}, false},
		{"no updater", "dnsmasq", func(s *Server) { s.updater = nil }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &dnsRouter{pkg: c.pkg}
			s := dnsFullServer(t, r)
			if c.set != nil {
				c.set(s)
			}
			if offer, _, _ := dnsFullState(t, s); offer != c.offer {
				t.Fatalf("offer %v", offer)
			}
			dnsFullState(t, s)
			if r.owner > 1 {
				t.Errorf("asked %d times whose the same program is", r.owner)
			}
			if w := dnsFullPost(s); (w.Code == http.StatusAccepted) != c.offer {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			s.bg.wg.Wait()
			if !c.offer && len(r.did) != 0 {
				t.Errorf("did %q", r.did)
			}
			if c.pkg == "dnsmasq-dhcpv6" && (!slices.Contains(r.did, "--force-depends remove dnsmasq-dhcpv6") || r.pkg != "dnsmasq-full") {
				t.Errorf("did %q", r.did)
			}
			if !pmMu.TryLock() {
				t.Fatal("the package manager stays locked")
			}
			pmMu.Unlock()
		})
	}
}

// While it runs nothing else is offered or started, and no Apply writes a snippet the plain one cannot read.
func TestDnsmasqFullKeepsOthersOut(t *testing.T) {
	r := &dnsRouter{pkg: "dnsmasq"}
	s := dnsFullServer(t, r)
	r.onUpdate = func() {
		if offer, busy, _ := dnsFullState(t, s); offer || !busy {
			t.Errorf("during the downloads: offer %v, busy %v", offer, busy)
		}
	}
	inSwap, goOn := make(chan bool, 1), make(chan struct{})
	restart := fastDNSRestart
	fastDNSRestart = func(ctx context.Context) error {
		free := s.applyMu.TryLock()
		if free {
			s.applyMu.Unlock()
		}
		inSwap <- free
		<-goOn
		return restart(ctx)
	}
	if w := dnsFullPost(s); w.Code != http.StatusAccepted {
		t.Fatal(w.Body)
	}
	if free := <-inSwap; free {
		t.Error("an Apply could run during the swap")
	}
	if offer, busy, _ := dnsFullState(t, s); offer || !busy {
		t.Errorf("offer %v, busy %v", offer, busy)
	}
	if w := dnsFullPost(s); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "another package operation") {
		t.Errorf("a second one: %d %s", w.Code, w.Body)
	}
	close(goOn)
	s.bg.wg.Wait()
	if r.pkg != "dnsmasq-full" {
		t.Fatalf("has %q", r.pkg)
	}
}

// The names the plain dnsmasq could not carry come back before the swap is called done.
func TestDnsmasqFullWaitsForTheNames(t *testing.T) {
	r := &dnsRouter{pkg: "dnsmasq"}
	s := dnsFullServer(t, r)
	s.fastDNS.err = errNoNftset
	restarted, restart := make(chan struct{}, 1), fastDNSRestart
	fastDNSRestart = func(ctx context.Context) error { restarted <- struct{}{}; return restart(ctx) }
	if w := dnsFullPost(s); w.Code != http.StatusAccepted {
		t.Fatal(w.Body)
	}
	<-restarted
	for !s.applyMu.TryLock() { // the swap lets it go at its end
		time.Sleep(time.Millisecond)
	}
	s.applyMu.Unlock()
	time.Sleep(20 * time.Millisecond)
	if _, busy, _ := dnsFullState(t, s); !busy {
		t.Error("done while the names are still missing")
	}
	s.fastDNS.mu.Lock()
	s.fastDNS.err = ""
	s.fastDNS.mu.Unlock()
	s.bg.wg.Wait()
	if _, busy, failed := dnsFullState(t, s); busy || failed != "" {
		t.Errorf("busy %v, failed %q", busy, failed)
	}
}

// Review and the list's own line name the way out only where the panel has the button for it.
func TestDnsmasqFullIsOfferedWhereItIsMissed(t *testing.T) {
	for _, pkg := range []string{"dnsmasq", "my-dns"} {
		s := dnsFullServer(t, &dnsRouter{pkg: pkg})
		cfg := s.config()
		cfg.RoutingMode = "fast"
		s.cfg = &cfg
		prof := fastReviewProfile()
		plan, _, _ := pbr.Compile(prof, pbr.Options{FastDNS: true})
		seen := false
		for _, f := range s.fastDNSReview(context.Background(), cfg, prof, plan) {
			if f.ID != "fast_path.dnsmasq_nftset" {
				if f.Fix != nil {
					t.Errorf("%s has a button", f.ID)
				}
				continue
			}
			seen = true
			got := foldFindings([]PlanFinding{f}, nil)[0]
			title, remedy := got.Title, got.Remedy
			if !strings.HasPrefix(got.Detail, "The router's dnsmasq cannot pass") || !strings.HasSuffix(got.Detail, "can.") || !strings.Contains(got.Tech, "nftset") {
				t.Errorf("%s: says %q, tech %q", pkg, got.Detail, got.Tech)
			}
			if (f.Fix != nil) != (pkg == "dnsmasq") || strings.Contains(remedy, "button") != (f.Fix != nil) || title == f.Setting {
				t.Errorf("%s: fix %v, %q, remedy %q", pkg, f.Fix, title, remedy)
			}
			if f.Fix != nil && f.Fix.Action != "install_dnsmasq_full" {
				t.Errorf("action %q", f.Fix.Action)
			}
		}
		if !seen {
			t.Errorf("%s: Review does not name it", pkg)
		}
	}
}

// The line under a list has the button only where its names are missed for want of dnsmasq-full.
func TestDnsmasqFullIsOfferedBesideTheList(t *testing.T) {
	for _, c := range []struct {
		pkg, err string
		fix      any
	}{
		{"dnsmasq", errNoNftset, "install_dnsmasq_full"},
		{"my-dns", errNoNftset, nil},
		{"dnsmasq", "", nil},
	} {
		s := dnsFullServer(t, &dnsRouter{pkg: c.pkg})
		cfg := s.config()
		cfg.RoutingMode = "fast"
		s.cfg = &cfg
		prof := s.store.Profile()
		prof.RoutingLists = []model.RoutingList{
			{ID: "sites", Name: "Sites", Enabled: true, Outbound: "direct", Manual: []string{"site.example"}},
			{ID: "nets", Name: "Nets", Enabled: true, Outbound: "direct", Manual: []string{"198.51.100.0/24"}},
		}
		if err := s.store.Restore(prof); err != nil {
			t.Fatal(err)
		}
		s.applyState.rec = applyStateRecord{Committed: &appliedRevision{Rev: "r1", At: 1,
			Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1,
				Kernel: executionKernelArtifactV1{Action: ExecutionEnsurePresent, Plan: namesOffPlan(), Renderer: kernelRendererID()}}}}
		s.applyState.loaded = true
		s.markKernelPlane(kernelPlanePresent)
		s.fastDNS.err = c.err
		w := httptest.NewRecorder()
		s.handleRoutingStatus(w, httptest.NewRequest(http.MethodGet, "/api/routing/status", nil))
		var rows []map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 2 {
			t.Fatalf("%v %s", err, w.Body)
		}
		if rows[0]["fix"] != c.fix || rows[1]["fix"] != nil {
			t.Errorf("%s, %q: %s", c.pkg, c.err, w.Body)
		}
	}
}
