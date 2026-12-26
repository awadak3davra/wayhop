package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
)

// fakePanelDnsmasq is a drop-in in a temporary directory with counted test/restart/alive steps.
type fakePanelDnsmasq struct {
	d                          *panelDnsmasq
	tests, restarts, alives    int
	confDir, running           bool
	testErr, aliveErr, lockErr error
	seenAtRestart              []string // the file's content at each restart ("-" for none)
}

func newFakePanelDnsmasq(t *testing.T) *fakePanelDnsmasq {
	t.Helper()
	f := &fakePanelDnsmasq{confDir: true, running: true}
	f.d = &panelDnsmasq{
		path:    filepath.Join(t.TempDir(), "wayhop-panel.conf"),
		confDir: func() bool { return f.confDir },
		running: func() bool { return f.running },
		test:    func(context.Context) error { f.tests++; return f.testErr },
		restart: func(context.Context) error {
			f.restarts++
			b, err := os.ReadFile(f.d.path)
			if err != nil {
				f.seenAtRestart = append(f.seenAtRestart, "-")
			} else {
				f.seenAtRestart = append(f.seenAtRestart, string(b))
			}
			return nil
		},
		alive: func(context.Context) error {
			f.alives++
			err := f.aliveErr
			f.aliveErr = nil // the restart with the previous file answers
			return err
		},
		lock: func(context.Context) (func(), bool) { return func() {}, f.lockErr == nil },
	}
	return f
}

func (f *fakePanelDnsmasq) file(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.d.path)
	if errors.Is(err, os.ErrNotExist) {
		return "-"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The KN-3812 case: the LAN asks Entware's dnsmasq, so wayhop.lan goes into its drop-in as a
// host-record, dnsmasq is checked and restarted once, and an unchanged round restarts nothing.
func TestPanelNamesReachEntwareDnsmasq(t *testing.T) {
	f := newFakePanelDnsmasq(t)
	changed, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"})
	if err != nil || !changed {
		t.Fatalf("sync = %v, %v", changed, err)
	}
	if got := f.file(t); !strings.Contains(got, "\nhost-record=wayhop.lan,192.168.77.1\n") {
		t.Fatalf("drop-in:\n%s", got)
	}
	if f.tests != 1 || f.restarts != 1 || f.alives != 1 {
		t.Fatalf("tests %d restarts %d alives %d", f.tests, f.restarts, f.alives)
	}
	if !f.d.has() {
		t.Fatal("the drop-in is not reported")
	}
	if changed, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"}); err != nil || changed || f.restarts != 1 {
		t.Fatalf("an unchanged round: %v, %v, %d restarts", changed, err, f.restarts)
	}
	// Switched off: the file goes and dnsmasq is restarted without it.
	if changed, err := f.d.sync(context.Background(), nil); err != nil || !changed || f.file(t) != "-" || f.restarts != 2 {
		t.Fatalf("off: %v, %v, file %q, %d restarts", changed, err, f.file(t), f.restarts)
	}
	if f.d.has() {
		t.Fatal("the drop-in is still reported after it went")
	}
	if changed, err := f.d.sync(context.Background(), nil); err != nil || changed || f.restarts != 2 {
		t.Fatalf("off again: %v, %v, %d restarts", changed, err, f.restarts)
	}
}

// A dnsmasq that refuses the configuration is never restarted, and one that does not answer after its
// restart gets the previous file back and a second restart.
func TestPanelDnsmasqIsPutBackWhenItFails(t *testing.T) {
	f := newFakePanelDnsmasq(t)
	f.testErr = errors.New("bad option")
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"}); err == nil {
		t.Fatal("a refused test passed")
	}
	if f.file(t) != "-" || f.restarts != 0 {
		t.Fatalf("after a refused test: file %q, %d restarts", f.file(t), f.restarts)
	}

	f.testErr = nil
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"}); err != nil {
		t.Fatal(err)
	}
	before := f.file(t)
	f.aliveErr = errors.New("no answer")
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.2"}); err == nil {
		t.Fatal("a silent dnsmasq passed")
	}
	if f.file(t) != before {
		t.Fatalf("the previous file was not put back:\n%s", f.file(t))
	}
	if n := len(f.seenAtRestart); n < 2 || f.seenAtRestart[n-1] != before || !strings.Contains(f.seenAtRestart[n-2], "192.168.77.2") {
		t.Fatalf("restarts saw %q", f.seenAtRestart)
	}
}

// No conf-dir: nothing is written (and a file of ours goes). Not running: the file is written for the
// next start, and nothing is started. An Apply holding the lock: nothing changes this round.
func TestPanelDnsmasqLeavesOtherSetupsAlone(t *testing.T) {
	f := newFakePanelDnsmasq(t)
	f.confDir = false
	if changed, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"}); err != nil || changed || f.file(t) != "-" {
		t.Fatalf("no conf-dir: %v, %v, file %q", changed, err, f.file(t))
	}
	if err := os.WriteFile(f.d.path, []byte("host-record=wayhop.lan,192.168.77.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.9"}); err != nil || f.file(t) != "-" {
		t.Fatalf("a drop-in nobody reads stayed: %v, %q", err, f.file(t))
	}

	f.confDir, f.running = true, false
	if changed, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.1"}); err != nil || !changed || f.restarts != 0 || f.tests != 0 {
		t.Fatalf("not running: %v, %v, %d restarts, %d tests", changed, err, f.restarts, f.tests)
	}

	f.running, f.lockErr = true, errors.New("busy")
	before := f.file(t)
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "192.168.77.3"}); err == nil || f.file(t) != before || f.restarts != 0 {
		t.Fatalf("under an Apply: %v, file %q, %d restarts", err, f.file(t), f.restarts)
	}
}

// Only host names and addresses become lines: nothing else can turn into a dnsmasq option.
func TestPanelDnsmasqContentIsOnlyNamesAndAddresses(t *testing.T) {
	got := panelDnsmasqContent(map[string]string{
		"wayhop.lan":           "192.168.77.1",
		"b.example.org":        "192.168.77.2",
		"bad,name.lan":         "192.168.77.3",
		"x.lan\nconf-dir=/tmp": "192.168.77.4",
		"ok.lan":               "192.168.77.5\nserver=1.2.3.4",
	})
	want := "# WayHop: the panel's names (Settings > Panel HTTPS). Rewritten by WayHop; edits are lost.\n" +
		"host-record=b.example.org,192.168.77.2\nhost-record=wayhop.lan,192.168.77.1\n"
	if got != want {
		t.Fatalf("content:\n%s", got)
	}
	if panelDnsmasqContent(nil) != "" {
		t.Fatal("no names wrote a file")
	}
}

// The conf-dir line is recognised with or without its file pattern and a trailing slash.
func TestDnsmasqReadsDir(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "dnsmasq.conf")
	for body, want := range map[string]bool{
		"conf-dir=/opt/etc/dnsmasq.d,*.conf\n": true,
		"# x\n conf-dir=/opt/etc/dnsmasq.d/\n": true,
		"#conf-dir=/opt/etc/dnsmasq.d\n":       false,
		"conf-dir=/opt/etc/other\n":            false,
		"":                                     false,
	} {
		if err := os.WriteFile(conf, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := dnsmasqReadsDir(conf, "/opt/etc/dnsmasq.d"); got != want {
			t.Errorf("%q: %v, want %v", body, got, want)
		}
	}
	if dnsmasqReadsDir(filepath.Join(t.TempDir(), "none.conf"), "/opt/etc/dnsmasq.d") {
		t.Error("a missing configuration reads the directory")
	}
}

// Through panelNDMHost: one round puts the name both in NDM and in dnsmasq, and the switch-off takes
// it out of both; idle() waits for the drop-in too.
func TestPanelNDMHostAlsoKeepsDnsmasq(t *testing.T) {
	f := newFakePanelDnsmasq(t)
	running := ""
	var cmds []string
	k := &panelNDMHost{
		run: func(_ context.Context, c string) (string, error) {
			cmds = append(cmds, c)
			switch {
			case strings.HasPrefix(c, "ip host "):
				running += c + "\n"
			case strings.HasPrefix(c, "no ip host "):
				running = strings.ReplaceAll(running, strings.TrimPrefix(c, "no ")+"\n", "")
			}
			return "", nil
		},
		read:    func(context.Context) (string, error) { return running, nil },
		dnsmasq: f.d,
	}
	addr := net.ParseIP("192.168.77.1")
	if _, err := k.sync(context.Background(), []string{"wayhop.lan"}, addr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(running, "ip host wayhop.lan 192.168.77.1") || !strings.Contains(f.file(t), "host-record=wayhop.lan,192.168.77.1") {
		t.Fatalf("NDM %q, dnsmasq %q", running, f.file(t))
	}
	if k.idle() {
		t.Fatal("idle with names in both")
	}
	if _, err := k.sync(context.Background(), nil, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(running, "ip host") || f.file(t) != "-" || !k.idle() {
		t.Fatalf("after off: NDM %q, dnsmasq %q, idle %v", running, f.file(t), k.idle())
	}

	// A refused NDM read still leaves dnsmasq answering.
	k.read = func(context.Context) (string, error) { return "", errors.New("ndmc failed") }
	if _, err := k.sync(context.Background(), []string{"wayhop.lan"}, addr); err == nil {
		t.Fatal("the NDM failure was not reported")
	}
	if !strings.Contains(f.file(t), "host-record=wayhop.lan,192.168.77.1") {
		t.Fatalf("dnsmasq waited for NDM: %q", f.file(t))
	}
}

// At start the panel loop can run before the certificate is put in service: the files on disk decide
// then, so a restart (an update) does not take wayhop.lan out of the router's DNS for an hour.
func TestPanelOwnNamesBeforeTheCertificateIsInService(t *testing.T) {
	p := goodOwnPair(t)
	dir := t.TempDir()
	cp, kp := filepath.Join(dir, "own-cert.pem"), filepath.Join(dir, "own-key.pem")
	if err := os.WriteFile(cp, []byte(p.cert+p.caPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp, []byte(p.key), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{PanelTLS: &config.PanelTLS{Cert: cp, Key: kp}}
	s := &Server{cfg: cfg}
	if got := s.panelOwnLocalNames(cfg); len(got) != 1 || got[0] != panelLocalName {
		t.Fatalf("not in service yet: %v", got)
	}
	s.SetPanelCert(panelOwnCertFor(t, []string{"router.example.org"}, nil))
	if got := s.panelOwnLocalNames(cfg); got != nil {
		t.Fatalf("the certificate in service carries no wayhop.lan, got %v", got)
	}
	cfg.PanelTLS = &config.PanelTLS{Cert: filepath.Join(dir, "gone.pem"), Key: kp}
	if got := (&Server{cfg: cfg}).panelOwnLocalNames(cfg); got != nil {
		t.Fatalf("unreadable files: %v", got)
	}
	if got := (&Server{cfg: &config.Config{}}).panelOwnLocalNames(&config.Config{}); got != nil {
		t.Fatalf("HTTPS off: %v", got)
	}
}

// dnsmasq that does not take the names is not asked again at every hourly round: each try wrote the
// file and took it back (flash), and one that does not answer was restarted twice.
func TestPanelDnsmasqLeavesRefusedContentAlone(t *testing.T) {
	ctx, want := context.Background(), map[string]string{"wayhop.lan": "10.77.0.1"}
	for _, broken := range []func(f *fakePanelDnsmasq){
		func(f *fakePanelDnsmasq) { f.testErr = errors.New("bad option at line 3") },
		func(f *fakePanelDnsmasq) { f.aliveErr = errors.New("no answer") },
	} {
		f := newFakePanelDnsmasq(t)
		broken(f)
		if _, err := f.d.sync(ctx, want); err == nil {
			t.Fatal("not refused")
		}
		tests, restarts := f.tests, f.restarts
		broken(f)
		for range 23 {
			if _, err := f.d.sync(ctx, want); err != nil {
				t.Fatal(err)
			}
		}
		if f.tests != tests || f.restarts != restarts || f.file(t) != "-" {
			t.Fatalf("23 more rounds: %d tests, %d restarts, file %q", f.tests-tests, f.restarts-restarts, f.file(t))
		}
		// So is switching HTTPS off and on, and another address.
		f.testErr, f.aliveErr = nil, nil
		if _, err := f.d.sync(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if changed, err := f.d.sync(ctx, want); err != nil || !changed {
			t.Fatalf("switched off and on: %v %v", changed, err)
		}
		if changed, err := f.d.sync(ctx, map[string]string{"wayhop.lan": "10.77.5.1"}); err != nil || !changed {
			t.Fatalf("new content: %v %v", changed, err)
		}
	}
}

// Switched off while dnsmasq refuses its configuration for another file's sake: the names go and stay
// gone, and the running dnsmasq is not restarted into a configuration it refuses.
func TestPanelDnsmasqRemovalSurvivesARefusal(t *testing.T) {
	f := newFakePanelDnsmasq(t)
	if _, err := f.d.sync(context.Background(), map[string]string{"wayhop.lan": "10.77.0.1"}); err != nil {
		t.Fatal(err)
	}
	restarts := f.restarts
	f.testErr = errors.New("bad option in another file")
	if _, err := f.d.sync(context.Background(), nil); err == nil || f.file(t) != "-" || f.restarts != restarts {
		t.Fatalf("err=%v file=%q restarts=%d", err, f.file(t), f.restarts-restarts)
	}
}
