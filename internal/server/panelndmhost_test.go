package server

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// panelFakeNDM is a running configuration the commands edit, as NDM would.
type panelFakeNDM struct {
	lines  []string
	sent   []string
	refuse string // a command NDM refuses
	fail   error  // every command fails (ndmc and the RCI both down)
}

func (f *panelFakeNDM) host() *panelNDMHost {
	return &panelNDMHost{
		read: func(context.Context) (string, error) { return strings.Join(f.lines, "\n"), nil },
		run: func(_ context.Context, c string) (string, error) {
			if f.fail != nil {
				return "", f.fail
			}
			f.sent = append(f.sent, c)
			if c == f.refuse {
				return `{"status": [{"status": "error", "code": "7405600", "message": "refused"}]}`, nil
			}
			switch {
			case strings.HasPrefix(c, "no "):
				for i, l := range f.lines {
					if l == strings.TrimPrefix(c, "no ") {
						f.lines = append(f.lines[:i], f.lines[i+1:]...)
						break
					}
				}
			case strings.HasPrefix(c, "ip host "):
				f.lines = append(f.lines, c)
			}
			return "", nil
		},
	}
}

func TestPanelNDMHostKeepsOnlyItsOwnLines(t *testing.T) {
	ctx := context.Background()
	home := net.ParseIP("10.77.0.1")
	f := &panelFakeNDM{lines: []string{"interface Bridge0", "ip host nas.lan 10.77.0.20", "!"}}
	k := f.host()
	names := []string{"myhome.duckdns.org", panelLocalName}

	changed, err := k.sync(ctx, names, home)
	want := []string{"ip host myhome.duckdns.org 10.77.0.1", "ip host wayhop.lan 10.77.0.1", exactKeeneticSaveCommand}
	if err != nil || !changed || strings.Join(f.sent, "|") != strings.Join(want, "|") {
		t.Fatalf("first round: changed=%v err=%v sent=%q", changed, err, f.sent)
	}
	// Nothing changed: no command, and above all no flash write.
	f.sent = nil
	if changed, err := k.sync(ctx, names, home); err != nil || changed || len(f.sent) != 0 {
		t.Fatalf("unchanged: changed=%v err=%v sent=%q", changed, err, f.sent)
	}
	// A new LAN address: the old lines go, the new ones come, saved once.
	f.sent = nil
	if _, err := k.sync(ctx, names, net.ParseIP("10.77.5.1")); err != nil {
		t.Fatal(err)
	}
	want = []string{"no ip host myhome.duckdns.org 10.77.0.1", "no ip host wayhop.lan 10.77.0.1",
		"ip host myhome.duckdns.org 10.77.5.1", "ip host wayhop.lan 10.77.5.1", exactKeeneticSaveCommand}
	if strings.Join(f.sent, "|") != strings.Join(want, "|") {
		t.Fatalf("address change sent %q", f.sent)
	}
	// Renamed: the old name's line is removed.
	f.sent = nil
	if _, err := k.sync(ctx, []string{"home.duckdns.org", panelLocalName}, net.ParseIP("10.77.5.1")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.sent, "|"), "no ip host myhome.duckdns.org 10.77.5.1") {
		t.Fatalf("rename sent %q", f.sent)
	}
	// Switched off: every line of ours goes, the operator's own stays, and nothing is left to watch.
	if _, err := k.sync(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lines, "|"); got != "interface Bridge0|ip host nas.lan 10.77.0.20|!" || !k.idle() {
		t.Fatalf("after switch-off: %q idle=%v", got, k.idle())
	}
}

// The saved lines outlive the daemon, so the names are kept on disk: a run that starts with HTTPS
// switched off removes what the previous run wrote, and a damaged file becomes no command.
func TestPanelNDMHostNamesOutliveTheRun(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	f := &panelFakeNDM{lines: []string{"ip host nas.lan 10.77.0.20"}}
	k := f.host()
	k.dir = func() string { return dir }
	if _, err := k.sync(ctx, []string{"myhome.duckdns.org", panelLocalName}, net.ParseIP("10.77.0.1")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, panelNDMNamesFile)
	if b, err := os.ReadFile(path); err != nil || string(b) != "myhome.duckdns.org\nwayhop.lan\n" {
		t.Fatalf("names file %q %v", b, err)
	}
	// An unchanged round writes nothing (the file is the flash).
	st, _ := os.Stat(path)
	_ = os.Chtimes(path, st.ModTime().Add(-time.Hour), st.ModTime().Add(-time.Hour))
	st, _ = os.Stat(path)
	if _, err := k.sync(ctx, []string{"myhome.duckdns.org", panelLocalName}, net.ParseIP("10.77.0.1")); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(path); !st2.ModTime().Equal(st.ModTime()) {
		t.Fatal("an unchanged round rewrote the names file")
	}

	// A new run with HTTPS off: it knows nothing in memory, the file says what to remove.
	next := f.host()
	next.dir = func() string { return dir }
	if next.idle() {
		t.Fatal("the new run does not see the previous run's names")
	}
	f.sent = nil
	if _, err := next.sync(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lines, "|"); got != "ip host nas.lan 10.77.0.20" {
		t.Fatalf("left %q (sent %q)", got, f.sent)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("names file kept after the last line went: %v", err)
	}

	// A damaged file: nothing in it that is not a plain host name reaches NDM.
	if err := os.WriteFile(path, []byte("wayhop.lan\nx; system reboot\nNAS.LAN\n../x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := f.host()
	bad.dir = func() string { return dir }
	bad.load()
	if got := strings.Join(bad.managed, ","); got != "wayhop.lan,nas.lan" {
		t.Fatalf("loaded %q", got)
	}
}

// `wayhop routing-off` takes the panel's names out of NDM with the rest of WayHop.
func TestUninstallRemovesThePanelDNSRecords(t *testing.T) {
	s, _ := acmeTestServer(t)
	dir := t.TempDir()
	f := &panelFakeNDM{lines: []string{"ip host myhome.duckdns.org 10.77.0.1", "ip host wayhop.lan 10.77.0.1", "ip host nas.lan 10.77.0.20"}}
	p := s.panelACMEState()
	p.ndm = f.host()
	p.ndm.dir = func() string { return dir }
	if err := os.WriteFile(filepath.Join(dir, panelNDMNamesFile), []byte("myhome.duckdns.org\nwayhop.lan\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hosts := t.TempDir()
	p.hosts = &panelHosts{dir: hosts}
	if err := os.WriteFile(filepath.Join(hosts, panelHostsFile), []byte("10.77.0.1 wayhop.lan\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.removePanelDNSRecords(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.lines, "|"); got != "ip host nas.lan 10.77.0.20" {
		t.Fatalf("NDM left %q", got)
	}
	if _, err := os.Stat(filepath.Join(hosts, panelHostsFile)); !os.IsNotExist(err) {
		t.Fatalf("hosts file kept: %v", err)
	}
}

func TestPanelNDMHostRefusalAndFailureSaveNothing(t *testing.T) {
	ctx := context.Background()
	f := &panelFakeNDM{refuse: "ip host wayhop.lan 10.77.0.1"}
	if _, err := f.host().sync(ctx, []string{"myhome.duckdns.org", panelLocalName}, net.ParseIP("10.77.0.1")); err == nil ||
		strings.Contains(strings.Join(f.sent, "|"), exactKeeneticSaveCommand) {
		t.Fatalf("a refusal: err=%v sent=%q", err, f.sent)
	}
	down := &panelFakeNDM{fail: errors.New("ndmc could not start")}
	if changed, err := down.host().sync(ctx, []string{panelLocalName}, net.ParseIP("10.77.0.1")); err == nil || changed {
		t.Fatalf("NDM unreachable: changed=%v err=%v", changed, err)
	}
}

func TestPanelNDMHomeAddrPrefersBridge0(t *testing.T) {
	ifaces := []panelIface{
		{name: "br1", up: true, addrs: []net.IP{net.ParseIP("10.77.8.1")}},
		{name: "br0", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}},
	}
	if got := panelNDMHomeAddr(ifaces); got.String() != "10.77.0.1" {
		t.Fatalf("got %v", got)
	}
	if got := panelNDMHomeAddr(ifaces[:1]); got.String() != "10.77.8.1" {
		t.Fatalf("without br0: %v", got)
	}
}

// The loop keeps the NDM record on Keenetic and removes it when HTTPS is switched off.
func TestPanelACMETickKeepsTheKeeneticRecord(t *testing.T) {
	s, _ := acmeTestServer(t)
	old := systemPanelIfaces
	systemPanelIfaces = func() []panelIface {
		return []panelIface{{name: "br0", up: true, addrs: []net.IP{net.ParseIP("10.77.0.1")}}}
	}
	t.Cleanup(func() { systemPanelIfaces = old })
	calls := 0
	f := &panelFakeNDM{}
	p := s.panelACMEState()
	p.keenetic = func() bool { return true }
	p.ndm = f.host()
	p.obtain = fakeObtain(t, p.clock, 90*24*60*60*1e9, &calls)
	s.panelACMETick(context.Background(), false)
	if got := strings.Join(f.lines, "|"); got != "ip host myhome.duckdns.org 10.77.0.1|ip host wayhop.lan 10.77.0.1" {
		t.Fatalf("records %q", got)
	}
	s.cfg.PanelTLS = nil
	s.panelACMETick(context.Background(), false)
	if len(f.lines) != 0 {
		t.Fatalf("records left after switch-off: %q", f.lines)
	}
}

// A round that finds no LAN address (WayHop started before the LAN was up, the interfaces could not be
// read) leaves the records: it removed them and saved, and the next one saved again to put them back.
func TestPanelACMETickWithoutAnAddressLeavesTheKeeneticRecord(t *testing.T) {
	s, _ := acmeTestServer(t)
	old := systemPanelIfaces
	t.Cleanup(func() { systemPanelIfaces = old })
	calls := 0
	f := &panelFakeNDM{lines: []string{"ip host myhome.duckdns.org 10.77.0.1", "ip host wayhop.lan 10.77.0.1"}}
	p := s.panelACMEState()
	p.keenetic = func() bool { return true }
	p.ndm = f.host()
	p.ndm.managed = []string{"myhome.duckdns.org", panelLocalName}
	p.obtain = fakeObtain(t, p.clock, 90*24*60*60*1e9, &calls)
	guest := panelIface{name: "br1", up: true, addrs: []net.IP{net.ParseIP("10.77.8.1")}}
	for what, ifaces := range map[string][]panelIface{
		"no interfaces":             nil,
		"home without an address":   {guest, {name: "br0", up: true}},
		"home down with an address": {guest, {name: "br0", addrs: []net.IP{net.ParseIP("10.77.0.1")}}},
	} {
		systemPanelIfaces = func() []panelIface { return ifaces }
		s.panelACMETick(context.Background(), false)
		if len(f.sent) != 0 || len(f.lines) != 2 {
			t.Fatalf("%s: sent %q, left %q", what, f.sent, f.lines)
		}
	}
	// The same for a certificate of the operator's, whose names come without an address.
	if changed, err := p.ndm.sync(context.Background(), []string{panelLocalName}, nil); changed || err != nil || len(f.sent) != 0 {
		t.Fatalf("own certificate: changed=%v err=%v sent=%q", changed, err, f.sent)
	}
}

// NDM takes the first line and refuses the second (it holds 64): the first is WayHop's all the same,
// so a switch-off removes it, after a restart too.
func TestPanelNDMHostRemovesAHalfDoneChange(t *testing.T) {
	ctx, dir := context.Background(), t.TempDir()
	f := &panelFakeNDM{refuse: "ip host wayhop.lan 10.77.0.1"}
	k := f.host()
	k.dir = func() string { return dir }
	if _, err := k.sync(ctx, []string{"myhome.duckdns.org", panelLocalName}, net.ParseIP("10.77.0.1")); err == nil || len(f.lines) != 1 {
		t.Fatalf("err=%v lines=%q", err, f.lines)
	}
	next := f.host()
	next.dir = k.dir
	if next.idle() {
		t.Fatal("the line of a half done change is nobody's")
	}
	if _, err := next.sync(ctx, nil, nil); err != nil || len(f.lines) != 0 || !next.idle() {
		t.Fatalf("switch-off: err=%v lines=%q idle=%v", err, f.lines, next.idle())
	}
}

// A removal NDM did not save comes back with a reboot, so the save is owed until it is made.
func TestPanelNDMHostOwesARefusedSave(t *testing.T) {
	ctx := context.Background()
	f := &panelFakeNDM{lines: []string{"ip host wayhop.lan 10.77.0.1"}, refuse: exactKeeneticSaveCommand}
	k := f.host()
	k.managed = []string{panelLocalName}
	if _, err := k.sync(ctx, nil, nil); err == nil || len(f.lines) != 0 {
		t.Fatalf("err=%v lines=%q", err, f.lines)
	}
	if k.idle() {
		t.Fatal("nothing left to do, though the removal is not saved")
	}
	f.refuse, f.sent = "", nil
	if _, err := k.sync(ctx, nil, nil); err != nil || strings.Join(f.sent, "|") != exactKeeneticSaveCommand || !k.idle() {
		t.Fatalf("err=%v sent=%q idle=%v", err, f.sent, k.idle())
	}
}
