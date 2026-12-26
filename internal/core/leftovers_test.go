package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeKernel answers the ip and nft commands leftovers.go runs from an in-memory state.
type fakeKernel struct {
	mu     sync.Mutex
	rules  map[string][]string          // family → `ip rule show` lines
	routes map[string]map[string]string // family → table → `ip route show table` output
	nft    []string                     // "inet sing-box", "inet fw4"
	noV6   bool
	// busybox: ip takes no table number above 1023, and deletes by priority alone the first rule there.
	busybox bool
	cmds    []string
}

func (k *fakeKernel) run(_ context.Context, name string, args ...string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	c := name + " " + strings.Join(args, " ")
	k.cmds = append(k.cmds, c)
	switch name {
	case "nft":
		switch {
		case c == "nft list tables":
			var b strings.Builder
			for _, t := range k.nft {
				b.WriteString("table " + t + "\n")
			}
			return b.String(), nil
		case strings.HasPrefix(c, "nft delete table "):
			t := strings.TrimPrefix(c, "nft delete table ")
			i := slices.Index(k.nft, t)
			if i < 0 {
				return "", errors.New("no such table")
			}
			k.nft = slices.Delete(k.nft, i, i+1)
			return "", nil
		}
	case "ip":
		fam := args[0]
		if fam == "-6" && k.noV6 {
			return "", errors.New("ipv6 off")
		}
		rest := strings.Join(args[1:], " ")
		switch {
		case rest == "rule show":
			return strings.Join(k.rules[fam], "\n") + "\n", nil
		case strings.HasPrefix(rest, "rule del priority "):
			f := strings.Fields(strings.TrimPrefix(rest, "rule del priority "))
			want := f[0] + ":\t" + strings.Join(f[1:], " ")
			i := slices.Index(k.rules[fam], want)
			if k.busybox {
				if n, err := strconv.Atoi(f[len(f)-1]); len(f) > 1 && err == nil && n > 1023 {
					return "", errors.New("invalid argument to 'table ID'")
				}
				if len(f) == 1 {
					i = slices.IndexFunc(k.rules[fam], func(r string) bool { return strings.HasPrefix(r, want) })
				}
			}
			if i < 0 {
				return "", errors.New("RTNETLINK answers: No such file or directory")
			}
			k.rules[fam] = slices.Delete(k.rules[fam], i, i+1)
			return "", nil
		case strings.HasPrefix(rest, "route show table "):
			return k.routes[fam][strings.TrimPrefix(rest, "route show table ")], nil
		case strings.HasPrefix(rest, "route flush table "):
			delete(k.routes[fam], strings.TrimPrefix(rest, "route flush table "))
			return "", nil
		}
	}
	return "", errors.New("unexpected command: " + c)
}

func (k *fakeKernel) mutations() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, c := range k.cmds {
		if strings.Contains(c, " del") || strings.Contains(c, "flush") {
			out = append(out, c)
		}
	}
	return out
}

func installFakeKernel(t *testing.T, k *fakeKernel, alive bool) {
	t.Helper()
	oldRun, oldAlive, oldSup := leftoverRun, leftoverProcAlive, leftoverSupported
	t.Cleanup(func() { leftoverRun, leftoverProcAlive, leftoverSupported = oldRun, oldAlive, oldSup })
	leftoverRun = k.run
	leftoverProcAlive = func(string) bool { return alive }
	leftoverSupported = true
}

// The incident: sing-box gone, its nft table and its redirect rule left. No record exists (a core
// started by an older build), so the strict match applies.
func incidentKernel() *fakeKernel {
	return &fakeKernel{
		rules: map[string][]string{
			"-4": {
				"0:\tfrom all lookup local",
				"1:\tfrom all lookup 1910314524",
				"1:\tfrom all lookup 300",               // WayHop's own (protected) table
				"5:\tfrom all lookup 400",               // a table with a real route
				"150:\tfrom all lookup 500",             // priority too high for the strict match
				"1000:\tfrom all fwmark 0x1 lookup 300", // pbr
				"32766:\tfrom all lookup main",
			},
			"-6": {
				"0:\tfrom all lookup local",
				"1:\tfrom all lookup 1910314524",
				"32766:\tfrom all lookup main",
			},
		},
		routes: map[string]map[string]string{
			"-4": {
				"1910314524": "local 127.0.0.1 dev br-lan scope host \nlocal 127.0.0.1 dev wan scope host \n",
				"300":        "local 127.0.0.1 dev br-lan scope host \n",
				"400":        "default dev awg0 scope link\n",
				"500":        "local 127.0.0.1 dev br-lan scope host \n",
			},
			"-6": {
				"1910314524": "local ::1 dev br-lan metric 1024 pref medium\n",
			},
		},
		nft: []string{"inet fw4", "inet sing-box", "inet wayhop_pbr"},
	}
}

func TestCleanupLeftoversStrictMatch(t *testing.T) {
	k := incidentKernel()
	installFakeKernel(t, k, false)
	s := New("/opt/bin/sing-box", "/opt/etc/sb.json")
	s.SetLeftoverStateFile(filepath.Join(t.TempDir(), "rec.json")) // never written: no record
	rep, err := s.CleanupLeftovers(context.Background(), map[int]bool{300: true})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FromRecord || !slices.Equal(rep.NFTTables, []string{"inet sing-box"}) {
		t.Fatalf("report %+v", rep)
	}
	want := []string{
		"nft delete table inet sing-box",
		"ip -4 rule del priority 1 from all lookup 1910314524",
		"ip -4 route flush table 1910314524",
		"ip -6 rule del priority 1 from all lookup 1910314524",
		"ip -6 route flush table 1910314524",
	}
	got := k.mutations()
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("mutations\n got %q\nwant %q", got, want)
	}
	if !slices.Equal(k.nft, []string{"inet fw4", "inet wayhop_pbr"}) {
		t.Fatalf("nft left %v", k.nft)
	}
	if len(rep.Rules) != 2 || len(rep.Tables) != 2 || rep.Empty() || !strings.Contains(rep.String(), "inet sing-box") {
		t.Fatalf("report %+v / %s", rep, rep)
	}
}

// Nothing at all is touched, not even read for deletion, while a sing-box process exists.
func TestCleanupLeftoversRefusesWhileAlive(t *testing.T) {
	k := incidentKernel()
	installFakeKernel(t, k, true)
	s := New("/opt/bin/sing-box", "/opt/etc/sb.json")
	rep, err := s.CleanupLeftovers(context.Background(), nil)
	if err != nil || rep.Skipped == "" || !rep.Empty() {
		t.Fatalf("rep %+v err %v", rep, err)
	}
	if len(k.cmds) != 0 {
		t.Fatalf("ran %q while a core was alive", k.cmds)
	}
}

// With a record, exactly the recorded rules still present are deleted: the auto_route rules at 9000+
// that the strict match would never take, but not an unrecorded rule and not one looking up a
// WayHop table. The record is removed once everything in it is gone.
func TestCleanupLeftoversFromRecord(t *testing.T) {
	k := &fakeKernel{
		rules: map[string][]string{
			"-4": {
				"1:\tfrom all lookup 77777777",
				"1:\tfrom all lookup 88888888", // not recorded: stays (the record is authoritative)
				"9000:\tfrom all fwmark 0x2024/0xffffffff goto 9002",
				"9001:\tfrom all fwmark 0x2023/0xffffffff lookup 2022",
				"9002:\tfrom all",
				"9010:\tfrom all lookup 300", // recorded, but WayHop's table: stays
			},
			"-6": {},
		},
		routes: map[string]map[string]string{
			"-4": {
				"77777777": "local 127.0.0.1 dev br-lan scope host\n",
				"88888888": "local 127.0.0.1 dev br-lan scope host\n",
			},
		},
	}
	installFakeKernel(t, k, false)
	path := filepath.Join(t.TempDir(), "rec.json")
	rec := &leftoverRecord{}
	for _, l := range append(slices.Clone(k.rules["-4"][:1]), k.rules["-4"][2:]...) {
		rec.Rules = append(rec.Rules, parseRules("-4", l)...)
	}
	rec.Rules = append(rec.Rules, kernelRule{Family: "-6", Pref: 1, Spec: "from all lookup 99"}) // already gone
	if err := saveRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	s := New("/opt/bin/sing-box", "/opt/etc/sb.json")
	s.SetLeftoverStateFile(path)
	rep, err := s.CleanupLeftovers(context.Background(), map[int]bool{300: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.FromRecord || len(rep.Rules) != 4 {
		t.Fatalf("report %+v", rep)
	}
	if !slices.Equal(k.rules["-4"], []string{"1:\tfrom all lookup 88888888", "9010:\tfrom all lookup 300"}) {
		t.Fatalf("rules left %q", k.rules["-4"])
	}
	if _, ok := k.routes["-4"]["77777777"]; ok {
		t.Fatal("the recorded rule's loopback table was not flushed")
	}
	if _, ok := k.routes["-4"]["88888888"]; !ok {
		t.Fatal("an unrecorded table was flushed")
	}
	// The protected rule could not be removed and is not an error; the record keeps nothing it
	// failed to delete, so it is gone.
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("record still present: %v", err)
	}
}

// BusyBox's ip refuses the core's table number: the rule goes by its priority, unless another rule has it.
func TestCleanupLeftoversWithBusyBoxIP(t *testing.T) {
	const own, foreign = "9001:\tfrom all fwmark 0x2023 lookup 2022", "9001:\tfrom all lookup 77"
	const second = "9001:\tfrom all lookup 1910314524"
	for name, c := range map[string]struct{ before, after []string }{
		"alone at its priority": {[]string{own, "9010:\tfrom all lookup 300"}, []string{"9010:\tfrom all lookup 300"}},
		"beside another rule":   {[]string{foreign, own}, []string{foreign, own}},
		"of two killed cores":   {[]string{own, second, "9010:\tfrom all lookup 300"}, []string{"9010:\tfrom all lookup 300"}},
	} {
		k := &fakeKernel{busybox: true, rules: map[string][]string{"-4": slices.Clone(c.before), "-6": {}}}
		installFakeKernel(t, k, false)
		path := filepath.Join(t.TempDir(), "rec.json")
		if err := saveRecord(path, &leftoverRecord{Rules: parseRules("-4", own+"\n"+second)}); err != nil {
			t.Fatal(err)
		}
		s := New("/opt/bin/sing-box", "/opt/etc/sb.json")
		s.SetLeftoverStateFile(path)
		_, err := s.CleanupLeftovers(context.Background(), nil)
		if !slices.Equal(k.rules["-4"], c.after) || (err != nil) != slices.Equal(c.before, c.after) {
			t.Errorf("%s: rules left %q, error %v", name, k.rules["-4"], err)
		}
	}
}

// The start recorder keeps the new rules of sing-tun's shape only, and diffs only the families it
// could read before the start.
func TestMergeRecord(t *testing.T) {
	k := &fakeKernel{noV6: true, rules: map[string][]string{"-4": {"0:\tfrom all lookup local", "1:\tfrom all lookup 5"}}}
	installFakeKernel(t, k, false)
	before := snapshotRules(context.Background())
	if before.fams["-6"] || !before.fams["-4"] {
		t.Fatalf("families %v", before.fams)
	}
	now := map[string]kernelRule{}
	for _, l := range []string{
		"0:\tfrom all lookup local",
		"1:\tfrom all lookup 5", // was there before
		"1:\tfrom all lookup 1910314524",
		"9000:\tfrom all fwmark 0x2024/0xffffffff goto 9002 [detached]",
		"32765:\tnot from all fwmark 0xca6c lookup 51820", // an awg-quick plugin's, same moment
	} {
		for _, r := range parseRules("-4", l) {
			now[r.key()] = r
		}
	}
	for _, r := range parseRules("-6", "1:\tfrom all lookup 1910314524") {
		now[r.key()] = r // a family that was unreadable before: not diffed
	}
	path := filepath.Join(t.TempDir(), "rec.json")
	s := New("/opt/bin/sing-box", "")
	s.mergeRecord(path, &before, now, make(chan struct{}))
	rec, err := loadRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rec.Rules {
		got = append(got, r.Family+" "+strconv.Itoa(r.Pref)+" "+r.Spec)
	}
	slices.Sort(got)
	want := []string{"-4 1 from all lookup 1910314524", "-4 9000 from all fwmark 0x2024/0xffffffff goto 9002"}
	if !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
	// A core that already exited records nothing more.
	done := make(chan struct{})
	close(done)
	now["x"] = kernelRule{Family: "-4", Pref: 9001, Spec: "from all lookup 2022"}
	s.mergeRecord(path, &before, now, done)
	if rec2, _ := loadRecord(path); len(rec2.Rules) != 2 {
		t.Fatalf("recorded after exit: %+v", rec2.Rules)
	}
}

func TestLoopbackLocalsOnly(t *testing.T) {
	if !loopbackLocalsOnly("local 127.0.0.1 dev br-lan scope host\nlocal ::1 dev wan metric 1024 pref medium\n") {
		t.Fatal("loopback locals must qualify")
	}
	for _, bad := range []string{"", "local 10.0.0.1 dev br-lan scope host\n", "default dev tun0\n"} {
		if loopbackLocalsOnly(bad) {
			t.Fatalf("%q must not qualify", bad)
		}
	}
}
