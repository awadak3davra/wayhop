package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"wayhop/internal/fakeip"
	"wayhop/internal/pbr"
)

type recordingFakeIPOps struct {
	mu   sync.Mutex
	runs []string
	fail error
}

func (o *recordingFakeIPOps) program(_ context.Context, body string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.runs = append(o.runs, body)
	return o.fail
}

func (o *recordingFakeIPOps) all() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return strings.Join(o.runs, "\n")
}

const testRealAddr = "93.184.216.34"

// startTestDNS answers A for names under "a.example.com" with a public address, for names under
// "lan.example.com" with a LAN address, and NXDOMAIN for the rest.
func startTestDNS(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			name, _, err := fakeip.Question(q)
			if err != nil {
				continue
			}
			var reply []byte
			switch {
			case strings.HasSuffix(name, "lan.example.com"):
				reply, _, _ = fakeip.Answer(q, netip.MustParseAddr("172.16.40.1"), 60)
			case strings.HasSuffix(name, "a.example.com"), strings.HasSuffix(name, "b.example.com"):
				reply, _, _ = fakeip.Answer(q, netip.MustParseAddr(testRealAddr), 60)
			default:
				reply = rcodeReply(q, 3)
			}
			_, _ = pc.WriteTo(reply, from)
		}
	}()
	return pc.LocalAddr().String()
}

func newTestFakeIPServer(t *testing.T) (*Server, *recordingFakeIPOps) {
	t.Helper()
	oldRes, oldState, oldSnap, oldBind := fakeIPRealResolvers, fakeIPState, fakeIPSnapshot, fakeIPBind
	dir := t.TempDir()
	fakeIPRealResolvers = []string{startTestDNS(t)}
	fakeIPState, fakeIPSnapshot = dir+"/fakeip", dir+"/fakeip.map"
	fakeIPBind = func(string) func(string, string, syscall.RawConn) error { return nil }
	t.Cleanup(func() {
		fakeIPRealResolvers, fakeIPState, fakeIPSnapshot, fakeIPBind = oldRes, oldState, oldSnap, oldBind
	})
	ops := &recordingFakeIPOps{}
	s := &Server{}
	r := &s.fakeIP
	r.zones = map[string]fakeIPZone{
		"list_x": {name: "list_x", set4: "wd_list_x_4", device: "nwg1", mark: "0x00020000", mask: "0x00ff0000"},
		"list_y": {name: "list_y", set4: "wd_list_y_4", device: "nwg4", mark: "0x00030000", mask: "0x00ff0000"},
		"list_z": {name: "list_z", set4: "wd_list_z_4", device: "", mark: "0x00040000", mask: "0x00ff0000"},
	}
	r.suffixes = []fakeIPSuffix{{suffix: "lan.example.com", zone: "list_x"}, {suffix: "nodev.example.com", zone: "list_z"},
		{suffix: "a.example.com", zone: "list_x"}, {suffix: "b.example.com", zone: "list_x"}}
	r.realAt = map[string]time.Time{}
	r.rules = map[netip.Addr]fakeIPRule{}
	r.ops = ops
	pool, err := fakeip.New(fakeip.Config{Prefix: netip.MustParsePrefix(pbr.FakeIPPrefix), Max: 8, OnEvict: r.evictLater,
		MinEvictAge: 2 * fakeIPAnswerTTL * time.Second, Parent: r.suffixOfLocked})
	if err != nil {
		t.Fatal(err)
	}
	r.pool = pool
	t.Cleanup(func() { r.closeResolversLocked() })
	return s, ops
}

func fakeIPAsk(t *testing.T, s *Server, name string, qtype uint16) []byte {
	t.Helper()
	q, err := fakeip.Query(name, 0x4242, qtype)
	if err != nil {
		t.Fatal(err)
	}
	reply, handled := s.fakeIPHandle(context.Background(), q)
	if !handled || len(reply) < 12 || reply[0] != 0x42 || reply[1] != 0x42 {
		t.Fatalf("%s: handled=%v reply=%x", name, handled, reply)
	}
	return reply
}

func TestFakeIPAnswersAListedNameAndInstallsAMarkedDNAT(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	reply := fakeIPAsk(t, s, "www.a.example.com", 1)
	addrs, rcode, ttl, err := fakeip.AnswerAddrs(reply)
	if err != nil || rcode != 0 || len(addrs) != 1 || ttl != fakeIPAnswerTTL {
		t.Fatalf("answer %v rcode %d ttl %d err %v", addrs, rcode, ttl, err)
	}
	fake := addrs[0]
	if !netip.MustParsePrefix(pbr.FakeIPPrefix).Contains(fake) {
		t.Fatalf("%v is not a FakeIP address", fake)
	}
	got := ops.all()
	for _, want := range []string{
		"ipset -exist add wd_list_x_4 " + fake.String(),
		"-A WH_FAKEIP -d " + fake.String() + "/32 -m mark --mark 0x00020000/0x00ff0000 -j DNAT --to-destination " + testRealAddr,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("kernel program lacks %q:\n%s", want, got)
		}
	}
	n := len(ops.runs)
	again, _, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "WWW.a.example.com", 1))
	if len(again) != 1 || again[0] != fake || len(ops.runs) != n {
		t.Fatalf("second answer %v, kernel runs %d -> %d", again, n, len(ops.runs))
	}
}

func TestFakeIPRefusesWhatItMustNotMap(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	if addrs, rcode, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "a.example.com", 28)); rcode != 0 || len(addrs) != 0 {
		t.Fatalf("AAAA must be NODATA, got rcode %d %v", rcode, addrs)
	}
	for name, want := range map[string]byte{
		"unlisted.example.org":   5, // not a FakeIP list's name
		"router.lan.example.com": 2, // answers with a LAN address: never a DNAT target
		"host.nodev.example.com": 2, // no device: never looked up unbound
	} {
		if reply := fakeIPAsk(t, s, name, 1); reply[3]&0x0f != want {
			t.Fatalf("%s: want rcode %d, got %d", name, want, reply[3]&0x0f)
		}
		if _, ok := s.fakeIP.pool.ByName(name); ok {
			t.Fatalf("%s keeps a mapping", name)
		}
	}
	s.fakeIP.suffixes = append(s.fakeIP.suffixes, fakeIPSuffix{suffix: "missing.example.net", zone: "list_x"})
	if reply := fakeIPAsk(t, s, "x.missing.example.net", 1); reply[3]&0x0f != 3 {
		t.Fatalf("NXDOMAIN must pass through, got %d", reply[3]&0x0f)
	}
	if len(ops.runs) != 0 {
		t.Fatalf("nothing should reach the kernel: %q", ops.runs)
	}
}

func TestFakeIPRealAddressFilter(t *testing.T) {
	for addr, ok := range map[string]bool{
		testRealAddr: true, "8.8.8.8": true,
		"172.16.40.1": false, "10.0.0.1": false, "127.0.0.1": false, "169.254.1.1": false,
		"100.64.0.1": false, "198.18.0.1": false, "0.0.0.0": false, "224.0.0.1": false, "255.255.255.255": false,
	} {
		if got := fakeIPRoutableReal(netip.MustParseAddr(addr)); got != ok {
			t.Fatalf("%s: got %v", addr, got)
		}
	}
}

// A synthetic address is never handed out without its rule.
func TestFakeIPKernelFailureAnswersServFail(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	ops.fail = errors.New("iptables refused")
	if reply := fakeIPAsk(t, s, "x.a.example.com", 1); reply[3]&0x0f != 2 {
		t.Fatalf("want SERVFAIL, got rcode %d", reply[3]&0x0f)
	}
	if _, ok := s.fakeIP.pool.ByName("x.a.example.com"); ok {
		t.Fatal("the mapping must be dropped when the kernel refused it")
	}
}

// A name whose list moved to another zone leaves its old set entry and rule.
func TestFakeIPZoneMoveReplacesSetAndRule(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	addrs, _, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "m.a.example.com", 1))
	fake := addrs[0]
	s.fakeIP.suffixes = append([]fakeIPSuffix{{suffix: "m.a.example.com", zone: "list_y"}}, s.fakeIP.suffixes...)
	fakeIPAsk(t, s, "m.a.example.com", 1)
	got := ops.all()
	for _, want := range []string{
		"iptables -t nat -D WH_FAKEIP -d " + fake.String() + "/32 -m mark --mark 0x00020000/",
		"ipset -exist del wd_list_x_4 " + fake.String(),
		"ipset -exist add wd_list_y_4 " + fake.String(),
		"-m mark --mark 0x00030000/0x00ff0000 -j DNAT",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("zone move lacks %q:\n%s", want, got)
		}
	}
}

func TestFakeIPStateFiles(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	fakeIPAsk(t, s, "one.a.example.com", 1)
	nat, sets, rules := s.fakeIP.stateLocked()
	if len(rules) != 1 || !strings.HasPrefix(nat, "*nat\n:WH_FAKEIP - [0:0]\n-A WH_FAKEIP -d ") || !strings.HasSuffix(nat, "COMMIT\n") {
		t.Fatalf("nat data:\n%s", nat)
	}
	if !strings.HasPrefix(sets, "add wd_list_x_4 198.18.") || !strings.HasSuffix(sets, " timeout 21600 -exist\n") {
		t.Fatalf("set data:\n%s", sets)
	}
	if err := s.fakeIP.syncLocked(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := ops.runs[len(ops.runs)-1]
	if !strings.Contains(last, "iptables_restore --noflush < "+pbr.FakeIPNatFile(fakeIPState)) || strings.Count(last, "\n") != 2 {
		t.Fatalf("resync must be two restores, got:\n%s", last)
	}
}

// Eviction at the cap removes the evicted mapping's rule and set member.
func TestFakeIPEvictionDropsTheKernelState(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	// Eviction itself, so no freshness floor: the harness's pool refuses rather than evict a fresh one.
	pool, err := fakeip.New(fakeip.Config{Prefix: netip.MustParsePrefix(pbr.FakeIPPrefix), Max: 8, OnEvict: s.fakeIP.evictLater})
	if err != nil {
		t.Fatal(err)
	}
	s.fakeIP.pool = pool
	for i := 0; i < 9; i++ {
		fakeIPAsk(t, s, "n"+string(rune('a'+i))+".a.example.com", 1)
	}
	if s.fakeIP.pool.Len() != 8 || len(s.fakeIP.rules) != 8 {
		t.Fatalf("pool %d, rules %d", s.fakeIP.pool.Len(), len(s.fakeIP.rules))
	}
	if !strings.Contains(ops.all(), "iptables -t nat -D WH_FAKEIP") || !strings.Contains(ops.all(), "ipset -exist del wd_list_x_4") {
		t.Fatalf("eviction left the kernel state:\n%s", ops.all())
	}
}

// A runtime stopped by a panic restart and then asked must not crash on its resolver map.
func TestFakeIPResolverMapAfterStop(t *testing.T) {
	s, _ := newTestFakeIPServer(t)
	s.stopFakeIP(context.Background(), false)
	s.fakeIP.pool, _ = fakeip.New(fakeip.Config{Prefix: netip.MustParsePrefix(pbr.FakeIPPrefix), Max: 8})
	fakeIPAsk(t, s, "after.a.example.com", 1)
}

func TestRcodeReplyKeepsTheQuestion(t *testing.T) {
	q, _ := fakeip.Query("x.example.com", 7, 1)
	r := rcodeReply(q, 5)
	name, qtype, err := fakeip.Question(r)
	if err != nil || name != "x.example.com" || qtype != 1 || r[2]&0x80 == 0 || r[3]&0x0f != 5 {
		t.Fatalf("reply %x: %q %d %v", r, name, qtype, err)
	}
}

// One client that fills the pool with one suffix's names, and keeps them fresh by asking again, does
// not shut out the rest: a name under another suffix still gets its mapping, at the cost of the crowded
// suffix's own oldest, whose kernel state goes with it.
func TestFakeIPAFullPoolStillTakesANameOfAnotherSuffix(t *testing.T) {
	s, ops := newTestFakeIPServer(t)
	for i := 0; i < 8; i++ {
		if _, rcode, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, fmt.Sprintf("r%d.a.example.com", i), 1)); rcode != 0 {
			t.Fatalf("filling the pool: rcode %d at name %d", rcode, i)
		}
	}
	first, _ := s.fakeIP.pool.ByName("r0.a.example.com")
	addrs, rcode, _, _ := fakeip.AnswerAddrs(fakeIPAsk(t, s, "site.b.example.com", 1))
	if rcode != 0 || len(addrs) != 1 {
		t.Fatalf("a name of another suffix on a full pool: rcode %d %v", rcode, addrs)
	}
	if _, ok := s.fakeIP.pool.ByName("r0.a.example.com"); ok {
		t.Fatal("the crowded suffix kept all its names: nothing made the room")
	}
	if all := ops.all(); !strings.Contains(all, "iptables -t nat -D WH_FAKEIP") || !strings.Contains(all, "ipset -exist del wd_list_x_4 "+first.Fake.String()) {
		t.Fatalf("the evicted mapping's kernel state was not dropped:\n%s", all)
	}
	if s.fakeIP.pool.Len() != 8 {
		t.Fatalf("pool holds %d, want 8", s.fakeIP.pool.Len())
	}
}
