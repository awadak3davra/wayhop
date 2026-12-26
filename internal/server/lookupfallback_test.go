package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/dnsfwd"
	"wayhop/internal/store"
)

// dnsReply answers query with rcode and, for a name that exists, one A record.
func dnsReply(query []byte, rcode byte, ip string) []byte {
	end := 12
	for query[end] != 0 {
		end += 1 + int(query[end])
	}
	end += 5
	msg := append([]byte(nil), query[:end]...)
	msg[2], msg[3] = 0x81, 0x80|rcode
	binary.BigEndian.PutUint16(msg[6:], 0)
	binary.BigEndian.PutUint16(msg[8:], 0)
	binary.BigEndian.PutUint16(msg[10:], 0)
	if rcode == 0 && binary.BigEndian.Uint16(query[end-4:]) == 1 {
		binary.BigEndian.PutUint16(msg[6:], 1)
		msg = append(msg, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
		msg = append(msg, net.ParseIP(ip).To4()...)
	}
	return msg
}

// fakeDoH is an encrypted resolver that answers every name with ip after slow, or fails.
type fakeDoH struct {
	ip    string
	fail  bool
	slow  time.Duration
	asked atomic.Int32
}

func (d *fakeDoH) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	d.asked.Add(1)
	select {
	case <-time.After(d.slow):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if d.fail {
		return nil, errors.New("no route")
	}
	return dnsReply(query, 0, d.ip), nil
}
func (d *fakeDoH) Close() error { return nil }

// routerDNS is the router's own resolver on a real socket: rcode < 0 keeps silent.
func routerDNS(t *testing.T, rcode *atomic.Int32) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if rc := rcode.Load(); rc >= 0 {
				_, _ = pc.WriteTo(dnsReply(buf[:n], byte(rc), "192.0.2.10"), from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func lookupBed(t *testing.T, rcode int32, doh ...*fakeDoH) (*Server, *net.Resolver, *atomic.Int32) {
	t.Helper()
	var rc atomic.Int32
	rc.Store(rcode)
	addr := routerDNS(t, &rc)
	s := &Server{cfg: &config.Config{}}
	s.lookups.wait = 50 * time.Millisecond
	for _, d := range doh {
		s.lookups.resolvers = append(s.lookups.resolvers, dnsfwd.Exchanger(d))
	}
	return s, &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return s.dialLookup(ctx, network, addr)
	}}, &rc
}

func lookupOne(t *testing.T, r *net.Resolver, ctx context.Context, name string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		return "", err
	}
	return ips[0].String(), nil
}

// The provider drops plain DNS: the router's resolver never answers, and WayHop still finds its own
// download hosts. Once the router answers again, its answer is the one used.
func TestLookupFallbackWhenTheRouterIsSilent(t *testing.T) {
	doh := &fakeDoH{ip: "192.0.2.77"}
	s, r, rc := lookupBed(t, -1, doh)
	if got, err := lookupOne(t, r, context.Background(), "lists.example.com."); err != nil || got != "192.0.2.77" {
		t.Fatalf("lookup with a silent router = %q, %v", got, err)
	}
	if s.lookups.headStart(time.Now()) != 0 || !s.lookups.using {
		t.Error("the silence was not remembered: every lookup would wait for it again")
	}
	if s.lookups.headStart(time.Now().Add(lookupSilentFor+time.Second)) == 0 {
		t.Error("the router is never given its time back")
	}
	rc.Store(0)
	s.lookups.silentUntil = time.Time{}
	if got, err := lookupOne(t, r, context.Background(), "lists.example.com."); err != nil || got != "192.0.2.10" {
		t.Fatalf("lookup after the router recovered = %q, %v", got, err)
	}
	if s.lookups.using {
		t.Error("still marked as answering instead of the router")
	}
}

// What the router answers stands: "no such name" (a blocked or a kill-switched name) is an answer,
// while SERVFAIL and REFUSED say it has nobody to ask.
func TestLookupFallbackRespectsTheRoutersAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rcode int32
		want  string
		asked bool
	}{
		{"answer", 0, "192.0.2.10", false},
		{"no such name", 3, "", false},
		{"servfail", 2, "192.0.2.77", true},
		{"refused", 5, "192.0.2.77", true},
	} {
		doh := &fakeDoH{ip: "192.0.2.77"}
		_, r, _ := lookupBed(t, tc.rcode, doh)
		got, err := lookupOne(t, r, context.Background(), "lists.example.com.")
		if got != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("%s: %q, %v", tc.name, got, err)
		}
		if asked := doh.asked.Load() > 0; asked != tc.asked {
			t.Errorf("%s: asked an encrypted resolver = %v", tc.name, asked)
		}
	}
}

// The cases in which nobody else may be asked, however silent the router is.
func TestLookupFallbackStaysHome(t *testing.T) {
	doh := &fakeDoH{ip: "192.0.2.77"}
	s, r, _ := lookupBed(t, 2, doh)
	for _, name := range []string{"nas.lan.", "nas.", "printer.local.", "10.in-addr.arpa."} {
		if got, err := lookupOne(t, r, context.Background(), name); err == nil {
			t.Errorf("%s resolved to %s", name, got)
		}
	}
	if _, err := lookupOne(t, r, context.WithValue(context.Background(), routerOnlyLookup{}, true), "a.example.com."); err == nil {
		t.Error("a check of the router's own DNS was answered by somebody else")
	}
	s.guardFormLive.Store(&coreGuardRecord{})
	if _, err := lookupOne(t, r, context.Background(), "b.example.com."); err == nil {
		t.Error("a lookup left while the core guard holds the kill switch")
	}
	if n := doh.asked.Load(); n != 0 {
		t.Errorf("encrypted resolvers were asked %d times", n)
	}
}

// With a kill switch in the running or the saved profile nothing is asked outside: a kill-switched name
// fails with SERVFAIL or silence while its tunnel is down, which looks like a router with nobody to ask.
func TestLookupFallbackHeldByAKillSwitch(t *testing.T) {
	doh := &fakeDoH{ip: "192.0.2.77"}
	s, r, rc := lookupBed(t, 2, doh)
	st, err := store.Open(filepath.Join(t.TempDir(), "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.store = st
	if got, err := lookupOne(t, r, context.Background(), "a.example.com."); err != nil || got != "192.0.2.77" {
		t.Fatalf("no kill switch: %q, %v", got, err)
	}
	asked := doh.asked.Load()
	p := awg31Profile()
	p.Groups[0].KillSwitch = true
	if err := st.Replace(p); err != nil {
		t.Fatal(err)
	}
	for _, rcode := range []int32{2, 5, -1} {
		rc.Store(rcode)
		if got, err := lookupOne(t, r, context.Background(), "b.example.com."); err == nil {
			t.Errorf("rcode %d: resolved to %s past the kill switch", rcode, got)
		}
	}
	if n := doh.asked.Load(); n != asked {
		t.Errorf("encrypted resolvers were asked %d more times", n-asked)
	}
}

// A zone the router serves itself or sends to a server of its own stays at the router.
func TestLookupFallbackKeepsHomeZones(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	oldConf, oldMasq := lookupResolvConf, lookupDnsmasqConf
	t.Cleanup(func() { lookupResolvConf, lookupDnsmasqConf = oldConf, oldMasq })
	lookupResolvConf = write("resolv.conf", "search flat.example dom\nnameserver 127.0.0.1\n")
	write("dnsmasq.conf.a", "# x\ndomain=house.example,10.77.0.0/24\nlocal=/attic/\nserver=/work.example/branch.example/10.77.0.53\nserver=/public.example/#\nserver=9.9.9.9\nserver=//10.77.0.53\n")
	lookupDnsmasqConf = []string{filepath.Join(dir, "dnsmasq.conf.*"), filepath.Join(dir, "missing")}
	doh := &fakeDoH{ip: "192.0.2.77"}
	s, r, _ := lookupBed(t, 2, doh)
	for _, name := range []string{"nas.dom.", "flat.example.", "tv.house.example.", "pc.attic.", "git.work.example.", "a.branch.example.", "fritz.box.", "nas.fritz.box."} {
		if got, err := lookupOne(t, r, context.Background(), name); err == nil {
			t.Errorf("%s was asked outside: %s", name, got)
		}
	}
	if n := doh.asked.Load(); n != 0 {
		t.Errorf("encrypted resolvers were asked %d times", n)
	}
	for _, name := range []string{"cdn.public.example.", "nothouse.example.", "box."} {
		_, err := lookupOne(t, r, context.Background(), name)
		if (err == nil) != (name != "box.") {
			t.Errorf("%s: %v", name, err)
		}
	}
	lookupResolvConf = write("resolv.conf", "search later.example\n")
	if z := s.lookups.homeZones(time.Now().Add(guardUpstreamsTTL + time.Second)); !slices.Contains(z, "later.example") || slices.Contains(z, "dom") {
		t.Errorf("the zones were not read again: %v", z)
	}
}

// One encrypted resolver out of reach does not end the lookup, and the one that worked is asked first
// the next time. With none in reach the router's own reply is the result.
func TestLookupFallbackTriesEveryResolver(t *testing.T) {
	dead, live := &fakeDoH{fail: true}, &fakeDoH{ip: "192.0.2.77"}
	s, r, _ := lookupBed(t, -1, dead, live)
	if got, err := lookupOne(t, r, context.Background(), "a.example.com."); err != nil || got != "192.0.2.77" {
		t.Fatalf("lookup = %q, %v", got, err)
	}
	before := dead.asked.Load()
	if _, err := lookupOne(t, r, context.Background(), "b.example.com."); err != nil {
		t.Fatal(err)
	}
	if s.lookups.good != 1 || dead.asked.Load() != before {
		t.Errorf("the resolver out of reach is still asked first (good = %d)", s.lookups.good)
	}
	_, r, _ = lookupBed(t, 2, dead)
	if _, err := lookupOne(t, r, context.Background(), "c.example.com."); err == nil || !strings.Contains(err.Error(), "server misbehaving") {
		t.Errorf("with nobody in reach: %v", err)
	}
}

// KeeneticOS writes "timeout:1" into resolv.conf: a try is over before the router's time alone is. The
// lookup must still be asked elsewhere, and still end at once when its caller gives up.
func TestLookupFallbackOutlivesAShortTry(t *testing.T) {
	doh := &fakeDoH{ip: "192.0.2.77", slow: 150 * time.Millisecond}
	s, _, _ := lookupBed(t, -1, doh)
	s.lookups.wait = 0 // the real head start, longer than the try
	silent := routerDNS(t, func() *atomic.Int32 { var v atomic.Int32; v.Store(-1); return &v }())
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		try, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		t.Cleanup(cancel)
		return s.dialLookup(try, network, silent)
	}}
	if got, err := lookupOne(t, r, context.Background(), "lists.example.com."); err != nil || got != "192.0.2.77" {
		t.Fatalf("lookup with a one-second try = %q, %v", got, err)
	}

	doh.slow = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	started := time.Now()
	if _, err := lookupOne(t, r, ctx, "other.example.com."); err == nil {
		t.Fatal("a cancelled lookup returned an answer")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("a cancelled lookup ended after %v", took)
	}
	// Home names keep the short try: nobody else can know them.
	started = time.Now()
	if _, err := lookupOne(t, r, context.Background(), "nas.lan."); err == nil {
		t.Fatal("nas.lan was answered")
	}
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("a home name waited %v", took)
	}
}

func TestLookupQueryName(t *testing.T) {
	q := append(make([]byte, 12), 3, 'W', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1)
	q[5] = 1
	if got := lookupQueryName(q); got != "www.example.com" {
		t.Errorf("name = %q", got)
	}
	for _, bad := range [][]byte{nil, q[:14], append(make([]byte, 12), 0xc0, 12)} {
		if got := lookupQueryName(bad); got != "" || !homeOnlyName(got) {
			t.Errorf("a broken query read as %q", got)
		}
	}
}
