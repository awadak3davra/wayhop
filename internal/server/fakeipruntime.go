package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/dnsfwd"
	"wayhop/internal/fakeip"
	"wayhop/internal/netdiag"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// fakeipruntime.go runs FakeIP for the routing lists that ask for it (RoutingList.FakeIP, KeeneticOS,
// routing mode fast). dnsmasq sends those lists' names to the resolver here (`server=/names/...` in
// the plane's dnsmasq file); it answers each name with an address of its own from pbr.FakeIPPrefix,
// puts that address into the list's resolver-fed set (the plane's MARK rule then marks it for the
// list's tunnel) and adds a DNAT from it to the real address that matches only that mark. Two sites on
// one CDN address are then routed apart, which the plain resolver-fed sets cannot do.
//
// The static half (the chain, its jumps from PREROUTING, the FORWARD refusal of anything still
// synthetic) is in the plane's authenticated program (pbr/fakeip_render.go). This file keeps the
// mappings: in RAM, in two data files the plane's netfilter hook restores after a firewall rebuild,
// and in a snapshot for a daemon restart.
//
// The real address is asked through the list's own device, so a CDN answers for the tunnel's region,
// and only a public unicast address is taken: a listed name that answers with a LAN address cannot turn
// the DNAT into a way to the router or the LAN. A synthetic address is never answered without its rule.

const (
	fakeIPPort       = 5359
	fakeIPAnswerTTL  = 300
	fakeIPRealMaxAge = 5 * time.Minute
	fakeIPTick       = 5 * time.Second
	fakeIPResync     = time.Minute
)

// FakeIPDNS is the resolver as dnsmasq names a server.
var FakeIPDNS = "127.0.0.1#" + strconv.Itoa(fakeIPPort)

// fakeIPState is the base path of the data files the hook restores (pbr.FakeIPNatFile/FakeIPSetFile),
// fakeIPSnapshot the mappings for a daemon restart. RAM; variables for tests.
var (
	fakeIPState    = "/tmp/wayhop/fakeip"
	fakeIPSnapshot = "/tmp/wayhop/fakeip.map"
)

// fakeIPRealResolvers are asked for a name's real address, through the list's device.
var fakeIPRealResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

type fakeIPZone struct {
	name   string // the plan's zone name
	set4   string // its resolver-fed IPv4 set
	device string // the device its egress leaves by now
	mark   string // the zone's fwmark and the plan's mask, as the DNAT rule matches them
	mask   string
}

type fakeIPSuffix struct{ suffix, zone string }

// fakeIPRule is one installed mapping: its DNAT target and mark, and the set holding the address.
type fakeIPRule struct {
	real       netip.Addr
	mark, mask string
	set        string
}

// fakeIPKernelOps is what the runtime does to the kernel; a seam for tests.
type fakeIPKernelOps interface {
	program(ctx context.Context, body string) error
}

type fakeIPRuntime struct {
	mu        sync.Mutex // guards the fields below; never held across a DNS exchange
	pool      *fakeip.Pool
	srv       *dnsfwd.Server
	key       string
	zones     map[string]fakeIPZone
	suffixes  []fakeIPSuffix // longest suffix first
	resolvers map[string]*dnsfwd.Server
	realAt    map[string]time.Time
	rules     map[netip.Addr]fakeIPRule
	ops       fakeIPKernelOps
	err       string
	lastSync  time.Time
	dirty     bool
	evicted   []fakeip.Entry // removed by the pool, still in the kernel until dropLocked
	kick      chan struct{}
	kickOnce  sync.Once
	// newTokens/newAt: the budget for new mappings (takeNewMappingLocked).
	newTokens float64
	newAt     time.Time
}

const (
	fakeIPNewPerSecond = 20  // sustained new names per second
	fakeIPNewBurst     = 200 // a page load's worth of fresh names at once
)

// takeNewMappingLocked spends one new-mapping token, refilled at fakeIPNewPerSecond up to fakeIPNewBurst.
func (r *fakeIPRuntime) takeNewMappingLocked(now time.Time) bool {
	if r.newAt.IsZero() {
		r.newTokens, r.newAt = fakeIPNewBurst, now
	}
	if elapsed := now.Sub(r.newAt).Seconds(); elapsed > 0 {
		r.newTokens += elapsed * fakeIPNewPerSecond
		if r.newTokens > fakeIPNewBurst {
			r.newTokens = fakeIPNewBurst
		}
		r.newAt = now
	}
	if r.newTokens < 1 {
		return false
	}
	r.newTokens--
	return true
}

// refundNewMappingLocked gives back the token of a name that ended without the work the budget is
// for: it does not exist, it has no public address, the pool refused it. Kept spent, such names were
// the cheapest way to switch FakeIP off for the whole LAN: some twenty queries a second for names
// that do not exist under any listed suffix held the bucket empty, and every other client's first
// query for a new name was refused for as long as that went on.
func (r *fakeIPRuntime) refundNewMappingLocked() {
	if r.newTokens < fakeIPNewBurst {
		r.newTokens++
	}
}

func (r *fakeIPRuntime) kickChan() chan struct{} {
	r.kickOnce.Do(func() { r.kick = make(chan struct{}, 1) })
	return r.kick
}

// kickFakeIP asks the loop to reconcile now: an Apply that just installed a plane with a FakeIP list
// has dnsmasq sending names to the resolver already, and a 5 s tick would answer them SERVFAIL.
func (s *Server) kickFakeIP() {
	select {
	case s.fakeIP.kickChan() <- struct{}{}:
	default:
	}
}

// fakeIPWanted is what the applied plane calls for. teardown is true only when the applied plane has
// no FakeIP list (or routing is off): a plane that cannot be read this moment leaves things as they are.
func (s *Server) fakeIPWanted(ctx context.Context) (zones map[string]fakeIPZone, suffixes []fakeIPSuffix, ops fakeIPKernelOps, want, teardown bool) {
	if platform.Detect() != platform.Keenetic || s.config().Demo {
		return nil, nil, nil, false, false
	}
	if s.routingIsOff() {
		return nil, nil, nil, false, true
	}
	k := s.kernelBaseline()
	if k == nil {
		// A settled plan without a kernel plane (tun or mixed mode, no lists) has no FakeIP either; an
		// unknown one leaves things as they are.
		base := s.supervisedBaseline()
		settled := base != nil && base.Materialization.known() && base.Materialization.Kernel.Action != ExecutionEnsurePresent
		return nil, nil, nil, false, settled
	}
	io := pbr.IpsetOptions{DynamicDomainSets: k.Ipset.DynamicDomainSets, FakeIPDNS: k.Ipset.FakeIPDNS, FakeIPState: k.Ipset.FakeIPState, LANIfaces: k.Ipset.LANIfaces}
	if !k.Plan.FakeIPOn(io) {
		return nil, nil, nil, false, true
	}
	adapter, err := newExactKeeneticKernelAdapter(*k.Ipset)
	if err != nil {
		return nil, nil, nil, false, false
	}
	live, _ := s.liveTableDefaults(ctx, false)
	egress := map[string]pbr.Egress{}
	for _, e := range k.Plan.Egresses {
		egress[e.Tag] = e
	}
	zones = map[string]fakeIPZone{}
	for _, z := range k.Plan.Zones {
		if !z.FakeIP || len(z.Domains) == 0 {
			continue
		}
		mark, mask, ok := k.Plan.FakeIPZoneMark(z.Name)
		if !ok {
			continue
		}
		e := egress[z.EgressTag]
		device := e.Iface
		if e.Table != 0 && live[e.Table] != "" {
			device = live[e.Table]
		}
		zones[z.Name] = fakeIPZone{name: z.Name, set4: io.DynamicSetName(z.Name, "4"), device: device, mark: mark, mask: mask}
		for _, d := range z.Domains {
			suffixes = append(suffixes, fakeIPSuffix{suffix: strings.ToLower(strings.TrimSuffix(d, ".")), zone: z.Name})
		}
	}
	if len(zones) == 0 {
		return nil, nil, nil, false, true
	}
	sort.Slice(suffixes, func(i, j int) bool {
		if len(suffixes[i].suffix) != len(suffixes[j].suffix) {
			return len(suffixes[i].suffix) > len(suffixes[j].suffix)
		}
		return suffixes[i].suffix < suffixes[j].suffix
	})
	return zones, suffixes, fakeIPAdapterOps{adapter: adapter, artifact: *k.Ipset}, true, false
}

type fakeIPAdapterOps struct {
	adapter  *exactKeeneticKernelAdapter
	artifact executionKernelIpsetArtifactV1
}

func (o fakeIPAdapterOps) program(ctx context.Context, body string) error {
	// set -e: a program's status is its first failure, not its last command's.
	return o.adapter.runProgram(ctx, o.artifact, "set -e\n"+body)
}

// FakeIPLoop keeps the FakeIP resolver and its mappings matching the applied plane.
func (s *Server) FakeIPLoop(ctx context.Context) {
	t := time.NewTicker(fakeIPTick)
	defer t.Stop()
	defer s.stopFakeIP(context.Background(), false)
	kick := s.fakeIP.kickChan()
	force := false
	for {
		if s.reconcileFakeIP(ctx, force) {
			force = false
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
			// An Apply ran the plane's program: its restore may have raced a runtime write, so the
			// whole state goes back now rather than at the next periodic resync.
			force = true
		}
	}
}

// reconcileFakeIP reports false when an Apply held applyMu and nothing was done: the Apply's own
// program writes the same chain and sets, and iptables 1.4 has no lock to wait on.
func (s *Server) reconcileFakeIP(ctx context.Context, force bool) bool {
	if !s.applyMu.TryLock() {
		return false
	}
	defer s.applyMu.Unlock()
	zones, suffixes, ops, want, teardown := s.fakeIPWanted(ctx)
	r := &s.fakeIP
	if !want {
		if teardown {
			r.mu.Lock()
			active := r.srv != nil || r.pool != nil
			r.mu.Unlock()
			if active {
				s.stopFakeIP(ctx, true)
			}
		}
		return true
	}
	key := fakeIPKey(zones)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.zones, r.suffixes, r.ops = zones, suffixes, ops
	if force {
		r.lastSync = time.Time{}
	}
	if r.pool == nil {
		pool, err := fakeip.New(fakeip.Config{Prefix: netip.MustParsePrefix(pbr.FakeIPPrefix), OnEvict: r.evictLater, Start: fakeIPRandomStart(),
			MinEvictAge: 2 * fakeIPAnswerTTL * time.Second, // clients may cache an answer for its TTL
			Parent:      r.suffixOfLocked})
		if err != nil {
			r.err = err.Error()
			return true
		}
		r.pool, r.realAt, r.rules = pool, map[string]time.Time{}, map[netip.Addr]fakeIPRule{}
		if f, err := os.Open(fakeIPSnapshot); err == nil {
			n, skipped, _ := pool.Load(f)
			f.Close()
			log.Printf("fakeip: restored %d mappings (%d skipped)", n, skipped)
		}
		r.lastSync = time.Time{}
	}
	if r.key != key {
		r.closeResolversLocked()
		r.key = key
		r.lastSync = time.Time{} // devices or marks changed: put the whole state back
	}
	if r.srv == nil {
		srv, err := dnsfwd.New(dnsfwd.Config{
			Listen: net.JoinHostPort("127.0.0.1", strconv.Itoa(fakeIPPort)),
			// Never asked: the handler answers every query.
			Upstreams: []dnsfwd.Upstream{{Tag: "unused", Type: "udp", Addr: "127.0.0.1:9"}},
			Handler:   s.fakeIPHandle,
		})
		if err == nil {
			err = srv.Start()
		}
		if err != nil {
			if r.err != err.Error() {
				log.Printf("fakeip: resolver cannot start on port %d: %v", fakeIPPort, err)
			}
			r.err = err.Error()
			return true
		}
		r.srv, r.err = srv, ""
		log.Printf("fakeip: resolver on 127.0.0.1:%d for %d lists", fakeIPPort, len(zones))
	}
	r.pool.Expire() // each expired mapping reaches evictLater
	r.flushEvictedLocked(ctx)
	if time.Since(r.lastSync) >= fakeIPResync {
		if err := r.syncLocked(ctx); err != nil {
			r.err = "kernel: " + err.Error()
			log.Printf("fakeip: kernel resync: %v", err)
		} else {
			r.lastSync, r.err = time.Now(), ""
		}
	}
	if r.dirty {
		r.saveLocked()
	}
	return true
}

// fakeIPRandomStart picks where a fresh pool starts handing out: after a teardown clients may still
// cache fakes of the old pool, and a pool restarting at the first address would give them to other names.
func fakeIPRandomStart() netip.Addr {
	p := netip.MustParsePrefix(pbr.FakeIPPrefix)
	var b [4]byte
	_, _ = rand.Read(b[:])
	size := uint32(1) << (32 - p.Bits())
	base := p.Addr().As4()
	off := binary.BigEndian.Uint32(b[:]) % size
	binary.BigEndian.PutUint32(b[:], binary.BigEndian.Uint32(base[:])+off)
	return netip.AddrFrom4(b) // the pool falls back to its first address for the network or broadcast
}

func fakeIPKey(zones map[string]fakeIPZone) string {
	names := make([]string, 0, len(zones))
	for n, z := range zones {
		names = append(names, n+"="+z.set4+"@"+z.device+"/"+z.mark)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// evictLater is the pool's eviction callback. The pool calls it outside its own lock but under r.mu
// (Assign at the cap, Expire), so the kernel removal is left to flushEvictedLocked.
func (r *fakeIPRuntime) evictLater(e fakeip.Entry) {
	r.evicted = append(r.evicted, e)
}

// fakeIPHandle answers one query the dnsmasq chain sent here. r.mu is taken for the bookkeeping only,
// never across the exchange with the tunnel's resolver, so one dead tunnel does not hold up the rest.
func (s *Server) fakeIPHandle(ctx context.Context, query []byte) ([]byte, bool) {
	name, qtype, err := fakeip.Question(query)
	if err != nil {
		return rcodeReply(query, 1), true
	}
	r := &s.fakeIP
	// The lock is let go by one deferred call, whatever part of the function holds it: the caller
	// (dnsfwd) recovers a panic, and a lock left held would stop every FakeIP answer and, through the
	// reconcile that waits for it with the Apply lock in hand, every Apply.
	locked := false
	lock := func() { r.mu.Lock(); locked = true }
	unlock := func() { locked = false; r.mu.Unlock() }
	defer func() {
		if locked {
			unlock()
		}
	}()
	lock()
	zone, ok := r.zoneForLocked(name)
	if !ok || r.pool == nil {
		unlock()
		return rcodeReply(query, 5), true
	}
	res := r.resolverLocked(zone.device)
	switch qtype {
	case 1: // A, below
	case 28, 64, 65, 255: // AAAA, SVCB, HTTPS, ANY: their address hints would bypass the list's IPv4 routing
		unlock()
		reply, _, err := fakeip.Answer(query, netip.Addr{}, fakeIPAnswerTTL)
		if err != nil {
			return rcodeReply(query, 2), true
		}
		return reply, true
	default:
		// Anything else is answered as it is, through the list's device.
		unlock()
		if res == nil {
			return rcodeReply(query, 2), true
		}
		reply, err := res.Resolve(ctx, query)
		if err != nil {
			return rcodeReply(query, 2), true
		}
		return reply, true
	}
	// A new name costs a lookup through the tunnel, a kernel program and a rewrite of the hook's files,
	// all under r.mu: one client asking random names under a wildcard suffix stalls every other answer.
	// New mappings are budgeted; a known name is always answered.
	// charged: this query took a token. It is given back unless the query gets as far as the kernel
	// program (refundNewMappingLocked).
	charged := false
	if _, known := r.pool.ByName(name); !known {
		if !r.takeNewMappingLocked(time.Now()) {
			unlock()
			return rcodeReply(query, 2), true
		}
		charged = true
	}
	e, created, _ := r.pool.Assign(name, zone.name)
	r.flushEvictedLocked(ctx)
	need := e.Fake.IsValid() && (created || len(e.Real) == 0 || time.Since(r.realAt[e.Name]) > fakeIPRealMaxAge)
	if charged && !e.Fake.IsValid() {
		r.refundNewMappingLocked() // a name the pool does not take, or a pool with no room
	}
	unlock()
	if !e.Fake.IsValid() {
		return rcodeReply(query, 2), true
	}

	var real []netip.Addr
	rcode := 0
	if need {
		real, rcode = resolveReal(ctx, res, e.Name)
	}

	lock()
	programmed := false
	defer func() {
		if charged && !programmed {
			r.refundNewMappingLocked()
		}
	}()
	if r.pool == nil {
		return rcodeReply(query, 2), true
	}
	// The zones may have changed while the lock was released: install by the current ones.
	if zone, ok = r.zoneForLocked(name); !ok {
		return rcodeReply(query, 5), true
	}
	if need {
		if len(real) > 0 {
			e, _ = r.pool.SetReal(e.Name, real)
			r.realAt[e.Name] = time.Now()
		} else if cur, ok := r.pool.ByName(e.Name); !ok || len(cur.Real) == 0 {
			// Nothing to map to: no answer, a refusal, or only addresses that are not public.
			r.pool.Remove(e.Name)
			if rcode == 3 {
				return rcodeReply(query, 3), true
			}
			return rcodeReply(query, 2), true
		} else {
			e = cur // keep serving the known address when a refresh fails
		}
	} else if cur, ok := r.pool.ByName(e.Name); ok {
		e = cur
	}
	if len(e.Real) == 0 {
		return rcodeReply(query, 2), true
	}
	programmed = true // from here the kernel program runs: the work the token pays for
	if err := r.installLocked(ctx, zone, e); err != nil {
		log.Printf("fakeip: %s: %v", e.Name, err)
		r.err = "kernel: " + err.Error()
		if created {
			r.pool.Remove(e.Name)
			r.writeStateLocked() // the files were written ahead of the install
		}
		return rcodeReply(query, 2), true
	}
	r.dirty = true
	reply, _, err := fakeip.Answer(query, e.Fake, fakeIPAnswerTTL)
	if err != nil {
		return rcodeReply(query, 2), true
	}
	return reply, true
}

// suffixOfLocked is the listed suffix a name falls under: the share it counts in when the pool is full
// (fakeip.Config.Parent). The pool asks from Assign and Load, both of which run under r.mu.
func (r *fakeIPRuntime) suffixOfLocked(name string) string {
	for _, s := range r.suffixes {
		if name == s.suffix || strings.HasSuffix(name, "."+s.suffix) {
			return s.suffix
		}
	}
	return ""
}

func (r *fakeIPRuntime) zoneForLocked(name string) (fakeIPZone, bool) {
	for _, s := range r.suffixes {
		if name == s.suffix || strings.HasSuffix(name, "."+s.suffix) {
			z, ok := r.zones[s.zone]
			return z, ok
		}
	}
	return fakeIPZone{}, false
}

// resolverLocked is the resolver bound to device. A zone without a device has none: its names are
// never looked up unbound, which would send them in plaintext by the provider.
func (r *fakeIPRuntime) resolverLocked(device string) *dnsfwd.Server {
	if device == "" {
		return nil
	}
	if r.resolvers == nil {
		r.resolvers = map[string]*dnsfwd.Server{}
	}
	if res := r.resolvers[device]; res != nil {
		return res
	}
	var ups []dnsfwd.Upstream
	for _, a := range fakeIPRealResolvers {
		ups = append(ups, dnsfwd.Upstream{Tag: a, Type: "udp", Addr: a, Iface: device})
	}
	res, err := dnsfwd.New(dnsfwd.Config{Upstreams: ups, Control: fakeIPBind, CacheEntries: 512})
	if err != nil {
		return nil
	}
	r.resolvers[device] = res
	return res
}

// fakeIPBind binds the real-address lookups to their device; a variable so tests can run unbound.
var fakeIPBind = netdiag.BindToDevice

// resolveReal asks res for name's A records and keeps only public unicast IPv4 addresses.
func resolveReal(ctx context.Context, res *dnsfwd.Server, name string) ([]netip.Addr, int) {
	if res == nil {
		return nil, 2
	}
	var id [2]byte
	_, _ = rand.Read(id[:])
	q, err := fakeip.Query(name, binary.BigEndian.Uint16(id[:]), 1)
	if err != nil {
		return nil, 1
	}
	reply, err := res.Resolve(ctx, q)
	if err != nil {
		return nil, 2
	}
	addrs, rcode, _, err := fakeip.AnswerAddrs(reply)
	if err != nil {
		return nil, 2
	}
	var out []netip.Addr
	for _, a := range addrs {
		if fakeIPRoutableReal(a) {
			out = append(out, a)
		}
	}
	return out, rcode
}

var fakeIPNonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix(pbr.FakeIPPrefix),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// fakeIPRoutableReal reports a public unicast IPv4 address: the only kind a DNAT may point at.
func fakeIPRoutableReal(a netip.Addr) bool {
	if !a.Is4() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range fakeIPNonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

func (z fakeIPZone) rule(real netip.Addr) fakeIPRule {
	return fakeIPRule{real: real, mark: z.mark, mask: z.mask, set: z.set4}
}

func dnatSpec(fake netip.Addr, rule fakeIPRule) string {
	return fmt.Sprintf("%s -d %s/32 -m mark --mark %s/%s -j DNAT --to-destination %s", pbr.FakeIPChain, fake, rule.mark, rule.mask, rule.real)
}

// installLocked puts a mapping into the kernel: its address into the zone's set and the DNAT to its
// first real address for packets carrying the zone's mark. A mapping that moved to another zone or
// address leaves its old set entry and rule first.
func (r *fakeIPRuntime) installLocked(ctx context.Context, zone fakeIPZone, e fakeip.Entry) error {
	want := zone.rule(e.Real[0])
	have, ok := r.rules[e.Fake]
	if ok && have == want {
		return nil
	}
	var b strings.Builder
	if ok {
		fmt.Fprintf(&b, "iptables -t nat -D %s 2>/dev/null || true\n", dnatSpec(e.Fake, have))
		if have.set != want.set {
			fmt.Fprintf(&b, "ipset -exist del %s %s 2>/dev/null || true\n", have.set, e.Fake)
		}
	}
	fmt.Fprintf(&b, "ipset -exist add %s %s timeout %d\n", want.set, e.Fake, pbr.DynamicDomainTimeout)
	fmt.Fprintf(&b, "iptables -t nat -A %s\n", dnatSpec(e.Fake, want))
	// The data files first: a firewall rebuild between the install and the write replayed the old
	// files and erased the DNAT just added, while the answer went out with the fake.
	r.writeStateLocked()
	if err := r.ops.program(ctx, b.String()); err != nil {
		return err
	}
	r.rules[e.Fake] = want
	return nil
}

func (r *fakeIPRuntime) dropLocked(ctx context.Context, e fakeip.Entry) {
	delete(r.realAt, e.Name)
	have, ok := r.rules[e.Fake]
	if !ok {
		return
	}
	delete(r.rules, e.Fake)
	r.dirty = true
	if r.ops != nil {
		_ = r.ops.program(ctx, fmt.Sprintf("iptables -t nat -D %s 2>/dev/null || true\nipset -exist del %s %s 2>/dev/null || true\n",
			dnatSpec(e.Fake, have), have.set, e.Fake))
	}
	r.writeStateLocked()
}

func (r *fakeIPRuntime) flushEvictedLocked(ctx context.Context) {
	ev := r.evicted
	r.evicted = nil
	for _, e := range ev {
		r.dropLocked(ctx, e)
	}
}

// stateLocked is the whole mapping state as the two data files: the chain's rules for
// iptables-restore --noflush (one commit, the chain is never half filled) and the set members for
// ipset restore (one process for all of them).
func (r *fakeIPRuntime) stateLocked() (nat, sets string, rules map[netip.Addr]fakeIPRule) {
	var nb, sb strings.Builder
	nb.WriteString("*nat\n:" + pbr.FakeIPChain + " - [0:0]\n")
	rules = map[netip.Addr]fakeIPRule{}
	for _, e := range r.pool.Entries() {
		z, ok := r.zones[e.Group]
		if !ok || len(e.Real) == 0 {
			continue
		}
		rule := z.rule(e.Real[0])
		rules[e.Fake] = rule
		fmt.Fprintf(&nb, "-A %s\n", dnatSpec(e.Fake, rule))
		fmt.Fprintf(&sb, "add %s %s timeout %d -exist\n", rule.set, e.Fake, pbr.DynamicDomainTimeout)
	}
	nb.WriteString("COMMIT\n")
	return nb.String(), sb.String(), rules
}

// writeStateLocked keeps the hook's data files current.
func (r *fakeIPRuntime) writeStateLocked() {
	if r.pool == nil {
		return
	}
	nat, sets, _ := r.stateLocked()
	_ = os.MkdirAll(filepath.Dir(fakeIPState), 0o700)
	writeAtomic(pbr.FakeIPNatFile(fakeIPState), nat)
	writeAtomic(pbr.FakeIPSetFile(fakeIPState), sets)
}

func writeAtomic(path, content string) {
	tmp := path + ".tmp"
	if os.WriteFile(tmp, []byte(content), 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

// syncLocked puts the whole state back from the data files: two processes, whatever the count.
func (r *fakeIPRuntime) syncLocked(ctx context.Context) error {
	// Mappings of a list that is no longer a FakeIP list (switched off, renamed, deleted) go with their
	// DNAT and set member first: kept, a set the plain list still uses held the stale fake, and
	// switching FakeIP back on revived the old mapping without a fresh lookup. A zone change resets
	// lastSync, so this runs right after it.
	for _, e := range r.pool.Entries() {
		if _, ok := r.zones[e.Group]; !ok {
			r.dropLocked(ctx, e)
			r.pool.Remove(e.Name)
			r.dirty = true
		}
	}
	_, _, rules := r.stateLocked()
	r.writeStateLocked()
	nat, sets := pbr.FakeIPNatFile(fakeIPState), pbr.FakeIPSetFile(fakeIPState)
	if err := r.ops.program(ctx, fmt.Sprintf("iptables_restore --noflush < %s\nipset restore -! < %s\n", nat, sets)); err != nil {
		return err
	}
	r.rules = rules
	return nil
}

// stopFakeIP stops the resolver; teardown also takes the mappings out of the kernel (the applied
// plane no longer has a FakeIP list; its chain and jumps go with the plane's own teardown).
func (s *Server) stopFakeIP(ctx context.Context, teardown bool) {
	r := &s.fakeIP
	r.mu.Lock()
	srv := r.srv
	r.srv = nil
	r.closeResolversLocked()
	if teardown {
		if r.ops != nil && len(r.rules) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "iptables -t nat -F %s 2>/dev/null || true\n", pbr.FakeIPChain)
			for fake, rule := range r.rules {
				fmt.Fprintf(&b, "ipset -exist del %s %s 2>/dev/null || true\n", rule.set, fake)
			}
			_ = r.ops.program(ctx, b.String())
		}
		r.rules = map[netip.Addr]fakeIPRule{}
		r.pool, r.key = nil, ""
		r.zones, r.suffixes = nil, nil
		for _, p := range []string{fakeIPSnapshot, pbr.FakeIPNatFile(fakeIPState), pbr.FakeIPSetFile(fakeIPState)} {
			_ = os.Remove(p)
		}
	} else if r.dirty {
		r.saveLocked()
	}
	r.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
		log.Printf("fakeip: resolver stopped")
	}
}

func (r *fakeIPRuntime) closeResolversLocked() {
	for _, res := range r.resolvers {
		_ = res.Close()
	}
	r.resolvers = nil
}

func (r *fakeIPRuntime) saveLocked() {
	if r.pool == nil {
		return
	}
	var buf bytes.Buffer
	if err := r.pool.Save(&buf); err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(fakeIPSnapshot), 0o700)
	writeAtomic(fakeIPSnapshot, buf.String())
	r.dirty = false
}

// rcodeReply answers a query with an empty reply carrying rcode (FORMERR 1, SERVFAIL 2, NXDOMAIN 3,
// REFUSED 5): header and question kept, QR and RA set.
func rcodeReply(query []byte, rcode byte) []byte {
	if len(query) < 12 {
		return nil
	}
	end := 12
	if name, _, err := fakeip.Question(query); err == nil {
		end = 12 + 1 + 4 // the root name
		if name != "" {
			end = 12 + len(name) + 2 + 4
		}
		if end > len(query) {
			end = 12
		}
	}
	out := append([]byte(nil), query[:end]...)
	out[2] = out[2]&0x01 | 0x80
	out[3] = 0x80 | rcode&0x0f
	qd := uint16(0)
	if end > 12 {
		qd = 1
	}
	binary.BigEndian.PutUint16(out[4:6], qd)
	binary.BigEndian.PutUint16(out[6:8], 0)
	binary.BigEndian.PutUint16(out[8:10], 0)
	binary.BigEndian.PutUint16(out[10:12], 0)
	return out
}

// fakeIPStatus is the runtime's state for the DNS page.
func (s *Server) fakeIPStatus() map[string]any {
	r := &s.fakeIP
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]any{"running": r.srv != nil, "lists": len(r.zones)}
	if r.pool != nil {
		out["mappings"] = r.pool.Len()
	}
	if r.err != "" {
		out["error"] = r.err
	}
	return out
}
