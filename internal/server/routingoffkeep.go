package server

import (
	"context"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// routingoffkeep.go keeps the kill switch's hold current while routing is switched off
// (routingoffhold.go).
//
// The hold blocks what was known when routing went off. Three things would wear it away:
//
//   - Names resolved afterwards. While routing is on, a kill-switched name's answers go into the
//     plane's sets as the resolver gives them (KeeneticOS: dnsmasq's ipset feed), or the daemon learns
//     them from the core's connections (OpenWrt). Routing off takes both away: the LAN asks the
//     router's own resolver, and the core is stopped.
//   - On KeeneticOS, an access policy or an interface added afterwards: its traffic would be routed ahead
//     of the backstop's rules, or by none of them (offKeepRules).
//   - On OpenWrt, the learned addresses' timeouts: nothing renewed them, and a day later the guard let
//     them go.
//
// So while the hold stands the daemon asks the router's own resolver (127.0.0.1:53, the one the LAN
// uses with routing off) for the kill-switched lists' names, a bounded batch per pass in turn, and
// adds the answers: to the backstop's table on KeeneticOS (added, never taken away, like the rest of
// the hold, within the table's cap, and to the learned file, so a reboot puts them back), to the
// lists' sets in the guard on OpenWrt (whose own file does the same), where every address already
// held is renewed as well. Asking the resolver the devices ask means sharing its cache: a device that resolved a name
// got the answer the daemon gets, for as long as that answer lives.
//
// What is left: a connection a device opens between its answer and the next pass that asks for the
// same name (up to offKeepEvery for a list of up to offKeepQueries names, a multiple of it for a
// longer one) leaves by the provider; a name under a listed one is asked only as "www." of it, so
// cdn.example.com under example.com is held only once some other path learned it; the names past
// offKeepMaxNames, and a KeeneticOS remote list's names, are not asked.
//
// Cost: at most offKeepQueries DNS queries a pass, offKeepParallel at a time, each bounded by
// offKeepQueryTimeout; then one route sync (KeeneticOS) or one nft transaction (OpenWrt), and only for
// what is new. The query list is built once per configuration. Nothing more is written to flash than
// the learned file's writer already writes.

const (
	offKeepEvery        = 15 * time.Second
	offKeepQueries      = 64
	offKeepParallel     = 4
	offKeepQueryTimeout = 2 * time.Second
	// offKeepMaxNames bounds the names asked in turn (each is asked as itself and as "www." of it).
	offKeepMaxNames = 4096
	// offKeepLogEvery is the least time between two log lines about a failed pass.
	offKeepLogEvery = 5 * time.Minute
)

// offKeepQuery is one name to ask and where its answers go: the zone's two sets on KeeneticOS, the
// name set's base name (set4) on OpenWrt.
type offKeepQuery struct {
	name       string
	set4, set6 string
}

// offKeepState is the walk through the names, kept per configuration.
type offKeepState struct {
	mu      sync.Mutex
	source  string // the revision the queries are of
	queries []offKeepQuery
	cursor  int
	said    bool      // the walk was logged for this source
	failLog time.Time // when a failed pass was last logged
	// KeeneticOS: what the learned file holds (read once per source) and the answers added to the
	// table since, which the file's writer adds to it (offKeepFile).
	filed map[offKeepFiled]bool
	extra []ksEntry
}

// offKeepFiled is one entry of the learned file, timeouts aside.
type offKeepFiled struct {
	set string
	p   netip.Prefix
}

// offKeepFiledTTL is the timeout an answer is filed with: what a plane's hook restores it with after a
// reboot once routing is on again (the hold itself keeps it whatever the timeout).
const offKeepFiledTTL = 86400

// offKeepLookup asks the router's own resolver; tests replace it.
var offKeepLookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, "127.0.0.1:53")
	}}
	// Rooted: never tried under resolv.conf's search domains.
	return r.LookupNetIP(ctx, "ip", name+".")
}

// offKeepLoop runs the passes until ctx ends.
func (s *Server) offKeepLoop(ctx context.Context) {
	t := time.NewTicker(offKeepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.offKeepOnce(ctx)
		}
	}
}

// offKeepSource is the revision whose plane the hold stands for, nil when there is no hold to keep.
func (s *Server) offKeepSource() *appliedRevision {
	if s == nil || s.config().Demo {
		return nil
	}
	off := s.routingOffRecord()
	if off == nil || !off.KillSwitchHeld {
		return nil
	}
	return killSwitchOffHoldRev(off.runRevs(s.committedRevision())...)
}

// offKeepOnce is one pass.
func (s *Server) offKeepOnce(ctx context.Context) {
	rev := s.offKeepSource()
	k := (*executionKernelArtifactV1)(nil)
	if rev != nil {
		kk := rev.Materialization.Kernel
		k = &kk
	}
	if k == nil || (k.Ipset == nil && !s.ksNamesEnabled()) {
		s.offKeep.mu.Lock()
		s.offKeep.source, s.offKeep.queries, s.offKeep.cursor, s.offKeep.said = "", nil, 0, false
		s.offKeep.filed, s.offKeep.extra = nil, nil
		s.offKeep.mu.Unlock()
		return
	}
	if k.Ipset != nil {
		s.offKeepRules(ctx, rev, *k)
	}
	batch := s.offKeepBatch(rev, *k)
	var answers []offKeepAnswer
	if len(batch) > 0 {
		answers = offKeepResolve(ctx, batch)
	}
	if ctx.Err() != nil || k.Ipset != nil && len(answers) == 0 {
		return // KeeneticOS: nothing to add (OpenWrt renews what it holds every pass)
	}
	// Under applyMu, and only if the hold still stands for the same plane: switching routing on
	// releases it under the same lock, and a pass must not add to a table or guard that went.
	if !s.applyMu.TryLock() {
		return // an Apply or the switch is at work: the next pass asks again
	}
	defer s.applyMu.Unlock()
	if cur := s.offKeepSource(); cur == nil || cur.Rev != rev.Rev {
		return
	}
	var err error
	if k.Ipset != nil {
		err = s.offKeepBackstop(ctx, *k, answers)
	} else {
		s.offKeepGuard(ctx, *k, answers)
	}
	if err != nil {
		st := &s.offKeep
		st.mu.Lock()
		quiet := !st.failLog.IsZero() && time.Since(st.failLog) < offKeepLogEvery
		if !quiet {
			st.failLog = time.Now()
		}
		st.mu.Unlock()
		if !quiet {
			log.Printf("routing off: the kill switch hold was not brought up to date: %v", err)
		}
	}
}

// offKeepRules keeps the KeeneticOS hold's rules ahead of a policy NDM adds and on an interface that
// comes up while routing is off, and its boot hook in step with them.
func (s *Server) offKeepRules(ctx context.Context, rev *appliedRevision, k executionKernelArtifactV1) {
	if !s.applyMu.TryLock() {
		return
	}
	defer s.applyMu.Unlock()
	if cur := s.offKeepSource(); cur == nil || cur.Rev != rev.Rev {
		return
	}
	if !s.keepOffHoldRules(ctx, k.Plan, *k.Ipset) {
		return
	}
	if err := s.syncOffHoldHook(k.Plan, *k.Ipset); err != nil {
		log.Printf("routing off: the kill switch hold's boot hook was not brought up to date: %v", err)
	}
}

// offKeepBatch is the next offKeepQueries names in turn; the list is built when the source changes.
func (s *Server) offKeepBatch(rev *appliedRevision, k executionKernelArtifactV1) []offKeepQuery {
	st := &s.offKeep
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.source != rev.Rev {
		st.source, st.queries, st.cursor, st.said = rev.Rev, offKeepQueriesOf(rev, k), 0, false
		st.filed, st.extra = nil, nil
	}
	if !st.said {
		st.said = true
		if len(st.queries) > 0 {
			log.Printf("routing off: the kill switch hold asks the router's resolver for %d kill-switched name(s), %d every %s, and holds the answers", len(st.queries), min(offKeepQueries, len(st.queries)), offKeepEvery)
		}
	}
	if len(st.queries) == 0 {
		return nil
	}
	n := min(offKeepQueries, len(st.queries))
	batch := make([]offKeepQuery, 0, n)
	for i := 0; i < n; i++ {
		batch = append(batch, st.queries[(st.cursor+i)%len(st.queries)])
	}
	st.cursor = (st.cursor + n) % len(st.queries)
	return batch
}

// offKeepQueriesOf is the names the hold for k asks, in plan order, up to offKeepMaxNames.
func offKeepQueriesOf(rev *appliedRevision, k executionKernelArtifactV1) []offKeepQuery {
	var out []offKeepQuery
	names := 0
	add := func(d, set4, set6 string) {
		if names >= offKeepMaxNames || !offKeepAskable(d) {
			return
		}
		names++
		out = append(out, offKeepQuery{d, set4, set6})
		if !strings.HasPrefix(d, "www.") && len(d) <= 249 {
			out = append(out, offKeepQuery{"www." + d, set4, set6})
		}
	}
	if k.Plan == nil {
		return nil
	}
	if k.Ipset != nil {
		for _, bn := range k.Plan.KillSwitchBackstopNames(keeneticKillSwitchOptions(*k.Ipset)) {
			for _, d := range bn.Domains {
				add(d, bn.Set4, bn.Set6)
			}
		}
		return out
	}
	off := k.Plan.KillSwitchOffPlan()
	if off == nil || rev.Desired == nil {
		return nil
	}
	for _, ns := range off.GuardNameSets {
		for _, d := range guardSetNames(&rev.Desired.Profile, ns) {
			add(d, ns.Set, "")
		}
	}
	return out
}

// guardSetNames is the names of a name set's list or rule.
func guardSetNames(p *model.Profile, ns pbr.GuardNameSet) []string {
	switch ns.Kind {
	case pbr.ZoneFromList:
		for _, rl := range p.RoutingLists {
			if rl.ID == ns.ID {
				return pbr.DomainNames(listNameEntries(rl))
			}
		}
	case pbr.ZoneFromRule:
		for _, r := range p.Rules {
			if r.ID == ns.ID {
				return pbr.DomainNames(append(append([]string(nil), r.Domain...), r.DomainSuffix...))
			}
		}
	}
	return nil
}

// offKeepAskable: a plain host name, nothing a resolver would read as something else.
func offKeepAskable(d string) bool {
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// offKeepAnswer is one address a query was answered with.
type offKeepAnswer struct {
	q    offKeepQuery
	addr netip.Addr
}

// offKeepResolve asks every query of the batch, offKeepParallel at a time. A name that fails is
// skipped: it is asked again on the next round.
func offKeepResolve(ctx context.Context, batch []offKeepQuery) []offKeepAnswer {
	var (
		mu  sync.Mutex
		out []offKeepAnswer
		wg  sync.WaitGroup
	)
	sem := make(chan struct{}, offKeepParallel)
	for _, q := range batch {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			qctx, cancel := context.WithTimeout(ctx, offKeepQueryTimeout)
			addrs, err := offKeepLookup(qctx, q.name)
			cancel()
			if err != nil {
				return
			}
			mu.Lock()
			for _, a := range addrs {
				out = append(out, offKeepAnswer{q, a.Unmap()})
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// offKeepBackstop adds the answers to the KeeneticOS backstop's table, added only.
func (s *Server) offKeepBackstop(ctx context.Context, k executionKernelArtifactV1, answers []offKeepAnswer) error {
	bypass := planBypass(k.Plan)
	bySet := map[string][]netip.Prefix{}
	for _, an := range answers {
		if !learnableAddr(an.addr, bypass) {
			continue
		}
		set := an.q.set4
		if an.addr.Is6() {
			set = an.q.set6
		}
		bySet[set] = append(bySet[set], netip.PrefixFrom(an.addr, an.addr.BitLen()))
	}
	if len(bySet) == 0 {
		return nil
	}
	io := keeneticKillSwitchOptions(*k.Ipset)
	if s.ksb.pref != 0 {
		io.BackstopPref = s.ksb.pref
	}
	// What the table holds already counts against the cap: the hold only ever adds, so a cap counted
	// over this pass's answers alone would let the table grow past it pass after pass. (The boot hold's
	// broad routes are not the hold's own: they go with releaseHold.)
	s.ksb.mu.Lock()
	fromKernel := s.ksb.installed == nil
	held := make([]netip.Prefix, 0, len(s.ksb.installed))
	for p := range s.ksb.installed {
		if !slices.Contains(ksHold, p) {
			held = append(held, p)
		}
	}
	s.ksb.mu.Unlock()
	first := true
	read := func(_ context.Context, set string) ([]netip.Prefix, error) {
		got := bySet[set]
		if first {
			first = false
			got = append(append([]netip.Prefix(nil), held...), got...)
		}
		return got, nil
	}
	if err := s.ksb.sync(ctx, k.Plan, io, read, ksBackstopMax(s.config()), true, fromKernel); err != nil {
		return err
	}
	s.offKeepFile(bySet)
	return nil
}

// offKeepFile adds the answers the table now holds to the learned file, so that a reboot while
// routing is still off puts them back as well: a device keeps an answer it got across the router's
// reboot, and the resolver, its cache gone, may answer the next ask differently. The file's writer
// writes at most hourly, as it does while routing is on.
func (s *Server) offKeepFile(bySet map[string][]netip.Prefix) {
	var add []offKeepFiled
	s.ksb.mu.Lock()
	for set, ps := range bySet {
		for _, p := range ps {
			if s.ksb.installed[p] {
				add = append(add, offKeepFiled{set, p})
			}
		}
	}
	s.ksb.mu.Unlock()
	if len(add) == 0 {
		return
	}
	st := &s.offKeep
	st.mu.Lock()
	if st.filed == nil {
		st.filed = map[offKeepFiled]bool{}
		for _, e := range s.learnedFileNow() {
			st.filed[offKeepFiled{e.set, e.p}] = true
		}
	}
	fresh := false
	for _, f := range add {
		if st.filed[f] || len(st.extra) >= ksLearnedMaxEntries {
			continue
		}
		st.filed[f] = true
		st.extra = append(st.extra, ksEntry{f.set, f.p, offKeepFiledTTL})
		fresh = true
	}
	st.mu.Unlock()
	if fresh {
		s.learnedWriter().Mark(s.produceOffKeepFile)
	}
}

// produceOffKeepFile is the learned file with the answers offKeepFile collected added to it.
func (s *Server) produceOffKeepFile() ([]byte, error) {
	st := &s.offKeep
	st.mu.Lock()
	extra := append([]ksEntry(nil), st.extra...)
	st.mu.Unlock()
	at := map[offKeepFiled]int{}
	var es []ksEntry
	for _, e := range append(s.learnedFileNow(), extra...) {
		f := offKeepFiled{e.set, e.p}
		if i, ok := at[f]; ok {
			es[i].ttl = max(es[i].ttl, e.ttl)
			continue
		}
		at[f] = len(es)
		es = append(es, e)
	}
	data := renderLearned(es, ksLearnedMaxEntries, ksLearnedMaxBytes)
	l := &s.ksl
	l.mu.Lock()
	l.lastKey, l.hasKey = entriesKey(es), true
	l.mu.Unlock()
	return data, nil
}

// offKeepGuard puts the answers into the off guard's name sets and renews every address they hold.
func (s *Server) offKeepGuard(ctx context.Context, k executionKernelArtifactV1, answers []offKeepAnswer) {
	off := k.Plan.KillSwitchOffPlan()
	if off == nil || len(off.GuardNameSets) == 0 {
		return
	}
	bypass := planBypass(off)
	var pairs []ksNamePair
	for _, an := range answers {
		if learnableAddr(an.addr, bypass) {
			pairs = append(pairs, ksNamePair{an.q.set4, an.addr})
		}
	}
	sets := planNameSets(off)
	n := &s.ksn
	n.mu.Lock()
	n.loadLocked()
	for set, addrs := range n.sets {
		if !sets[set] {
			continue
		}
		for a := range addrs {
			pairs = append(pairs, ksNamePair{set, a})
		}
	}
	n.mu.Unlock()
	if len(pairs) == 0 {
		return
	}
	s.holdNamePairs(ctx, off, pairs, ksLearnRun(&ksLearnTarget{plan: off, nft: k.NFTTool, ip: k.IPTool}))
}
