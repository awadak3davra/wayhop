package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/failsafe"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netdiag"
	"wayhop/internal/netvpn"
	"wayhop/internal/pbr"
)

// Feed auto-apply (review cycle 4, C4B-U1..U5, H4-03, A4-01).
//
// The refresh loop downloads each routing list's feed into the SAVED profile, where it waits in
// Review & Apply like any edit. A list with "Apply updates automatically" (RoutingList.FeedAutoApply)
// does not wait: once its feed changed, the change goes into service on its own, and only that change.
//
//   - Narrow: the profile installed is the COMMITTED one with this list's downloaded content put in,
//     nothing else, so the user's unreviewed edits stay pending and untouched (feedOnlyProfile).
//   - Kernel set and rule-set files only: the swap replaces the kernel plane (the nft set on OpenWrt,
//     the ipset program on KeeneticOS) through the same make-before-break step an Apply runs, kill-switch
//     guard first, and the list's rule-set file the core reads its downloaded entries from
//     (coreruleset.go), which the running core reloads by itself. A change that would also touch the
//     core's config, a plugin tunnel or a router-native object is not swapped: it stays pending and
//     says why (feedOnlyDelta).
//   - Guarded: anything unusual holds it for review instead (feedAutoHold).
//   - Checked: for feedCheckWindow after the swap the router's connectivity is probed; a loss puts the
//     previous set back and leaves the update pending with the reason.
//
// Every outcome is remembered per list (in RAM, like the feed failures), logged, put in the event log
// and told to the Telegram bot as a "list update". Flash: one apply-state write per update that goes
// into service, the same as one Apply, and at most one per list per feedAutoMinGap.

const (
	// The size of a change does not hold it: a feed that downloaded whole and is not empty goes in,
	// however much of the list it replaces (the operator's decision, 15.12). What still holds one is
	// below (feedAutoHold).
	//
	// feedAutoMinGap is how long after one automatic update of a list the next one waits for review.
	feedAutoMinGap = 6 * time.Hour
	// feedCheckWindow is the connectivity check after a swap, one probe every feedCheckEvery; two
	// failed probes in a row put the previous set back.
	feedCheckWindow = 60 * time.Second
	feedCheckEvery  = 15 * time.Second
	// An entry shorter than these is too broad for an update nobody reviewed.
	feedAutoBroadV4 = 8
	feedAutoBroadV6 = 16
	// feedLookupBudget bounds all server-name lookups of one pass together; feedLookupParallel is how
	// many run at once (a router's resolver, not a fan-out to hammer).
	feedLookupBudget   = 5 * time.Second
	feedLookupParallel = 8
)

// Outcomes of one decision about a list's pending feed update.
const (
	feedOutcomeApplied  = "applied"
	feedOutcomeHeld     = "held"
	feedOutcomeReverted = "reverted"
)

// Reasons an update waits, as the panel and the bot say them.
const (
	feedHoldTest       = "a Safe Test is running"
	feedHoldApply      = "an Apply is running"
	feedHoldRoutingOff = "WayHop's routing is switched off"
	// The core guard runs the committed configuration without sing-box (coreguard.go): an update
	// built from the committed configuration would put the core's plane back over the form.
	feedHoldCoreGuard  = "sing-box cannot run, and WayHop runs the configuration without it until it can"
	feedHoldEmpty      = "the new list is empty"
	feedHoldRecent     = "this list was updated automatically less than 6 hours ago"
	feedHoldViaWAN     = "the feed was downloaded over your provider although the list downloads through a tunnel"
	feedHoldNotApplied = "the list itself is not applied yet"
	feedHoldEdited     = "the list's source was changed and that change is not applied yet"
	feedHoldRollback   = "a rollback of an earlier Apply is unfinished"
	feedHoldOffline    = "the router had no connectivity before the update; it is tried again at the next refresh"
	feedHoldRevertedBy = "connectivity was lost after the update, so the previous list was put back"
	feedHoldChanged    = "the feed was downloaded again while this update was being decided; it is decided again at the next check"
	// What one list's update can need beyond the swap (feedOnlyDelta): these hold that list alone.
	feedHoldCore   = "this update needs a core restart, so it waits for Review & Apply"
	feedHoldTunnel = "this update needs a tunnel restart, so it waits for Review & Apply"
	feedHoldNative = "this update changes the router's own tunnels or routes, so it waits for Review & Apply"
	feedHoldKernel = "the kernel routing plane does not carry this list here, so it waits for Review & Apply"
	// feedHoldMigrate: the core in service was applied by a build that kept downloaded entries inside
	// its config; one Apply moves them to the rule-set files, after which updates need no restart.
	feedHoldMigrate = "this router still carries the list inside the proxy core's config: apply the WayHop update row once " +
		"with Review & Apply, after that its updates go in without restarting the core"
	// feedHoldEngine: the core in service was generated by an earlier WayHop build, which this one
	// generates differently (engineupdate.go): the update waits for that row's Apply.
	feedHoldEngine = "the configuration in service was generated by an earlier WayHop version: apply the WayHop update row " +
		"once with Review & Apply, after that list updates go in by themselves again"
)

// feedListState is what the auto-apply knows about one list.
type feedListState struct {
	At       time.Time // the last decision
	Outcome  string    // feedOutcome*
	Reason   string    // why it was held or reverted
	Added    int
	Removed  int
	Content  string    // feedContentKey of the downloaded content that decision was about
	Applied  time.Time // the last automatic update that went into service (feedAutoMinGap)
	ViaWAN   bool      // the last fetch left over the provider although the list downloads through a tunnel
	Through  string    // the connection the last fetch came through because the source did not open directly
	Next     time.Time // the refresh loop's next attempt
	Fetched  time.Time // the last fetch that answered, changed or not
	Manually bool      // the decision was the user's "Apply source updates only"
}

// feedAutoBox holds the per-list states and, for tests, the hooks the auto-apply runs through. Every
// hook is nil in production.
type feedAutoBox struct {
	mu    sync.Mutex
	lists map[string]*feedListState
	// pass makes one feedAutoPass wait for another (the refresh loop's and a manual refresh's), so the
	// second does not find the first's swap holding applyMu and report the update held for it.
	pass sync.Mutex

	now     func() time.Time
	sleep   func(context.Context, time.Duration) error
	probe   func(context.Context) failsafe.Health
	protect func(context.Context, model.Profile) []netip.Prefix
	// prepare replaces feedPrepare (capture + materialize) in tests that drive the swap with
	// hand-made materializations.
	prepare func(context.Context, []string) (*feedSwap, string, error)
}

func (s *Server) feedNow() time.Time {
	if s.feedAuto.now != nil {
		return s.feedAuto.now()
	}
	return time.Now()
}

func (s *Server) feedSleep(ctx context.Context, d time.Duration) error {
	if s.feedAuto.sleep != nil {
		return s.feedAuto.sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// feedState returns a copy of a list's state (zero when none).
func (s *Server) feedState(id string) feedListState {
	b := &s.feedAuto
	b.mu.Lock()
	defer b.mu.Unlock()
	if st := b.lists[id]; st != nil {
		return *st
	}
	return feedListState{}
}

// feedStateUpdate changes a list's state under the lock.
func (s *Server) feedStateUpdate(id string, fn func(*feedListState)) {
	b := &s.feedAuto
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lists == nil {
		b.lists = map[string]*feedListState{}
	}
	st := b.lists[id]
	if st == nil {
		st = &feedListState{}
		b.lists[id] = st
	}
	fn(st)
}

// forgetFeedStates drops lists the refresh loop no longer schedules.
func (s *Server) forgetFeedStates(keep map[string]bool) {
	b := &s.feedAuto
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.lists {
		if !keep[id] {
			delete(b.lists, id)
		}
	}
}

// noteFeedFetch records how the refresh loop fetched a list: when, over which path, and when it asks
// next. Called for every attempt.
func (s *Server) noteFeedFetch(id string, at, next time.Time, answered, viaWAN bool) {
	s.feedStateUpdate(id, func(st *feedListState) {
		st.Next = next
		if answered {
			st.Fetched, st.ViaWAN = at, viaWAN
		}
	})
}

// feedLeftOverWAN reports whether a list's feed is downloaded over the provider although the list is
// set to download it through a tunnel: the connection has no link to bind the socket to, or the group
// fell through to its "then the provider" member. A feed fetched that way may be one the provider
// rewrote, and an update nobody reviewed must not come from it.
func (s *Server) feedLeftOverWAN(rl model.RoutingList) bool {
	via := s.feedVia(rl)
	if via == "" || via == model.OutboundDirect {
		return false
	}
	iface, err := s.feedIface(via)
	return err == nil && iface == "" && (s.feedEndsInDirect(via) || !s.viaLends(via))
}

// feedContentKey identifies a list's downloaded content, so a decision is remembered for that content
// and the next download starts over.
func feedContentKey(rl model.RoutingList) string {
	h := sha256.New()
	for _, part := range [][]string{rl.CIDRCache, rl.DomainCache} {
		for _, e := range part {
			h.Write([]byte(e))
			h.Write([]byte{'\n'})
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// feedDelta counts the entries in next and not in prev (added) and the other way round (removed).
func feedDelta(prev, next []string) (added, removed int) {
	in := make(map[string]struct{}, len(prev))
	for _, e := range prev {
		in[e] = struct{}{}
	}
	seen := make(map[string]struct{}, len(next))
	for _, e := range next {
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		if _, ok := in[e]; ok {
			delete(in, e)
			continue
		}
		added++
	}
	return added, len(in)
}

// feedCase is everything feedAutoHold judges one list's pending update by.
type feedCase struct {
	Busy               string // a Safe Test, an Apply or routing switched off: its words
	HasCIDR, HasNames  bool   // which feeds the list has
	OldCIDRs, NewCIDRs []string
	OldNames, NewNames []string
	Protect            []netip.Prefix // the LAN, the router, its gateway, the configured servers
	ViaWAN             bool
	LastApplied, Now   time.Time
}

// feedAutoHold is why a pending feed update must wait, "" when it may go in by itself. What holds
// one: an Apply or Safe Test running (it is tried again after); an empty list; an automatic update of
// this list less than 6 h ago (it goes in once that has passed); an entry too broad, or covering the
// LAN, the WAN gateway, the router or a configured server; a feed that came over the provider while
// the list downloads through a tunnel. How much of the list an update changes is not a reason: a big
// change goes in like a small one (a failed download never reaches here, the list in service stays).
func feedAutoHold(c feedCase) string {
	if c.Busy != "" {
		return c.Busy
	}
	if (c.HasCIDR && len(c.NewCIDRs) == 0) || (c.HasNames && len(c.NewNames) == 0) {
		return feedHoldEmpty
	}
	if !c.LastApplied.IsZero() && c.Now.Sub(c.LastApplied) < feedAutoMinGap {
		return feedHoldRecent
	}
	// Only the entries this update adds: one already in service was accepted before (reviewed or not),
	// and checking the whole list held every later update of a list carrying one such entry, for good.
	inService := make(map[string]struct{}, len(c.OldCIDRs))
	for _, e := range c.OldCIDRs {
		inService[e] = struct{}{}
	}
	for _, e := range c.NewCIDRs {
		if _, ok := inService[e]; ok {
			continue
		}
		p, err := netip.ParsePrefix(e)
		if err != nil {
			if a, aerr := netip.ParseAddr(e); aerr == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			} else {
				continue
			}
		}
		p = p.Masked()
		if (p.Addr().Is4() && p.Bits() < feedAutoBroadV4) || (!p.Addr().Is4() && p.Bits() < feedAutoBroadV6) {
			return "an entry is too broad for an automatic update: " + e
		}
		for _, q := range c.Protect {
			if p.Overlaps(q) {
				return "an entry covers your network, the router or a server address: " + e
			}
		}
	}
	if c.ViaWAN {
		return feedHoldViaWAN
	}
	return ""
}

// feedProtected is what no automatic update may route anywhere: the router's own addresses and the
// private networks on its interfaces (the LAN, tunnel subnets), its default gateway, and the address of
// every configured server.
func (s *Server) feedProtected(ctx context.Context, p model.Profile) []netip.Prefix {
	if s.feedAuto.protect != nil {
		return s.feedAuto.protect(ctx, p)
	}
	var out []netip.Prefix
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			if ones, _ := n.Mask.Size(); ip.IsPrivate() || ip.IsLoopback() {
				out = append(out, netip.PrefixFrom(ip, ones).Masked())
			}
		}
	}
	if gw, ok := defaultGatewayV4(); ok {
		out = append(out, netip.PrefixFrom(gw, 32))
	}
	// Server names are looked up together, a few at a time, under one shared deadline: one by one with
	// a timeout each, a large subscription on a dead resolver held the refresh loop for minutes.
	names := map[string]bool{}
	for _, e := range p.Endpoints {
		if !e.Enabled {
			continue
		}
		for _, server := range e.ServerAddresses() {
			if a, err := netip.ParseAddr(server); err == nil {
				a = a.Unmap()
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
			names[server] = true
		}
	}
	lctx, cancel := context.WithTimeout(ctx, feedLookupBudget)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, feedLookupParallel)
	for name := range names {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-lctx.Done():
				return
			}
			defer func() { <-sem }()
			ips, err := net.DefaultResolver.LookupNetIP(lctx, "ip", name)
			if err != nil {
				return // unresolved now: nothing to protect it by, and nothing to hold for
			}
			mu.Lock()
			defer mu.Unlock()
			for _, a := range ips {
				a = a.Unmap()
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}(name)
	}
	wg.Wait()
	return out
}

// defaultGatewayV4 is the IPv4 default route's gateway, read from /proc/net/route.
func defaultGatewayV4() (netip.Addr, bool) {
	data, err := os.ReadFile(procNetRoutePath)
	if err != nil {
		return netip.Addr{}, false
	}
	return parseDefaultGatewayV4(string(data))
}

// parseDefaultGatewayV4 reads the lowest-metric default route's gateway from a /proc/net/route body.
func parseDefaultGatewayV4(body string) (netip.Addr, bool) {
	best, metric := netip.Addr{}, -1
	for _, line := range strings.Split(body, "\n") {
		f := strings.Fields(line)
		if len(f) < 7 || f[1] != "00000000" || f[2] == "00000000" {
			continue
		}
		raw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil {
			continue
		}
		m, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(raw))
		if metric < 0 || m < metric {
			best, metric = netip.AddrFrom4(b), m
		}
	}
	return best, metric >= 0
}

// feedBusy is what holds every update now: a Safe Test, an Apply, routing switched off.
func (s *Server) feedBusy() string {
	switch {
	case s.liveRevision() != nil:
		return feedHoldTest
	case s.applyInProgress.Load():
		return feedHoldApply
	case s.routingIsOff():
		return feedHoldRoutingOff
	case s.coreGuardRecordNow() != nil:
		return feedHoldCoreGuard
	}
	return ""
}

// feedPending is the desired lists whose downloaded content differs from the committed one, by id.
func feedPending(base, desired model.Profile) map[string]bool {
	out := map[string]bool{}
	for _, d := range desired.RoutingLists {
		if d.CIDRSource == "" && d.DomainSource == "" {
			continue
		}
		b := base.RoutingListByID(d.ID)
		if b == nil {
			continue
		}
		if !slices.Equal(b.CIDRCache, d.CIDRCache) || !slices.Equal(b.DomainCache, d.DomainCache) {
			out[d.ID] = true
		}
	}
	return out
}

// feedAutoPass decides, after a refresh tick, every pending feed update of a list that applies its
// updates by itself: held with the reason, or swapped in together and checked. A decision is told once
// per downloaded content; an update reverted for some content is not tried again until the feed
// brings other content (or the user applies it).
func (s *Server) feedAutoPass(ctx context.Context) {
	if s == nil || s.store == nil || s.config().Demo {
		return
	}
	s.feedAuto.pass.Lock()
	defer s.feedAuto.pass.Unlock()
	base := s.committedRevision()
	if base == nil || base.Desired == nil {
		return
	}
	desired := s.store.Profile()
	pending := feedPending(base.Desired.Profile, desired)
	if len(pending) == 0 {
		return
	}
	now := s.feedNow()
	busy := s.feedBusy()
	var protect []netip.Prefix
	var eligible []string
	judged := map[string]string{} // list -> the content the guards below passed
	for _, d := range desired.RoutingLists {
		if !pending[d.ID] || !d.Enabled || !d.FeedAutoApply() {
			continue
		}
		key := feedContentKey(d)
		st := s.feedState(d.ID)
		if st.Content == key && (st.Outcome == feedOutcomeReverted || st.Outcome == feedOutcomeApplied) {
			continue // decided for this content already: it waits for the user or the next download
		}
		b := base.Desired.Profile.RoutingListByID(d.ID)
		hold := ""
		switch {
		case b.CIDRSource != d.CIDRSource || b.DomainSource != d.DomainSource:
			hold = feedHoldEdited
		case !b.Enabled:
			hold = feedHoldNotApplied
		}
		if hold == "" {
			if protect == nil && busy == "" {
				protect = s.feedProtected(ctx, base.Desired.Profile)
			}
			hold = feedAutoHold(feedCase{
				Busy: busy, HasCIDR: d.CIDRSource != "", HasNames: d.DomainSource != "",
				OldCIDRs: b.CIDRCache, NewCIDRs: d.CIDRCache, OldNames: b.DomainCache, NewNames: d.DomainCache,
				Protect: protect, ViaWAN: st.ViaWAN, LastApplied: st.Applied, Now: now,
			})
		}
		if hold != "" {
			s.noteFeedOutcome(d, b, feedOutcomeHeld, hold, false)
			continue
		}
		eligible = append(eligible, d.ID)
		judged[d.ID] = key
	}
	if len(eligible) > 0 {
		s.feedApplyJudged(ctx, eligible, judged, false)
	}
}

// noteFeedOutcome records one decision about a list's pending update and, when it is news (another
// outcome, reason or content than the last one told), logs it and puts it in the event log.
func (s *Server) noteFeedOutcome(d model.RoutingList, b *model.RoutingList, outcome, reason string, manual bool) {
	var old model.RoutingList
	if b != nil {
		old = *b
	}
	ca, cr := feedDelta(old.CIDRCache, d.CIDRCache)
	na, nr := feedDelta(old.DomainCache, d.DomainCache)
	added, removed := ca+na, cr+nr
	key := feedContentKey(d)
	now := s.feedNow()
	news := false
	s.feedStateUpdate(d.ID, func(st *feedListState) {
		news = st.Outcome != outcome || st.Reason != reason || st.Content != key
		st.At, st.Outcome, st.Reason, st.Content = now, outcome, reason, key
		st.Added, st.Removed, st.Manually = added, removed, manual
		if outcome == feedOutcomeApplied && !manual {
			st.Applied = now
		}
	})
	if !news {
		return
	}
	name := d.Name
	if name == "" {
		name = d.ID
	}
	change := fmt.Sprintf("+%d -%d", added, removed)
	switch outcome {
	case feedOutcomeApplied:
		how := "automatically"
		if manual {
			how = "by hand"
		}
		log.Printf("list update: %s %s applied %s", name, change, how)
	default:
		log.Printf("list update: %s %s %s: %s", name, change, outcome, reason)
	}
	if manual && outcome == feedOutcomeApplied {
		return // the user asked for it and saw the answer: not news for the log or the bot
	}
	if s.monitor != nil {
		s.monitor.RecordListUpdate("listupd:"+d.ID, name, outcome, change, reason)
	}
}

// feedSwap is one prepared feed-only update: the revision it commits and the materialization it
// replaces.
type feedSwap struct {
	rev  *appliedRevision
	prev *executionMaterializationV1
}

// feedOnlyProfile is base with only the downloaded content (and its stamps) of the lists ids taken
// from desired: every other difference between the two, the user's pending edits, stays out. hold says
// why a list cannot be taken that way.
func feedOnlyProfile(base, desired model.Profile, ids []string) (model.Profile, string) {
	out := base
	out.RoutingLists = append([]model.RoutingList(nil), base.RoutingLists...)
	for _, id := range ids {
		d := desired.RoutingListByID(id)
		if d == nil {
			return base, "the list was deleted"
		}
		at := -1
		for i := range out.RoutingLists {
			if out.RoutingLists[i].ID == id {
				at = i
				break
			}
		}
		if at < 0 || !out.RoutingLists[at].Enabled {
			return base, feedHoldNotApplied
		}
		b := &out.RoutingLists[at]
		if b.CIDRSource != d.CIDRSource || b.DomainSource != d.DomainSource {
			return base, feedHoldEdited
		}
		b.CIDRCache, b.CIDRRefreshed = d.CIDRCache, d.CIDRRefreshed
		b.DomainCache, b.DomainRefreshed = d.DomainCache, d.DomainRefreshed
	}
	return out, ""
}

// feedOnlyDelta is why next cannot be installed by swapping the kernel plane and the core's rule-set
// files alone, "" when it can: the core's config, the plugin tunnels and the router-native objects must
// be exactly prev's, and a kernel plane that differs must be installed on both sides.
func feedOnlyDelta(prev, next *executionMaterializationV1) string {
	if prev == nil || next == nil || !prev.known() || !next.known() {
		return "the applied configuration is not known"
	}
	if materializationIsDemo(prev) && materializationIsDemo(next) {
		return "" // the demo installs nothing, so it has nothing to restart either
	}
	same := func(a, b any) bool {
		x, errA := json.Marshal(a)
		y, errB := json.Marshal(b)
		return errA == nil && errB == nil && bytes.Equal(x, y)
	}
	// A core that is not to run has a config on record too, which nothing reads.
	if prev.Core.Action != next.Core.Action || prev.Core.Action == ExecutionEnsurePresent && (!bytes.Equal(prev.Core.Config, next.Core.Config) ||
		prev.Core.BinaryPath != next.Core.BinaryPath || prev.Core.ConfigPath != next.Core.ConfigPath) {
		if prev.Core.Action == ExecutionEnsurePresent && next.Core.Action == ExecutionEnsurePresent &&
			len(prev.Core.RuleSets) == 0 && len(next.Core.RuleSets) != 0 {
			return feedHoldMigrate
		}
		return feedHoldCore
	}
	if prev.PluginAction != next.PluginAction || !same(prev.Plugins, next.Plugins) {
		return feedHoldTunnel
	}
	if diff := nativeTargetDiff(prev.nativeTarget(), next.nativeTarget()); len(diff) > 0 {
		log.Printf("feed auto-apply: the native plan differs in %s", strings.Join(diff, ", "))
		return feedHoldNative
	}
	if feedKernelDiffers(prev, next) &&
		(prev.Kernel.Action != ExecutionEnsurePresent || next.Kernel.Action != ExecutionEnsurePresent) {
		return feedHoldKernel
	}
	return ""
}

// feedKernelDiffers reports whether next installs another kernel plane than prev. The retire list is
// left out: it is what each plane removes of the one before it, not part of what it installs.
func feedKernelDiffers(prev, next *executionMaterializationV1) bool {
	a, b := prev.Kernel, next.Kernel
	a.Retire, b.Retire = nil, nil
	x, errA := json.Marshal(a)
	y, errB := json.Marshal(b)
	return errA != nil || errB != nil || !bytes.Equal(x, y)
}

// feedRuleSetsDiffer reports whether next's core reads other rule-set files than prev's.
func feedRuleSetsDiffer(prev, next *executionMaterializationV1) bool {
	if len(prev.Core.RuleSets) != len(next.Core.RuleSets) {
		return true
	}
	for i := range prev.Core.RuleSets {
		a, b := prev.Core.RuleSets[i], next.Core.RuleSets[i]
		if a.Tag != b.Tag || a.Path != b.Path || !bytes.Equal(a.Content, b.Content) {
			return true
		}
	}
	return false
}

// openWrtInstalls is what p's OpenWrt tunnels are once written, without the router they were planned on:
// the tunnel that was there before, the zone's index, the way there (create or update). The Apply that made
// or changed a tunnel recorded all of that, and the next plan finds the tunnel it wrote.
func openWrtInstalls(p nativeplan.Plan) ([]nativeplan.EndpointDecision, []netvpn.Plan, []netvpn.DeviceBinding) {
	decisions, tunnels, bindings := slices.Clone(p.Decisions), slices.Clone(p.OpenWrt), slices.Clone(p.OpenWrtBindings)
	for i := range decisions {
		if d := &decisions[i]; d.Path == nativeplan.PathNativeCreate || d.Path == nativeplan.PathNativeUpdate {
			d.Path, d.Capability = nativeplan.PathNativeUpdate, ""
		}
	}
	for i, t := range tunnels {
		// The options written are the same whatever was there; the deletes and the firewall lines are not.
		writes := slices.DeleteFunc(slices.Clone(t.Commands), func(c string) bool {
			return !strings.HasPrefix(c, "uci set network.") && !strings.HasPrefix(c, "uci add_list network.")
		})
		tunnels[i] = netvpn.Plan{Iface: t.Iface, Commands: writes, Intended: t.Intended, Zone: t.Zone,
			Proto: t.Proto, RequestedProto: t.RequestedProto, Fallback: t.Fallback}
	}
	for i, b := range bindings {
		bindings[i] = netvpn.DeviceBinding{Device: b.Device, Zone: b.Zone}
	}
	return decisions, tunnels, bindings
}

// nativeTargetDiff names the top-level fields in which two native plans differ, leaving out what is
// evidence of the capture rather than something installed: on KeeneticOS the running-config hash
// changes with any NDM edit (a failover re-point, a change made in the router's own UI) and the
// read-back `ip global` priorities with the router's state, while the plan installs exactly the same. So
// does the list of interfaces kept from the plan before: the first Apply creates them, every later plan
// keeps them, and their commands are compared on their own.
// Comparing them held every feed update on a Keenetic as "changes the router's own tunnels".
func nativeTargetDiff(a, b *nativeplan.Plan) []string {
	norm := func(p *nativeplan.Plan) map[string]json.RawMessage {
		if p == nil {
			return nil
		}
		c := *p
		if c.Keenetic != nil {
			k := *c.Keenetic
			k.RunningConfigRev, k.GlobalPriorityWas, k.GlobalPriorityOwn, k.Warnings, k.KeptInterfaces = "", nil, nil, nil, nil
			c.Keenetic = &k
		}
		c.Decisions, c.OpenWrt, c.OpenWrtBindings = openWrtInstalls(c)
		raw, err := json.Marshal(c)
		if err != nil {
			return map[string]json.RawMessage{"(unreadable)": nil}
		}
		var top map[string]json.RawMessage
		if json.Unmarshal(raw, &top) != nil {
			return map[string]json.RawMessage{"(unreadable)": nil}
		}
		if kb, ok := top["Keenetic"]; ok && string(kb) != "null" { // one level deeper: name the Keenetic field
			var kf map[string]json.RawMessage
			if json.Unmarshal(kb, &kf) == nil {
				delete(top, "Keenetic")
				for f, v := range kf {
					top["Keenetic."+f] = v
				}
			}
		}
		return top
	}
	x, y := norm(a), norm(b)
	if (a == nil) != (b == nil) {
		return []string{"(present)"}
	}
	var out []string
	for f, v := range x {
		if w, ok := y[f]; !ok || !bytes.Equal(v, w) {
			out = append(out, f)
		}
	}
	for f := range y {
		if _, ok := x[f]; !ok {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// feedPrepare builds the feed-only revision for ids over the committed one and checks it can go in as
// a kernel swap. Caller holds applyMu. A nil swap with no hold and no error means nothing differs.
func (s *Server) feedPrepare(ctx context.Context, ids []string) (*feedSwap, string, error) {
	if s.feedAuto.prepare != nil {
		return s.feedAuto.prepare(ctx, ids)
	}
	base := s.committedRevision()
	if base == nil || base.Desired == nil || !base.Materialization.known() {
		return nil, feedHoldNotApplied, nil
	}
	profile, hold := feedOnlyProfile(base.Desired.Profile, s.store.Profile(), ids)
	if hold != "" {
		return nil, hold, nil
	}
	return s.prepareSwap(ctx, base, profile)
}

// prepareSwap builds the revision that puts profile in the place of base's, and checks it can go in as
// a kernel swap. Its results are feedPrepare's. Caller holds applyMu.
func (s *Server) prepareSwap(ctx context.Context, base *appliedRevision, profile model.Profile) (*feedSwap, string, error) {
	snap, err := newDesiredSnapshot(base.Desired.Config, profile, 0)
	if err != nil {
		return nil, "", err
	}
	if snap.DesiredRev == base.Rev {
		return nil, "", nil
	}
	if err := snap.Profile.Validate(); err != nil {
		return nil, "", fmt.Errorf("the configuration is invalid: %w", err)
	}
	host, native, err := s.captureForApply(ctx, snap)
	if err != nil {
		return nil, "", fmt.Errorf("the router state could not be read: %w", err)
	}
	ndmPolicies := applyNDMPolicies(snap.Config, native)
	if missing := missingNDMPolicies(&snap.Profile, ndmPolicies); len(missing) > 0 {
		return nil, "routing lists are sent to access policies this router does not have: " + strings.Join(missing, ", "), nil
	}
	var kernelOptions *pbr.Options
	if mode := desiredRoutingMode(snap.Config); mode == "hybrid" || mode == "fast" {
		options := s.pbrCompileOptions(snap.Config)
		options.NDMPolicies = ndmPolicies
		options.ElectedMembers = s.electedPins(&snap.Profile)
		options, _ = kernelOffloadForHost(options, host.Host)
		kernelOptions = &options
	}
	previous := &base.Materialization
	m, _, err := materialize(materializeInput{
		desired: snap, host: host, native: native, previous: previous, kernelOptions: kernelOptions,
		ndmPolicies: ndmPolicies, listNames: committedListNames(previous, &snap.Profile),
	})
	if err != nil {
		_, detail, _ := materializeFailure(err)
		return nil, "", fmt.Errorf("the update cannot be built: %s", detail)
	}
	if why := feedOnlyDelta(previous, &m); why != "" {
		// What differs besides the feed is this build's own output: the WayHop update row says so.
		if why != feedHoldMigrate && s.engineUpdate() != nil {
			why = feedHoldEngine
		}
		return nil, why, nil
	}
	// A record of another build may differ from this build's output in more than the feed, and the
	// swap's record would carry this build's stamp, clearing the WayHop update row unreviewed. The
	// engine check stamps the record when it finds no difference, so this holds only until then.
	if engineCommittedKnown(base) && base.Build != s.engineBuild() {
		return nil, feedHoldEngine, nil
	}
	// The swap leaves the native plane alone, so the record keeps the native plan that is installed,
	// with the capture evidence it was installed under, not this compile's.
	m.Native = previous.Native
	rev := &appliedRevision{Rev: snap.DesiredRev, At: s.feedNow().Unix(),
		Desired: &appliedDesired{Profile: snap.Profile, Config: snap.Config}, Materialization: m}
	return &feedSwap{rev: rev, prev: previous}, "", nil
}

// feedSwapPlanes installs what to differs from from in: the core's rule-set files (written atomically;
// the running core reloads them by itself) and the kernel plane (feedSwapKernel). The files go first:
// on the way in they widen the core's match before the kernel set does, and on the way back the
// kernel's previous set is put back last, the same order reversed.
func (s *Server) feedSwapPlanes(ctx context.Context, ops applyExecOps, from, to *executionMaterializationV1) error {
	if materializationIsDemo(to) {
		return nil
	}
	if to.Core.Action == ExecutionEnsurePresent && feedRuleSetsDiffer(from, to) {
		if err := s.installCoreRuleSets(to.Core.RuleSets); err != nil {
			return fmt.Errorf("the list's rule-set file could not be written: %w", err)
		}
	}
	if !feedKernelDiffers(from, to) {
		return nil
	}
	return feedSwapKernel(ctx, ops, from, to)
}

// feedSwapKernel installs to's kernel plane over from's and proves it is in: the same make-before-
// break step an Apply's kernel plane takes, so the kill-switch guard of the plane being installed is
// loaded before anything of the running one changes, and nothing is ever torn down first.
func feedSwapKernel(ctx context.Context, ops applyExecOps, from, to *executionMaterializationV1) error {
	if materializationIsDemo(to) {
		return nil
	}
	if ops.kernel == nil {
		return errors.New("this daemon has no kernel adapter")
	}
	prev := from.Kernel
	if err := ops.kernel(ctx, to.Kernel, &prev); err != nil {
		return err
	}
	if ops.kernelPostcheck != nil {
		if err := ops.kernelPostcheck(ctx, to.Kernel); err != nil {
			return fmt.Errorf("the new list set is not in place: %w", err)
		}
	}
	return nil
}

// feedConnectivity is one connectivity probe after a swap: the fail-safe window's check, the ping to
// its target plus, where the default exit is a tunnel the core carries, a request through it.
func (s *Server) feedConnectivity(ctx context.Context) failsafe.Health {
	if s.feedAuto.probe != nil {
		return s.feedAuto.probe(ctx)
	}
	c := s.config()
	if c.Demo {
		return failsafe.HealthUp
	}
	target := c.FailSafe.Target
	if target == "" {
		target = "1.1.1.1"
	}
	ping := netdiag.Ping
	if s.failSafePingOf != nil {
		ping = s.failSafePingOf
	}
	reach := s.reachThroughExit
	if s.failSafeReachOf != nil {
		reach = s.failSafeReachOf
	}
	base := s.committedRevision()
	coreExpected := base != nil && base.Materialization.Core.Action == ExecutionEnsurePresent
	exitTag := ""
	if base != nil && base.Desired != nil {
		exitTag = failSafeDefaultExit(base.Desired.Profile)
	}
	if s.singbox != nil && coreExpected && !routingBrainUp(s.singbox.Available(), s.singbox.Running()) {
		return failsafe.HealthDown
	}
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return failSafeHealth(ping(pctx, target, 2), coreExpected, exitTag, reach)
}

// feedCheck probes connectivity for feedCheckWindow; false once two probes in a row failed. A probe
// that could not run says nothing either way.
func (s *Server) feedCheck(ctx context.Context) bool {
	downs := 0
	for waited := time.Duration(0); waited < feedCheckWindow; waited += feedCheckEvery {
		if err := s.feedSleep(ctx, feedCheckEvery); err != nil {
			return true // shutting down: the swap stays, as an Apply's would
		}
		switch s.feedConnectivity(ctx) {
		case failsafe.HealthDown:
			if downs++; downs >= 2 {
				return false
			}
		case failsafe.HealthUp:
			downs = 0
		}
	}
	return true
}

// feedApplyResult is what one feed-only update did.
type feedApplyResult struct {
	Applied  []string          `json:"applied"`
	Held     map[string]string `json:"held"`
	Reverted bool              `json:"reverted"`
	Reason   string            `json:"reason,omitempty"`
}

// feedApply puts the pending feed updates of ids into service as one kernel swap over the committed
// revision, checks connectivity, and commits it or puts the previous set back. manual is the user's
// "Apply source updates only": the content guards are theirs to judge then, the structural ones
// (a test, a restart needed, an edited source) still hold.
func (s *Server) feedApply(ctx context.Context, ids []string, manual bool) feedApplyResult {
	return s.feedApplyJudged(ctx, ids, nil, manual)
}

// feedApplyJudged is feedApply for content somebody has judged: judged names, per list, the
// feedContentKey the automatic guards passed. The saved profile is read again here, under the Apply
// lock and some seconds later, and a refresh that wrote other content in between is not what they
// passed: that update waits to be judged itself. A list judged names no key for goes in as it is.
func (s *Server) feedApplyJudged(ctx context.Context, ids []string, judged map[string]string, manual bool) feedApplyResult {
	res := feedApplyResult{Applied: []string{}, Held: map[string]string{}}
	var before *model.Profile
	if c := s.committedRevision(); c != nil && c.Desired != nil {
		before = &c.Desired.Profile
	}
	holdAll := func(reason string) feedApplyResult {
		res.Reason = reason
		s.noteFeedOutcomes(ids, feedOutcomeHeld, reason, manual, before, nil)
		for _, id := range ids {
			res.Held[id] = reason
		}
		return res
	}
	if !s.applyMu.TryLock() {
		return holdAll(feedHoldApply)
	}
	defer s.applyMu.Unlock()
	if s.liveRevision() != nil {
		return holdAll(feedHoldTest)
	}
	if s.liveRollbackFailed() != nil {
		return holdAll(feedHoldRollback)
	}
	if s.routingIsOff() {
		return holdAll(feedHoldRoutingOff)
	}
	if s.coreGuardRecordNow() != nil {
		return holdAll(feedHoldCoreGuard)
	}
	s.applyInProgress.Store(true)
	s.setStage("list_update")
	defer func() {
		s.applyInProgress.Store(false)
		s.setStage("")
	}()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyDetachedTimeout)
	defer cancel()
	swap, hold, err := s.feedPrepare(ctx, ids)
	if err == nil && len(ids) > 1 && slices.Contains([]string{feedHoldCore, feedHoldTunnel, feedHoldNative, feedHoldKernel}, hold) {
		// One of them cannot go in this way; the others still can. Held together, every list's updates
		// stopped for as long as nobody applied that one by hand.
		var able, waits []string
		for _, id := range ids {
			_, why, perr := s.feedPrepare(ctx, []string{id})
			if perr == nil && why == "" {
				able = append(able, id)
				continue
			}
			if perr != nil {
				why = "the update could not be prepared: " + perr.Error()
			}
			res.Held[id] = why
			waits = append(waits, id)
		}
		if len(able) > 0 && len(waits) > 0 {
			for _, id := range waits {
				s.noteFeedOutcomes([]string{id}, feedOutcomeHeld, res.Held[id], manual, before, nil)
			}
			ids = able
			swap, hold, err = s.feedPrepare(ctx, ids)
		}
	}
	switch {
	case err != nil:
		return holdAll("the update could not be prepared: " + err.Error())
	case hold != "":
		return holdAll(hold)
	case swap == nil:
		return res // nothing differs any more
	}
	// What goes in from here, and what every outcome below is recorded for: the saved profile can
	// move on during the check that follows, and that later content is neither applied nor reverted.
	var swapped *model.Profile
	if swap.rev.Desired != nil {
		swapped = &swap.rev.Desired.Profile
		for _, id := range ids {
			want, ok := judged[id]
			if !ok {
				continue
			}
			if l := swapped.RoutingListByID(id); l == nil || feedContentKey(*l) != want {
				return holdAll(feedHoldChanged)
			}
		}
	}
	demo := materializationIsDemo(&swap.rev.Materialization)
	if !manual && !demo && s.feedConnectivity(ctx) == failsafe.HealthDown {
		return holdAll(feedHoldOffline)
	}
	ops := s.productionExecOps()
	next := &swap.rev.Materialization
	if !demo && next.Core.Action == ExecutionEnsurePresent && ops.checkCore != nil && feedRuleSetsDiffer(swap.prev, next) {
		// The core reloads a rule-set file it cannot read by logging an error and keeping the old
		// entries, which nobody would see: the files are checked with the config as an Apply checks them.
		if err := ops.checkCore(ctx, next.Core); err != nil {
			return holdAll("sing-box rejected the new list, the previous one stays: " + outputTail(err.Error(), 300))
		}
	}
	s.setInFlight(true, swap.rev.Rev) // a crash from here converges to the committed (previous) state
	if err := s.feedSwapPlanes(ctx, ops, swap.prev, next); err != nil {
		_ = s.feedSwapBack(ctx, ops, next, swap.prev)
		s.clearInFlight()
		return holdAll("the new list set could not be installed, the previous one stays: " + err.Error())
	}
	s.flushStaleFlows(swap.prev.kernelPlan(), next.kernelPlan())
	s.setStage("list_update_check")
	if !demo && !s.feedCheck(ctx) {
		if s.feedSwapBack(ctx, ops, next, swap.prev) == nil {
			s.flushStaleFlows(next.kernelPlan(), swap.prev.kernelPlan())
		}
		s.clearInFlight()
		res.Reverted = true
		res.Reason = feedHoldRevertedBy
		s.noteFeedOutcomes(ids, feedOutcomeReverted, feedHoldRevertedBy, manual, before, swapped)
		for _, id := range ids {
			res.Held[id] = feedHoldRevertedBy
		}
		return res
	}
	s.commitSwap(swap)
	s.noteFeedOutcomes(ids, feedOutcomeApplied, "", manual, before, swapped)
	res.Applied = append(res.Applied, ids...)
	return res
}

// commitSwap records an installed swap as the revision in service.
func (s *Server) commitSwap(swap *feedSwap) {
	if swap.rev.Materialization.Kernel.Action == ExecutionEnsurePresent {
		s.markKernelPlane(kernelPlanePresent)
	}
	prevRev := ""
	if c := s.committedRevision(); c != nil {
		prevRev = c.Rev
	}
	s.recordApplied(true, swap.rev)
	s.pendingRebase(prevRev, swap.rev.Rev) // the user's own edits still wait as long as before
}

// feedSwapBack puts the previous set back over a swap that failed or lost connectivity. When that
// fails as well, the previous rule-set files are still made the ones every core start writes. The
// record says the previous revision from here on, and the files of the swap, left as the installed
// set, came back at every core restart until the next Apply; the kernel plane has the reconcile loop
// for this, the core's files had nothing.
func (s *Server) feedSwapBack(ctx context.Context, ops applyExecOps, next, prev *executionMaterializationV1) error {
	err := s.feedSwapPlanes(ctx, ops, next, prev)
	if err == nil {
		return nil
	}
	log.Printf("list update: putting the previous list set back failed: %v", err)
	if !materializationIsDemo(prev) && prev.Core.Action == ExecutionEnsurePresent && feedRuleSetsDiffer(next, prev) {
		s.noteCoreRuleSets(prev.Core.RuleSets)
	}
	return err
}

// noteFeedOutcomes records one outcome for every list of ids, counted against before: the committed
// profile as it was before this update (nil when unknown). after is the profile the outcome is about,
// the one a swap put in or took back out; nil for an update that never got that far, which is about
// the saved profile as it is.
func (s *Server) noteFeedOutcomes(ids []string, outcome, reason string, manual bool, before, after *model.Profile) {
	if s.store == nil {
		return
	}
	saved := s.store.Profile()
	for _, id := range ids {
		d := saved.RoutingListByID(id)
		if after != nil {
			if a := after.RoutingListByID(id); a != nil {
				swapped := *a
				if d != nil {
					swapped.Name = d.Name // the name the user sees it under, a pending rename included
				}
				d = &swapped
			}
		}
		if d == nil {
			continue
		}
		var b *model.RoutingList
		if before != nil {
			b = before.RoutingListByID(id)
		}
		s.noteFeedOutcome(*d, b, outcome, reason, manual)
	}
}

// clearInFlight drops the in-flight mark of a feed swap that did not commit: the router runs the
// committed revision again.
func (s *Server) clearInFlight() {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	rec := s.stateLocked()
	rec.InFlight = nil
	s.persistLocked()
}

// feedUpdateView is one list's pending feed update as the review shows it.
type feedUpdateView struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Added        int    `json:"added"`
	Removed      int    `json:"removed"`
	Before       int    `json:"before"`
	After        int    `json:"after"`
	DownloadedAt int64  `json:"downloaded_at,omitempty"` // unix ms
	NextAt       int64  `json:"next_at,omitempty"`       // unix ms, the next download
	AutoApply    bool   `json:"auto_apply"`
	Held         string `json:"held,omitempty"`    // why it waits, when the auto-apply decided so for this content
	Outcome      string `json:"outcome,omitempty"` // the last decision for this content
}

// feedUpdates lists the pending feed updates of desired against base, in list order.
func (s *Server) feedUpdates(desired model.Profile, base *appliedRevision) []feedUpdateView {
	if base == nil || base.Desired == nil {
		return nil
	}
	pending := feedPending(base.Desired.Profile, desired)
	out := []feedUpdateView{}
	for _, d := range desired.RoutingLists {
		if !pending[d.ID] {
			continue
		}
		b := base.Desired.Profile.RoutingListByID(d.ID)
		ca, cr := feedDelta(b.CIDRCache, d.CIDRCache)
		na, nr := feedDelta(b.DomainCache, d.DomainCache)
		v := feedUpdateView{ID: d.ID, Name: d.Name, Added: ca + na, Removed: cr + nr,
			Before: len(b.CIDRCache) + len(b.DomainCache), After: len(d.CIDRCache) + len(d.DomainCache),
			AutoApply: d.FeedAutoApply()}
		if at := max(d.CIDRRefreshed, d.DomainRefreshed); at > 0 {
			v.DownloadedAt = at * 1000
		}
		st := s.feedState(d.ID)
		if !st.Next.IsZero() {
			v.NextAt = st.Next.UnixMilli()
		} else if last := lastLoaded(d); last > 0 {
			v.NextAt = time.Unix(last, 0).Add(time.Duration(cidrIntervalHours(d)) * time.Hour).UnixMilli()
		}
		if st.Content == feedContentKey(d) {
			v.Outcome = st.Outcome
			if st.Outcome != feedOutcomeApplied {
				v.Held = st.Reason
			}
		}
		out = append(out, v)
	}
	return out
}

// feedStatusView is one list's feed as the Routing page row shows it.
type feedStatusView struct {
	ID          string `json:"id"`
	Downloaded  int    `json:"downloaded"`
	InUse       int    `json:"in_use"`
	InUseKnown  bool   `json:"in_use_known"`
	Pending     bool   `json:"pending"`
	FetchedAt   int64  `json:"fetched_at,omitempty"` // unix ms: the last fetch that answered
	WrittenAt   int64  `json:"written_at,omitempty"` // unix ms: the last fetch that changed the content
	NextAt      int64  `json:"next_at,omitempty"`
	Error       string `json:"error,omitempty"`
	Fails       int    `json:"fails,omitempty"`
	FailSince   int64  `json:"fail_since,omitempty"`
	Through     string `json:"through,omitempty"` // the connection the last fetch came through: the source did not open directly
	NoWay       bool   `json:"no_way,omitempty"`  // the last fetch failed directly and through the list's own connection both
	AutoApply   bool   `json:"auto_apply"`
	AutoDefault bool   `json:"auto_apply_default"`
	LastAt      int64  `json:"last_at,omitempty"`
	LastOutcome string `json:"last_outcome,omitempty"`
	LastReason  string `json:"last_reason,omitempty"`
	LastAdded   int    `json:"last_added,omitempty"`
	LastRemoved int    `json:"last_removed,omitempty"`
	LastManual  bool   `json:"last_manual,omitempty"`
}

// handleRoutingFeeds is GET /api/routing/feeds: every feed list's downloaded and in-service counts,
// last and next fetch, last fetch error and the auto-apply's last decision. No network, no write.
func (s *Server) handleRoutingFeeds(w http.ResponseWriter, _ *http.Request) {
	desired := s.store.Profile()
	var base *model.Profile
	if c := s.committedRevision(); c != nil && c.Desired != nil {
		base = &c.Desired.Profile
	}
	if live := s.liveRevision(); live != nil && live.Desired != nil {
		base = &live.Desired.Profile // what runs now, while a test runs
	}
	fails := s.feedFailuresNow()
	out := []feedStatusView{}
	for _, d := range desired.RoutingLists {
		if d.CIDRSource == "" && d.DomainSource == "" {
			continue
		}
		v := feedStatusView{ID: d.ID, Downloaded: len(d.CIDRCache) + len(d.DomainCache),
			AutoApply: d.FeedAutoApply(), AutoDefault: model.IsCatalogFeed(d)}
		if base != nil {
			if b := base.RoutingListByID(d.ID); b != nil {
				v.InUse, v.InUseKnown = len(b.CIDRCache)+len(b.DomainCache), true
				v.Pending = !slices.Equal(b.CIDRCache, d.CIDRCache) || !slices.Equal(b.DomainCache, d.DomainCache)
			}
		}
		if at := max(d.CIDRRefreshed, d.DomainRefreshed); at > 0 {
			v.WrittenAt = at * 1000
		}
		st := s.feedState(d.ID)
		v.Through = st.Through
		if at := s.cidrCheckedAt(d.ID); at > 0 {
			v.FetchedAt = at * 1000
		}
		if !st.Fetched.IsZero() && st.Fetched.UnixMilli() > v.FetchedAt {
			v.FetchedAt = st.Fetched.UnixMilli()
		}
		if v.FetchedAt == 0 {
			v.FetchedAt = v.WrittenAt
		}
		if !st.Next.IsZero() {
			v.NextAt = st.Next.UnixMilli()
		} else if last := lastLoaded(d); last > 0 && d.Enabled {
			v.NextAt = time.Unix(last, 0).Add(time.Duration(cidrIntervalHours(d)) * time.Hour).UnixMilli()
		}
		if f, ok := fails[d.ID]; ok && f.feeds == feedsOf(d) {
			v.Error, v.Fails, v.FailSince, v.NoWay = f.err, f.fails, f.since.UnixMilli(), len(f.noWay) != 0
		}
		if st.Outcome != "" {
			v.LastAt, v.LastOutcome, v.LastReason = st.At.UnixMilli(), st.Outcome, st.Reason
			v.LastAdded, v.LastRemoved, v.LastManual = st.Added, st.Removed, st.Manually
		}
		out = append(out, v)
	}
	writeJSONNoStore(w, http.StatusOK, out)
}

// handleRoutingFeedsApply is POST /api/routing/feeds/apply: "Apply source updates only". It puts the
// pending feed updates (of the lists named in {"ids": [...]}, or all of them) into service the narrow
// way and leaves every other pending edit pending. It answers after the connectivity check.
func (s *Server) handleRoutingFeedsApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErrNoStore(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	base := s.committedRevision()
	if base == nil || base.Desired == nil {
		writeErrNoStore(w, http.StatusConflict, "nothing is applied yet: use Review & Apply")
		return
	}
	pending := feedPending(base.Desired.Profile, s.store.Profile())
	ids := []string{}
	if len(body.IDs) == 0 {
		for _, rl := range s.store.Profile().RoutingLists {
			if pending[rl.ID] {
				ids = append(ids, rl.ID)
			}
		}
	} else {
		for _, id := range body.IDs {
			if pending[id] {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		writeJSONNoStore(w, http.StatusOK, feedApplyResult{Applied: []string{}, Held: map[string]string{},
			Reason: "no source update is waiting"})
		return
	}
	writeJSONNoStore(w, http.StatusOK, s.feedApply(r.Context(), ids, true))
}
