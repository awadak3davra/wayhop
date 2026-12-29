// Package store persists the user Profile (endpoints/groups/rules) to a JSON
// file and offers thread-safe CRUD. It is intentionally tiny: no database, a
// single atomically-written file under /opt/etc/wayhop/ (see docs/ARCHITECTURE.md (development repository)).
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"wayhop/internal/atomicfile"
	"wayhop/internal/model"
	"wayhop/internal/salvage"
	"wayhop/internal/writebehind"
)

// Store guards a Profile persisted at path using copy-on-write. The published profile is
// IMMUTABLE once installed: a writer clones it, mutates the clone, persists it, and only
// then atomically swaps the clone in — so a reader loads the current profile with no lock
// and no per-read clone, and keeps a consistent snapshot even as a writer proceeds.
// published pairs the live profile with its generation so BOTH are installed in ONE
// atomic Store. Keeping them as two independent atomics let a lock-free reader interleave
// between cur.Store(p) and gen.Add(1) and observe the NEW profile with the OLD gen — a
// transient violation of the "same gen ⇒ byte-identical profile" invariant that a
// gen-memoizing reader (nativeOnlyCached) would turn into a stale cache HIT. A single
// pointer swap makes the profile and its gen indivisible.
type published struct {
	p   *model.Profile
	gen uint64
}

type Store struct {
	path string
	// wmu serializes writers so the load-clone-mutate-persist-publish sequence is atomic
	// with respect to other writers (two concurrent writers can't lose each other's update).
	// Readers take NO lock — they atomically load cur.
	wmu sync.Mutex
	// cur is the currently-published (profile, gen) pair. It is never mutated after being
	// Store()d: writers publish a freshly-built snapshot, so a lock-free reader that loaded
	// an earlier pointer holds a stable, unchanging view whose gen matches its profile.
	// gen bumps on every durably-published mutation; a lock-free reader that memoizes a
	// profile-derived result (e.g. the native-only datapath verdict) keys its cache on it.
	cur atomic.Pointer[published]

	// Feed caches kept apart from profile.json (listcache.go).
	cachePath      string
	cacheW         *writebehind.Writer
	legacyEmbedded bool // profile.json on disk still carries the caches inline (old format)
	// lastDigest is the hash of the profile.json bytes last written or read, so a change that only
	// touches the feed caches skips the profile write without reading the file back.
	lastDigest [32]byte
	hasDigest  bool
}

// Open loads the profile at path, creating an empty one if it does not exist. Feed caches are
// written through to list-cache.json on every change; the daemon uses OpenWith to coalesce them.
func Open(path string) (*Store, error) {
	return OpenWith(path, Options{})
}

// OpenWith is Open with the feed-cache write policy.
func OpenWith(path string, opt Options) (*Store, error) {
	s := &Store{path: path}
	// A temp a crash left between atomicfile.Write's create and rename is a full copy of the profile,
	// endpoint keys included, that nothing else removes. No writer exists before Open returns.
	atomicfile.RemoveStale(path)
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read profile %s: %w", path, err)
	}
	var p model.Profile
	if d := salvage.Parse(data, err, &p); d != nil {
		return s.openHurt(d, opt)
	}
	s.openListCache(&p, opt)
	model.SettleFirstPeers(&p) // an older version let the two copies part; the next write stores them
	if !s.legacyEmbedded {
		// What the next write would produce for an unchanged profile, if the file is in today's
		// format; an indentation or field-order difference only costs that one rewrite.
		s.lastDigest, s.hasDigest = profileDigest(data), true
	}
	s.cur.Store(&published{p: &p, gen: startGen()})
	return s, nil
}

// openHurt starts a store whose profile.json is missing, empty or damaged. What the router last applied
// takes its place; on a new router there is nothing, and the profile starts empty. Refusing to start took
// the panel away with it.
func (s *Store) openHurt(d *salvage.Damage, opt Options) (*Store, error) {
	var p model.Profile
	var from int64
	if opt.Applied != nil {
		if was, at := opt.Applied(); was != nil {
			p, from = *was, at
		}
	}
	aside := ""
	if d.Why == salvage.Damaged {
		var err error
		if aside, err = salvage.SetAside(s.path); err != nil { // the write below would destroy it
			return nil, fmt.Errorf("parse profile %s: %w (and it could not be set aside: %v)", s.path, d.Err, err)
		}
		log.Printf("wayhop: profile %s: %s; it lies in %s now", s.path, d, aside)
	}
	switch {
	case from != 0:
		log.Printf("wayhop: profile %s: %s. The connections and lists applied on %s took its place; later changes are gone",
			s.path, d, time.Unix(from, 0).Format("2006-01-02 15:04"))
	case d.Why != salvage.Missing:
		log.Printf("wayhop: profile %s: %s, and nothing to take its place; starting without connections", s.path, d)
	}
	s.openListCache(&p, opt)
	model.SettleFirstPeers(&p)
	s.cur.Store(&published{p: &p, gen: startGen()})
	if err := s.persist(&p); err != nil {
		return s, err
	}
	if from != 0 || d.Why != salvage.Missing {
		salvage.Note(s.path, d, aside, from)
	}
	return s, nil
}

// startGen is the generation a freshly opened store starts counting from.
//
// The generation leaves the process: the DNS page hands it out as a rev and the browser sends it back
// as If-Match, from a tab that outlives a daemon restart. Starting at 0 on every Open made the new
// process hand out the same numbers again, so a tab holding rev 1 from before the restart passed the
// compare-and-set after one write by another tab and silently undid that write. A random start per
// process makes a pre-restart rev stale in practice.
//
// math/rand/v2 rather than crypto/rand: this is a uniqueness token, not a secret, and the runtime
// seeds it from the kernel's per-exec random bytes without a syscall that can block. crypto/rand's
// getrandom waits for the kernel pool, which on a router early in boot can hold Open, and with it
// the panel, for as long as the pool takes.
//
// >> 12 keeps the start below 2^52. The rev reaches the panel as a JSON number and JavaScript holds
// numbers as doubles, exact only up to 2^53; a larger rev would come back rounded and every DNS save
// would be refused as stale. 2^52 of headroom is more writes than a router will ever make.
func startGen() uint64 {
	return rand.Uint64() >> 12
}

// Profile returns the current profile as a value whose top-level slices share the
// published, immutable backing arrays — copy-on-write, so there is no per-read deep clone.
// The returned top-level slice headers are capped to their length (s[:n:n]) so a caller's
// append REALLOCATES instead of scribbling the shared backing that other readers alias.
//
// CONTRACT: the returned profile is a READ-ONLY snapshot. Callers must not mutate its
// elements or nested fields in place — no `p.Endpoints[i] = x`, no writing into
// Endpoint.Params / Group.Members / Rule.Domain / RoutingList.CIDRCache. Every writer
// REPLACES whole elements/fields on a private clone (cloneProfile) and publishes atomically,
// so a reader holding an older snapshot sees a consistent, unchanging view. (Verified: no
// production caller mutates the returned profile.) A writer's own in-place slice compaction
// (removeString, kept[:0]) is safe because it runs on the clone, never on a published copy.
func (s *Store) Profile() model.Profile {
	cur := s.cur.Load()
	if cur == nil || cur.p == nil { // defensive: a Store built without Open() has no published profile yet
		return model.Profile{}
	}
	return cappedProfile(cur.p)
}

// cappedProfile returns p as a value whose top-level slice headers are capped to their length
// (s[:n:n]) so a caller's append REALLOCATES instead of scribbling the shared, immutable backing
// arrays other readers alias. Shared by Profile() and Snapshot() so the capping rule is identical
// for both — a second hand-inlined copy is exactly how the two would drift.
func cappedProfile(p *model.Profile) model.Profile {
	v := *p
	v.Endpoints = v.Endpoints[:len(v.Endpoints):len(v.Endpoints)]
	v.Groups = v.Groups[:len(v.Groups):len(v.Groups)]
	v.Rules = v.Rules[:len(v.Rules):len(v.Rules)]
	v.RoutingLists = v.RoutingLists[:len(v.RoutingLists):len(v.RoutingLists)]
	v.DeviceGroups = v.DeviceGroups[:len(v.DeviceGroups):len(v.DeviceGroups)]
	return v
}

// Snapshot returns the current profile AND its generation from ONE atomic load of the published
// pair, so the two can never disagree. Profile() and Gen() each load cur independently; a caller
// that needs a (profile, revision) pair — a DNS GET whose rev the client hands back as an If-Match,
// an Apply plan keyed to a revision — must use this instead of calling them separately. A writer
// committing between two independent loads yields the OLD profile with the NEW gen; a client that
// edits that stale profile and submits the new gen then PASSES a compare-and-set it should have
// failed, silently discarding the commit it never saw. A single load closes that window.
func (s *Store) Snapshot() (model.Profile, uint64) {
	cur := s.cur.Load()
	if cur == nil || cur.p == nil {
		return model.Profile{}, 0
	}
	return cappedProfile(cur.p), cur.gen
}

// cloneProfile returns a mutable working copy of src: the top-level slices (and each
// Group.Members, which the delete paths compact in place) are cloned so a writer can
// mutate/compact/append them without touching src's — hence a published profile's — backing
// arrays. Deeper element fields (Endpoint.Params map, Rule.Domain/IPCIDR/Port, RoutingList.
// Manual/CIDRCache) are shared by reference: the mutators only ever REPLACE them wholesale
// (never write into them in place), so the shared originals stay immutable for readers.
func cloneProfile(src *model.Profile) model.Profile {
	p := *src
	p.Endpoints = append([]model.Endpoint{}, src.Endpoints...)
	p.Groups = append([]model.Group{}, src.Groups...)
	// Group.Members is compacted IN PLACE by removeString (DeleteEndpoint/DeleteGroup
	// pruning), so it must be cloned too — otherwise the writer would scribble a slice a
	// lock-free reader (generator/monitor) still aliases.
	for i := range p.Groups {
		p.Groups[i].Members = append([]string{}, src.Groups[i].Members...)
	}
	p.Rules = append([]model.Rule{}, src.Rules...)
	p.RoutingLists = append([]model.RoutingList{}, src.RoutingLists...)
	// DeviceGroups: top-level slice cloned so DeleteDeviceGroup's kept[:0] compaction runs on the
	// writer's private copy. Members + each list's ScopeGroups are shared by reference and only ever
	// REPLACED wholesale (Upsert swaps the group; DeleteDeviceGroup assigns a fresh ScopeGroups).
	p.DeviceGroups = append([]model.DeviceGroup{}, src.DeviceGroups...)
	// DNS is a pointer, so `p := *src` shared the published plane itself, and repointDependents and
	// parkDependents write each server's Detour in place: a delete or disable rewrote what lock-free
	// readers were using before validation ran, and kept the change when the write was refused.
	if src.DNS != nil {
		dns := *src.DNS
		dns.Servers = append([]model.DNSServer{}, src.DNS.Servers...)
		dns.Rules = append([]model.DNSRule{}, src.DNS.Rules...)
		p.DNS = &dns
	}
	return p
}

// snapshot builds a mutable working copy of the currently-published profile. Callers hold
// s.wmu, so cur can't be swapped between this load and the eventual publish().
func (s *Store) snapshot() model.Profile {
	cur := s.cur.Load()
	if cur == nil || cur.p == nil {
		return model.Profile{}
	}
	return cloneProfile(cur.p)
}

// Replace swaps the whole profile (used by bulk import / subscription sync / backup
// restore). It VALIDATES the incoming profile first, so a bad set (dangling outbound,
// cyclic group, duplicate/empty id) can never overwrite a good, working profile and break
// the next Apply — every caller can rely on this as the store-layer gate (defense in depth).
func (s *Store) Replace(p model.Profile) error {
	if err := p.Validate(); err != nil {
		return err
	}
	return s.replace(p)
}

// Restore is Replace for a backup: a profile this store could have held is taken back, its unfinished
// parts included (model.ValidateStored).
func (s *Store) Restore(p model.Profile) error {
	if err := p.ValidateStored(); err != nil {
		return err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	cp := cloneIncoming(&p)
	settle(cp)
	// Not publish: it refuses the edit that leaves a reference to something switched off, and a backup
	// that holds one was refused with it on every router whose own profile was in order.
	return s.install(cp)
}

func (s *Store) replace(p model.Profile) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return s.publish(cloneIncoming(&p))
}

// cloneIncoming copies a profile that comes from outside before it is published: the caller may retain
// aliases to p's slices, and a published profile must be immutable, so no external writer may hold our
// backing arrays.
func cloneIncoming(p *model.Profile) *model.Profile {
	cp := cloneProfile(p)
	for i := range cp.Endpoints {
		cp.Endpoints[i].Import = "" // never stored (model.Endpoint.Import)
	}
	return &cp
}

// PutBack publishes again a profile this store published before, as it was: the way back for a
// writer whose later step failed (a restore of a backup whose settings could not be saved). Replace
// is not that way: it validates, and a profile holding an unfinished draft (a group whose members
// come next) was accepted write by write and is refused as a whole, which left the caller's
// half-done replacement in place and the profile it replaced nowhere. Nothing is checked here, so
// it is for a profile read from this store and for nothing else.
func (s *Store) PutBack(p model.Profile) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	cp := cloneProfile(&p)
	return s.install(&cp)
}

// Reconcile runs fn on a mutable copy of the profile under the write lock and publishes the copy
// only when fn reports a change. It is for a writer that derives its change from the profile itself
// (the native-tunnel sync), so an edit made between its read and its write is never lost.
func (s *Store) Reconcile(fn func(p *model.Profile) bool) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	if !fn(&p) {
		return nil
	}
	return s.publish(&p)
}

// UpsertEndpoint inserts or replaces an endpoint by ID.
func (s *Store) UpsertEndpoint(e model.Endpoint) error {
	_, err := s.UpsertEndpointAt(e, AnyRev)
	return err
}

// UpsertEndpointAt is UpsertEndpoint committed only while the stored endpoint is still at rev (see Rev).
func (s *Store) UpsertEndpointAt(e model.Endpoint, rev Rev) (Saved, error) {
	return s.UpsertEndpointInto(e, rev, -1)
}

// UpsertEndpointInto is UpsertEndpointAt that puts a NEW endpoint at index pos (0 = first) instead of
// last; pos < 0 or past the end appends, and an existing endpoint keeps its place. Undo of a delete
// puts the connection back where it was: appended, the saved profile differed from the applied one
// only in the order of its connections, which the change list does not show, so the panel said
// "awaiting apply" with nothing to review or discard until a needless Apply.
func (s *Store) UpsertEndpointInto(e model.Endpoint, rev Rev, pos int) (Saved, error) {
	if e.ID == "" {
		return Saved{}, errors.New("endpoint id is required")
	}
	e.Import = "" // a parse's format, never stored (model.Endpoint.Import)
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	at := -1
	for i := range p.Endpoints {
		if p.Endpoints[i].ID == e.ID {
			at = i
			break
		}
	}
	var saved Saved
	if at >= 0 {
		saved.Was = model.EndpointRev(p.Endpoints[at])
	}
	if err := checkRev(rev, at >= 0, saved.Was); err != nil {
		return saved, err
	}
	switch {
	case at >= 0:
		p.Endpoints[at] = e
	case pos >= 0 && pos < len(p.Endpoints):
		out := make([]model.Endpoint, 0, len(p.Endpoints)+1)
		out = append(append(append(out, p.Endpoints[:pos]...), e), p.Endpoints[pos:]...)
		p.Endpoints = out
	default:
		p.Endpoints = append(p.Endpoints, e)
	}
	if err := s.publish(&p); err != nil {
		return saved, err
	}
	saved.Rev = model.EndpointRev(e)
	return saved, nil
}

// UpsertEndpoints inserts-or-replaces many endpoints by ID in a SINGLE snapshot+publish under one
// wmu hold — the batch form of UpsertEndpoint. Bulk import and subscription refresh use it so N adds
// cost ONE profile write, not N: a per-endpoint publish rewrites the whole (growing) profile and
// fsyncs each time, i.e. O(N^2) bytes and 2N fsyncs — a real multi-minute stall + flash-wear hazard
// on a router. Like UpsertEndpoint it does NOT whole-profile-validate (Apply is the validation gate),
// so it can't regress on a profile a prior unvalidated upsert left imperfect. An endpoint with an
// empty ID is skipped and its input index returned in skipped.
func (s *Store) UpsertEndpoints(eps []model.Endpoint) (skipped []int, err error) {
	return s.upsertEndpoints(eps, nil, false, 0)
}

// UpsertEndpointsIfGen is UpsertEndpoints committed only while the profile is still at generation
// wantGen, else refused with ErrStaleGen: for a writer that merged eps from a snapshot (the bulk import
// merges a re-imported link into the stored connection) and must not write that merge over a newer one.
// groups are new groups of them, added in the same write: no import leaves half of itself behind.
func (s *Store) UpsertEndpointsIfGen(eps []model.Endpoint, wantGen uint64, groups ...model.Group) (skipped []int, err error) {
	return s.upsertEndpoints(eps, groups, true, wantGen)
}

func (s *Store) upsertEndpoints(eps []model.Endpoint, groups []model.Group, ifGen bool, wantGen uint64) (skipped []int, err error) {
	if len(eps) == 0 && len(groups) == 0 {
		return nil, nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if got := s.Gen(); ifGen && got != wantGen {
		return nil, fmt.Errorf("%w: expected generation %d, current is %d", ErrStaleGen, wantGen, got)
	}
	p := s.snapshot()
	idx := make(map[string]int, len(p.Endpoints))
	for i := range p.Endpoints {
		idx[p.Endpoints[i].ID] = i
	}
	for k := range eps {
		e := eps[k]
		e.Import = "" // never stored (model.Endpoint.Import)
		if e.ID == "" {
			skipped = append(skipped, k)
			continue
		}
		if i, ok := idx[e.ID]; ok {
			p.Endpoints[i] = e
		} else {
			idx[e.ID] = len(p.Endpoints)
			p.Endpoints = append(p.Endpoints, e)
		}
	}
	p.Groups = append(p.Groups, groups...)
	return skipped, s.publish(&p)
}

// DeleteEndpoint removes an endpoint, pruning it from group members. It refuses
// if a rule still targets the endpoint (the caller should repoint the rule first).
func (s *Store) DeleteEndpoint(id string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	for _, r := range p.Rules {
		if r.Outbound == id {
			return fmt.Errorf("endpoint %q is used by rule %q; repoint it first", id, r.ID)
		}
	}
	// Refuse if this endpoint is the sole member of a group — pruning it would
	// leave a zero-member group, which fails Validate() and blocks every Apply.
	for _, g := range p.Groups {
		if onlyMember(g.Members, id) {
			return fmt.Errorf("endpoint %q is the only member of group %q; remove or repoint that group first", id, g.ID)
		}
	}
	if err := carriedOnlyOver(&p, id); err != nil {
		return err
	}
	// A list with other tunnels drops this one and moves on to the next (its operator named them);
	// only a list left with nothing to route by still refuses below.
	model.RepointListCandidates(&p, id, "")
	// Refuse if a routing list routes (or downloads) via this endpoint — a dangling
	// outbound fails Validate() and blocks every Apply (same intent as the rule guard).
	for _, rl := range p.RoutingLists {
		if rl.Outbound == id || rl.DownloadVia == id {
			return fmt.Errorf("endpoint %q is used by routing list %q (route/download via); repoint it first", id, rl.ID)
		}
	}
	// Refuse if a DNS server detours through this endpoint — a dangling Detour fails Validate()
	// ("detour ... does not resolve") and blocks every Apply, same intent as the guards above.
	// p.DNS is an optional pointer (nil when no DNS plane is configured), so guard it.
	if p.DNS != nil {
		for _, ds := range p.DNS.Servers {
			if ds.Detour == id {
				return fmt.Errorf("endpoint %q is used by DNS server %q (detour); repoint it first", id, ds.Tag)
			}
			// A DNS server that asks this connection's pushed resolvers would name a connection that
			// no longer exists, which `sing-box check` lets through and the core dies on at startup.
			// Switching the resolver off alone is refused while a DNS rule targets it, so the way out
			// named is the one that takes both: detach parks the resolver with its rules.
			if usesVPNResolvers(ds, id) {
				return fmt.Errorf("endpoint %q is used by DNS server %q (its pushed resolvers); delete with ?detach=1 "+
					"to switch that server and the DNS rules that use it off, or with ?replace_with= naming another %s "+
					"connection to move it there", id, ds.Tag, ds.Type)
			}
		}
	}
	kept := p.Endpoints[:0]
	found := false
	for _, e := range p.Endpoints {
		if e.ID == id {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return fmt.Errorf("endpoint %q not found", id)
	}
	p.Endpoints = kept
	for gi := range p.Groups {
		p.Groups[gi].Members = removeString(p.Groups[gi].Members, id)
	}
	pruneCarrierPath(&p, id)
	return s.publish(&p)
}

// carriedOnlyOver refuses the delete of an endpoint that is some tunnel's only carrier path. A tunnel
// carried over the deleted one loses it as a path (pruneCarrierPath); one carried ONLY over it would
// be left with no path, which Validate refuses, so the delete is refused instead and names the
// tunnel. Every way of deleting an endpoint asks this: the two that move or park the dependents did
// not, and left a carrier naming an endpoint that was gone, which fails every later Apply.
func carriedOnlyOver(p *model.Profile, id string) error {
	for _, e := range p.Endpoints {
		if e.Carrier != nil && onlyMember(e.Carrier.Paths, id) {
			return fmt.Errorf("endpoint %q is the only carrier path of %q; remove that tunnel's carrier first", id, e.ID)
		}
	}
	return nil
}

// pruneCarrierPath takes a deleted endpoint out of every carrier's paths. It is not replaced by the
// endpoint the other dependents move to: a path has to be a tunnel of its own kind that dials a
// public address directly, which a replacement chosen for the routing need not be. The Carrier is
// shared with the published profile, so a pruned one is a fresh copy.
func pruneCarrierPath(p *model.Profile, id string) {
	for ei := range p.Endpoints {
		if c := p.Endpoints[ei].Carrier; c != nil && slices.Contains(c.Paths, id) {
			cc := *c
			cc.Paths = slices.DeleteFunc(slices.Clone(c.Paths), func(x string) bool { return x == id })
			p.Endpoints[ei].Carrier = &cc
		}
	}
}

// UpsertGroup inserts or replaces a group by ID.
func (s *Store) UpsertGroup(g model.Group) error {
	_, err := s.UpsertGroupAt(g, AnyRev)
	return err
}

// UpsertGroupAt is UpsertGroup committed only while the stored group is still at rev (see Rev).
func (s *Store) UpsertGroupAt(g model.Group, rev Rev) (Saved, error) {
	if g.ID == "" {
		return Saved{}, errors.New("group id is required")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	at := -1
	for i := range p.Groups {
		if p.Groups[i].ID == g.ID {
			at = i
			break
		}
	}
	var saved Saved
	if at >= 0 {
		saved.Was = model.GroupRev(p.Groups[at])
	}
	if err := checkRev(rev, at >= 0, saved.Was); err != nil {
		return saved, err
	}
	if at >= 0 {
		p.Groups[at] = g
	} else {
		p.Groups = append(p.Groups, g)
	}
	if err := s.publish(&p); err != nil {
		return saved, err
	}
	saved.Rev = model.GroupRev(g)
	return saved, nil
}

// DeleteGroup removes a group; refuses if a rule targets it.
func (s *Store) DeleteGroup(id string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	for _, r := range p.Rules {
		if r.Outbound == id {
			return fmt.Errorf("group %q is used by rule %q; repoint it first", id, r.ID)
		}
	}
	// Refuse if this group is the sole member of another group (nested groups) —
	// pruning it would leave that parent empty and fail Validate().
	for _, g := range p.Groups {
		if g.ID != id && onlyMember(g.Members, id) {
			return fmt.Errorf("group %q is the only member of group %q; remove or repoint that group first", id, g.ID)
		}
	}
	// Refuse if a routing list routes (or downloads) via this group — see DeleteEndpoint.
	model.RepointListCandidates(&p, id, "")
	for _, rl := range p.RoutingLists {
		if rl.Outbound == id || rl.DownloadVia == id {
			return fmt.Errorf("group %q is used by routing list %q (route/download via); repoint it first", id, rl.ID)
		}
	}
	// Refuse if a DNS server detours through this group — a dangling Detour fails Validate() and
	// blocks every Apply, same intent as the guards above. p.DNS is optional (nil when unset).
	if p.DNS != nil {
		for _, ds := range p.DNS.Servers {
			if ds.Detour == id {
				return fmt.Errorf("group %q is used by DNS server %q (detour); repoint it first", id, ds.Tag)
			}
		}
	}
	kept := p.Groups[:0]
	found := false
	for _, g := range p.Groups {
		if g.ID == id {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		return fmt.Errorf("group %q not found", id)
	}
	p.Groups = kept
	// Mirror DeleteEndpoint: prune the deleted group's id from any group that
	// listed it as a nested member, so the profile stays Validate-clean.
	for gi := range p.Groups {
		p.Groups[gi].Members = removeString(p.Groups[gi].Members, id)
	}
	return s.publish(&p)
}

// onlyMember reports whether id is in members and every member equals id, so
// removing id would empty the slice.
func onlyMember(members []string, id string) bool {
	if len(members) == 0 {
		return false
	}
	for _, m := range members {
		if m != id {
			return false
		}
	}
	return true
}

// UpsertRule inserts or replaces a rule by ID.
func (s *Store) UpsertRule(r model.Rule) error {
	if r.ID == "" {
		return errors.New("rule id is required")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	for i := range p.Rules {
		if p.Rules[i].ID == r.ID {
			p.Rules[i] = r
			return s.publish(&p)
		}
	}
	p.Rules = append(p.Rules, r)
	return s.publish(&p)
}

// DeleteRule removes a rule by ID.
func (s *Store) DeleteRule(id string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	kept := p.Rules[:0]
	found := false
	for _, r := range p.Rules {
		if r.ID == id {
			found = true
			continue
		}
		kept = append(kept, r)
	}
	if !found {
		return fmt.Errorf("rule %q not found", id)
	}
	p.Rules = kept
	return s.publish(&p)
}

// UpsertRoutingList inserts or replaces a routing list by ID.
func (s *Store) UpsertRoutingList(rl model.RoutingList) error {
	_, err := s.UpsertRoutingListAt(rl, AnyRev)
	return err
}

// UpsertRoutingListAt is UpsertRoutingList committed only while the stored list is still at rev (see
// Rev).
func (s *Store) UpsertRoutingListAt(rl model.RoutingList, rev Rev) (Saved, error) {
	if rl.ID == "" {
		return Saved{}, errors.New("routing list id is required")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	at := -1
	for i := range p.RoutingLists {
		if p.RoutingLists[i].ID == rl.ID {
			at = i
			break
		}
	}
	var saved Saved
	if at >= 0 {
		saved.Was = model.RoutingListRev(p.RoutingLists[at])
	}
	if err := checkRev(rev, at >= 0, saved.Was); err != nil {
		return saved, err
	}
	commit := func() (Saved, error) {
		if err := s.publish(&p); err != nil {
			return saved, err
		}
		saved.Rev = model.RoutingListRev(rl)
		return saved, nil
	}
	for i := range p.RoutingLists {
		if p.RoutingLists[i].ID == rl.ID {
			// A rule-set format carried over from the old URL may not describe a new one:
			// model.CarriedRuleSetFormat decides, and the format then comes from the URL again. A
			// format that differs from the stored one is the caller's choice and is kept.
			if old := p.RoutingLists[i]; rl.Source != old.Source && rl.Format != "" && rl.Format == old.Format &&
				!model.CarriedRuleSetFormat(rl.Format, rl.Source) {
				rl.Format = ""
			}
			// Keep the system-managed CIDRCache consistent with CIDRSource across a user
			// edit:
			//   • source CHANGED → the old cache is stale → drop it unconditionally (even
			//     if the incoming struct still carries it, e.g. a UI GET→edit→PUT round-trip
			//     that echoed back the old cidr_cache) — the refresh loop repopulates it;
			//   • source UNCHANGED but the edit omitted the cache → preserve the existing
			//     value the UI didn't send back.
			switch {
			case rl.CIDRSource != p.RoutingLists[i].CIDRSource:
				rl.CIDRCache = nil
				rl.CIDRRefreshed = 0 // stale freshness would delay the new source's first fetch
			case len(rl.CIDRCache) == 0:
				rl.CIDRCache = p.RoutingLists[i].CIDRCache
				if rl.CIDRRefreshed == 0 {
					rl.CIDRRefreshed = p.RoutingLists[i].CIDRRefreshed // system-managed, UI doesn't echo it
				}
			}
			// The domain feed's cache follows the identical rule, for the identical reason.
			switch {
			case rl.DomainSource != p.RoutingLists[i].DomainSource:
				rl.DomainCache = nil
				rl.DomainRefreshed = 0
			case len(rl.DomainCache) == 0:
				rl.DomainCache = p.RoutingLists[i].DomainCache
				if rl.DomainRefreshed == 0 {
					rl.DomainRefreshed = p.RoutingLists[i].DomainRefreshed
				}
			}
			p.RoutingLists[i] = rl
			return commit()
		}
	}
	p.RoutingLists = append(p.RoutingLists, rl)
	return commit()
}

// SetRoutingListCache replaces a routing list's system-managed CIDRCache (the last-good
// result of fetching its CIDRSource — see the auto-refresh loop). Atomic + persisted.
func (s *Store) SetRoutingListCache(id string, cidrs []string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	for i := range p.RoutingLists {
		if p.RoutingLists[i].ID == id {
			p.RoutingLists[i].CIDRCache = cidrs
			p.RoutingLists[i].CIDRRefreshed = time.Now().Unix()
			return s.publish(&p)
		}
	}
	return fmt.Errorf("routing list %q not found", id)
}

// CacheUpdate is one refreshed feed result for SetRoutingListCaches. Source is the CIDRSource the
// fetch was performed AGAINST: the write is skipped when the list's source has changed since (a
// user re-pointed the list mid-fetch — writing would resurrect the OLD feed's CIDRs into the
// re-sourced list, which UpsertRoutingList deliberately cleared).
type CacheUpdate struct {
	Source string
	CIDRs  []string
	// DomainSource / Domains are the same contract for a list's name feed: guarded against a
	// mid-fetch re-source the same way, and written in the same profile write so a list carrying
	// both kinds costs one flash rewrite, not two.
	DomainSource string
	Domains      []string
}

// SetRoutingListCaches replaces the CIDRCache of MANY routing lists in ONE atomic profile write. The
// auto-refresh ticker coalesces a whole tick's changed lists here so K changed lists cost ONE
// whole-profile rewrite/fsync, not K — the flash-wear protection for the router overlay. Entries
// whose id no longer exists or whose CIDRSource no longer matches are skipped; returns how many
// lists were actually updated, and does NOT touch flash when that is zero.
func (s *Store) SetRoutingListCaches(caches map[string]CacheUpdate) (int, error) {
	if len(caches) == 0 {
		return 0, nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	matched := 0
	now := time.Now().Unix()
	for i := range p.RoutingLists {
		up, ok := caches[p.RoutingLists[i].ID]
		if !ok {
			continue
		}
		hit := false
		if up.Source != "" && p.RoutingLists[i].CIDRSource == up.Source {
			p.RoutingLists[i].CIDRCache = up.CIDRs
			p.RoutingLists[i].CIDRRefreshed = now
			hit = true
		}
		if up.DomainSource != "" && p.RoutingLists[i].DomainSource == up.DomainSource {
			p.RoutingLists[i].DomainCache = up.Domains
			p.RoutingLists[i].DomainRefreshed = now
			hit = true
		}
		if hit {
			matched++
		}
	}
	if matched == 0 {
		return 0, nil // every entry raced a delete/re-source — nothing changed, spend no flash write
	}
	return matched, s.publish(&p)
}

// DeleteRoutingList removes a routing list by ID. It refuses while an enabled DNS rule names the
// list (see DeleteRoutingListUndoable).
func (s *Store) DeleteRoutingList(id string) error {
	_, err := s.DeleteRoutingListUndoable(id, false)
	return err
}

// UpsertDeviceGroup adds or replaces a device group (a named MAC/IP set that RoutingLists scope to).
// Atomic + persisted, copy-on-write; the returned live profile stays read-only.
func (s *Store) UpsertDeviceGroup(g model.DeviceGroup) error {
	if g.ID == "" {
		return errors.New("device group id is required")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	for i := range p.DeviceGroups {
		if p.DeviceGroups[i].ID == g.ID {
			p.DeviceGroups[i] = g
			return s.publish(&p)
		}
	}
	p.DeviceGroups = append(p.DeviceGroups, g)
	return s.publish(&p)
}

// UpdateDeviceGroups replaces the device groups with what change makes of them, unless it reports no
// change: then nothing is written. change must not modify the groups it is given.
func (s *Store) UpdateDeviceGroups(change func([]model.DeviceGroup) ([]model.DeviceGroup, bool)) (bool, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	groups, changed := change(p.DeviceGroups)
	if !changed {
		return false, nil
	}
	p.DeviceGroups = groups
	return true, s.publish(&p)
}

// DeleteDeviceGroup removes a device group and prunes its id from every RoutingList.ScopeGroups. A
// list whose scope becomes empty under "only"/"except" is reset to all-clients (ScopeMode "") so the
// profile stays valid — a scoped list can't reference zero groups. Atomic + persisted.
func (s *Store) DeleteDeviceGroup(id string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	kept := p.DeviceGroups[:0]
	found := false
	for _, g := range p.DeviceGroups {
		if g.ID == id {
			found = true
			continue
		}
		kept = append(kept, g)
	}
	if !found {
		return fmt.Errorf("device group %q not found", id)
	}
	p.DeviceGroups = kept
	// Referential integrity: drop the deleted id from each list's scope, REPLACING the slice wholesale
	// (never mutating the shared original in place — a lock-free reader may still alias it).
	for i := range p.RoutingLists {
		sg := p.RoutingLists[i].ScopeGroups
		if len(sg) == 0 {
			continue
		}
		pruned := make([]string, 0, len(sg))
		for _, gid := range sg {
			if gid != id {
				pruned = append(pruned, gid)
			}
		}
		if len(pruned) == len(sg) {
			continue // this list didn't reference the deleted group
		}
		if len(pruned) == 0 {
			p.RoutingLists[i].ScopeMode = "" // no groups left → back to all-clients so Validate passes
			p.RoutingLists[i].ScopeGroups = nil
		} else {
			p.RoutingLists[i].ScopeGroups = pruned
		}
	}
	return s.publish(&p)
}

// SetDNS replaces the profile's DNS plane (the "DNS" section) atomically. A nil settings clears it
// (back to the no-dns-block default). Copy-on-write like the other CRUD methods; the returned live
// profile stays read-only.
func (s *Store) SetDNS(dns *model.DNSSettings) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	p.DNS = dns
	return s.publish(&p)
}

// ErrStaleGen reports that a compare-and-set write was based on a profile generation that is no
// longer current: somebody else committed in between. The write is refused, not merged.
var ErrStaleGen = errors.New("profile changed since it was read")

// SetDNSIfGen replaces the DNS plane only if the profile is still at wantGen.
//
// The DNS plane has no per-object API — the whole plane is submitted on every edit, so removing one
// resolver rewrites every resolver and every rule. Without this check two editors silently lose
// each other's work and both get a 200. Reading the generation under wmu is what makes the check
// meaningful: publish() bumps the generation under the same lock, so no commit can slip between the
// comparison and the write.
// It returns the generation the write produced (on success) or the current generation (on a stale
// refusal), read under wmu so the returned number is exactly the pair for the DNS the caller now
// holds — the API response must not re-read Gen() separately, or it reopens the torn pair at the
// write boundary that Snapshot closes at the read boundary.
func (s *Store) SetDNSIfGen(dns *model.DNSSettings, wantGen uint64) (uint64, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if got := s.Gen(); got != wantGen {
		return got, fmt.Errorf("%w: expected generation %d, current is %d", ErrStaleGen, wantGen, got)
	}
	p := s.snapshot()
	p.DNS = dns
	if err := s.publish(&p); err != nil {
		return s.Gen(), err
	}
	return s.Gen(), nil // under wmu: no other writer can bump between publish and this read
}

// persist atomically + durably writes p to disk: profile.json without the feed caches (those go to
// list-cache.json, see listcache.go). A profile.json that would not change is not rewritten, so a
// feed refresh costs no profile write at all.
func (s *Store) persist(p *model.Profile) error {
	if s.legacyEmbedded && s.cacheW != nil {
		// Migration: the profile on disk still holds the caches. Put them in list-cache.json durably
		// first, so no crash between the two writes loses them. The caches written are the ones being
		// published (p), not the ones on disk: a write that changes a cache too (a feed refresh as the
		// first write after the upgrade) then costs one write of the file, not one with the old caches
		// here and another with the new ones at the commit's flush.
		s.cacheW.Mark(func() ([]byte, error) { return renderListCache(p) })
		if err := s.cacheW.Flush(); err != nil {
			return fmt.Errorf("move routing-list feed caches to %s: %w", s.cachePath, err)
		}
	}
	data, err := json.MarshalIndent(stripFeedCaches(p), "", "  ")
	if err != nil {
		return err
	}
	d := profileDigest(data)
	if s.hasDigest && d == s.lastDigest {
		atomicfile.NoteSkip(s.path, len(data))
		return nil
	}
	if err := atomicfile.Write(s.path, data, 0o600); err != nil {
		return err
	}
	s.lastDigest, s.hasDigest = d, true
	s.legacyEmbedded = false
	return nil
}

// publish persists the mutated working copy and, ONLY if the durable write succeeds,
// atomically installs it as the new profile and bumps gen. On failure nothing is published:
// the previous profile stays live, so the in-memory state never diverges from disk — the
// router overlay can ENOSPC mid-edit, and a phantom in-RAM change that feeds an Apply yet
// vanishes on reboot is worse than a surfaced error. Callers must hold s.wmu, so the
// snapshot()..Store() window is atomic with respect to other writers.
func (s *Store) publish(p *model.Profile) error {
	settle(p)
	if err := s.refuseBreaking(p); err != nil {
		return err
	}
	return s.install(p)
}

// settle puts right what follows from the rest of the profile, for every writer.
func settle(p *model.Profile) {
	// A fastest list's pin, exclusions and Outbound follow its tunnels, which every other write can
	// change (a group member removed, an exit deleted). Validate refuses the mismatch, and a stored
	// profile that fails Validate fails every later Apply, so it is restored here for every writer.
	model.TidyListFastest(p)
	// The same for a tunnel's first peer, which is stored twice (model.SettleFirstPeer).
	model.SettleFirstPeers(p)
}

// RefusedError is a write refused for what it would store, not for a failure to store it.
type RefusedError struct{ error }

func (e *RefusedError) Unwrap() error { return e.error }

// refuseBreaking refuses the write that would take the profile from sound to broken.
func (s *Store) refuseBreaking(p *model.Profile) error {
	// A write may not switch something off while live references still point at it, nor aim a new
	// reference at something already off. The delete paths refuse exactly these references, but the
	// same break is reachable by ordinary edits that strand nothing and are answered 200 — disabling
	// an endpoint a rule targets, or pointing a rule at one that is already disabled. The stored
	// profile then fails Validate(), so EVERY later Apply fails, including applies that have nothing
	// to do with that reference, and nothing said so at the moment of the edit.
	//
	// The subject is Validate itself, not a second hand-written opinion about the same question that
	// would drift from it. Only the disabled-reference CLASS is refused: the other failures describe a
	// draft that is merely unfinished (a group whose members come next), which authoring depends on.
	//
	// Only a valid->invalid transition is refused. A profile that is ALREADY invalid keeps accepting
	// writes, or an operator could not repair one — the edit that fixes rule A would be refused
	// because rule B is still broken.
	prev, err := s.cur.Load(), p.Validate()
	if err != nil {
		var dre *model.DisabledRefError
		if errors.As(err, &dre) && prev != nil && prev.p.Validate() == nil {
			return &RefusedError{fmt.Errorf("this change would leave the profile unappliable: %w", err)}
		}
	}
	// A DNS server that asks a VPN connection's pushed resolvers is stranded by edits the check above
	// does not see: a connection switched to another protocol or engine fails validation with a plain
	// error, and on a profile already invalid for an unrelated reason nothing above runs at all. So the
	// newly stranded ones are found directly; one stranded before this write does not block the write
	// that repairs something else.
	if serr := newlyStrandedResolvers(prev, p); serr != nil {
		return serr
	}
	// What no later save completes (an id another object has, a port of 70000) is refused with the save
	// that brings it: stored, it blocked every Apply, and no backup of it could be restored.
	if err == nil || prev != nil && prev.p.ValidateStored() != nil {
		return nil
	}
	if err := p.ValidateStored(); err != nil {
		return &RefusedError{err}
	}
	return nil
}

// install writes p down and, only then, makes it the live profile. Callers hold s.wmu.
func (s *Store) install(p *model.Profile) error {
	if err := s.persist(p); err != nil {
		return err
	}
	// Install the profile and its bumped generation as ONE atomic snapshot, so a
	// lock-free reader never sees the new profile paired with the old gen. The caller
	// holds s.wmu, so reading the previous gen and computing gen+1 is race-free.
	var g uint64
	prev := s.cur.Load()
	if prev != nil {
		g = prev.gen
	}
	s.cur.Store(&published{p: p, gen: g + 1})
	// After the swap: the writer renders the profile current when it writes. Only when a cache changed:
	// marked on every publish, each commit's flush rendered the whole file only to skip it.
	if prev == nil || !sameListCaches(prev.p, p) {
		s.markListCache()
	}
	return nil
}

// Gen returns the current profile generation: it increments on every durably-committed
// mutation and never resets while the process lives. A reader that caches a value derived
// purely from the profile can compare Gen() to skip recomputing when nothing has changed.
// Each Open starts it at a random point (startGen), so callers compare generations for
// equality only; the number itself means nothing and a lower one is not necessarily older
// across a restart.
func (s *Store) Gen() uint64 {
	if cur := s.cur.Load(); cur != nil {
		return cur.gen
	}
	return 0
}

func removeString(ss []string, target string) []string {
	out := ss[:0]
	for _, s := range ss {
		if s != target {
			out = append(out, s)
		}
	}
	return out
}

// ReorderRoutingLists rewrites the routing-list order to match ids.
//
// The order is not cosmetic: the generator emits one route rule per list in slice order and sing-box
// takes the FIRST match, so moving a list changes which one wins. There is no order field — the
// slice order IS the order — so a reorder has to rewrite the slice.
//
// ids must name exactly the lists that exist, once each. A partial or padded list would silently
// drop or duplicate a routing list, and a reorder that quietly loses a rule is far worse than one
// that refuses.
func (s *Store) ReorderRoutingLists(ids []string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()

	byID := make(map[string]int, len(p.RoutingLists))
	for i := range p.RoutingLists {
		byID[p.RoutingLists[i].ID] = i
	}
	if len(ids) != len(p.RoutingLists) {
		return fmt.Errorf("reorder must list every routing list exactly once: got %d, have %d",
			len(ids), len(p.RoutingLists))
	}
	seen := make(map[string]bool, len(ids))
	out := make([]model.RoutingList, 0, len(ids))
	for _, id := range ids {
		idx, ok := byID[id]
		if !ok {
			return fmt.Errorf("reorder names unknown routing list %q", id)
		}
		if seen[id] {
			return fmt.Errorf("reorder names routing list %q twice", id)
		}
		seen[id] = true
		out = append(out, p.RoutingLists[idx])
	}
	p.RoutingLists = out
	return s.publish(&p)
}

// EndpointDependent names one thing that routes through an endpoint, in terms the panel can show.
type EndpointDependent struct {
	Kind string `json:"kind"` // "rule" | "routing_list" | "download_via" | "dns_detour" | "dns_server" | "group_member"
	ID   string `json:"id"`
	Name string `json:"name"`
}

// GroupDeleteBlockers lists what makes DeleteGroup refuse, in the same shape the endpoint path
// already uses.
//
// DeleteGroup answered with a sentence, so the panel could only show it raw:
// pointing the default route at a group and pressing Delete produced the toast `group
// "grp-order-probe" is used by rule "default"; repoint it first`, with nothing to act on. The
// endpoint path solved this long ago by naming its dependents; groups now answer the same way.
//
// The two conditions here are exactly the two DeleteGroup refuses on, and the test beside it pins
// that: a blocker list that drifts from the refusal would promise a delete the store then rejects.
func (s *Store) GroupDeleteBlockers(id string) []EndpointDependent {
	p := s.Profile()
	var out []EndpointDependent
	for _, r := range p.Rules {
		if r.Outbound == id {
			out = append(out, EndpointDependent{Kind: "rule", ID: r.ID, Name: r.ID})
		}
	}
	for _, g := range p.Groups {
		if g.ID != id && onlyMember(g.Members, id) {
			out = append(out, EndpointDependent{Kind: "sole_member_of", ID: g.ID, Name: g.Name})
		}
	}
	// Routing lists and DNS detours refuse too. A list shorter than the refusal (blockers empty while
	// the DELETE answers `group "auto" is used by DNS server "x" (detour)`) promises a delete the
	// store then rejects, which is the failure this function exists to prevent.
	for _, rl := range p.RoutingLists {
		if (rl.Outbound == id && !hasOtherTunnel(rl, id)) || rl.DownloadVia == id {
			out = append(out, EndpointDependent{Kind: "routing_list", ID: rl.ID, Name: rl.Name})
		}
	}
	if p.DNS != nil {
		for _, ds := range p.DNS.Servers {
			if ds.Detour == id {
				out = append(out, EndpointDependent{Kind: "dns_detour", ID: ds.Tag, Name: ds.Tag})
			}
		}
	}
	return out
}

// EndpointDependents lists everything that would dangle if this endpoint were removed.
//
// Refusing while naming only the first blocker is a dead end: the operator is told to "repoint it first" without being told what to repoint it to, and with several
// dependents they discover them one refusal at a time. Returning the whole set lets the panel offer
// a replacement and do it in one step.
func (s *Store) EndpointDependents(id string) []EndpointDependent {
	p := s.Profile()
	var out []EndpointDependent
	for _, r := range p.Rules {
		if r.Outbound == id {
			out = append(out, EndpointDependent{Kind: "rule", ID: r.ID, Name: r.ID})
		}
	}
	for _, rl := range p.RoutingLists {
		if rl.Outbound == id && !hasOtherTunnel(rl, id) {
			out = append(out, EndpointDependent{Kind: "routing_list", ID: rl.ID, Name: rl.Name})
		}
		if rl.DownloadVia == id {
			out = append(out, EndpointDependent{Kind: "download_via", ID: rl.ID, Name: rl.Name})
		}
	}
	if p.DNS != nil {
		for _, ds := range p.DNS.Servers {
			if ds.Detour == id {
				out = append(out, EndpointDependent{Kind: "dns_detour", ID: ds.Tag, Name: ds.Tag})
			}
			if usesVPNResolvers(ds, id) {
				out = append(out, EndpointDependent{Kind: "dns_server", ID: ds.Tag, Name: ds.Tag})
			}
		}
	}
	for _, g := range p.Groups {
		if onlyMember(g.Members, id) {
			out = append(out, EndpointDependent{Kind: "group_member", ID: g.ID, Name: g.Name})
		}
	}
	return out
}

// hasOtherTunnel reports whether a list names a tunnel besides id: removing id then moves the list to
// the next one (model.RepointListCandidates) instead of leaving it without an exit.
func hasOtherTunnel(rl model.RoutingList, id string) bool {
	for _, c := range rl.Candidates {
		if c != id {
			return true
		}
	}
	return false
}

// StrandedResolverError refuses a write that would leave an enabled DNS server asking the pushed
// resolvers of a connection that can no longer serve it. The HTTP layer answers it with 409, like a
// connection that cannot be switched off while something routes through it.
type StrandedResolverError struct {
	Resolvers []model.StrandedVPNResolver
}

func (e *StrandedResolverError) Error() string {
	r := e.Resolvers[0]
	msg := fmt.Sprintf("connection %q is used by DNS server %q, which asks the resolvers that connection pushes, "+
		"and after this change the connection %s. On the DNS page, point that server at another connection of "+
		"its type, or delete it together with the DNS rules that send names to it; then make this change",
		r.Endpoint, r.Tag, r.Why)
	if n := len(e.Resolvers) - 1; n > 0 {
		msg += fmt.Sprintf(" (%d more DNS server(s) are affected the same way)", n)
	}
	return msg
}

// newlyStrandedResolvers returns a *StrandedResolverError for the DNS servers next leaves stranded
// that prev did not, or nil.
func newlyStrandedResolvers(prev *published, next *model.Profile) error {
	now := model.StrandedVPNResolvers(next)
	if len(now) == 0 {
		return nil
	}
	before := map[string]bool{}
	if prev != nil && prev.p != nil {
		for _, r := range model.StrandedVPNResolvers(prev.p) {
			before[r.Tag+"\x00"+r.Endpoint] = true
		}
	}
	var fresh []model.StrandedVPNResolver
	for _, r := range now {
		if !before[r.Tag+"\x00"+r.Endpoint] {
			fresh = append(fresh, r)
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	return &StrandedResolverError{Resolvers: fresh}
}

// usesVPNResolvers reports an ENABLED DNS server that asks the resolvers connection id pushes. Only an
// enabled one depends on the connection: validation leaves a disabled one alone, which is what lets
// the paths below park it instead of deleting it.
func usesVPNResolvers(ds model.DNSServer, id string) bool {
	return ds.Enabled && model.IsVPNDNSType(ds.Type) && strings.TrimSpace(ds.Endpoint) == id
}

// parkVPNResolver switches off the DNS server tagged tag and every enabled DNS rule that sends names
// to it, keeping both. The rules have to go with it: an enabled rule aimed at a disabled server fails
// validation, and dropping them silently would send the VPN's private names to the default
// resolver.
func parkVPNResolver(dns *model.DNSSettings, tag string) {
	for i := range dns.Servers {
		if dns.Servers[i].Tag == tag {
			dns.Servers[i].Enabled = false
		}
	}
	for i := range dns.Rules {
		if dns.Rules[i].Server == tag {
			dns.Rules[i].Disabled = true
		}
	}
}

// EndpointReplacements are the outbounds a dependent may be moved to when an endpoint is deleted.
//
// Groups and the two builtins are offered alongside endpoints because a routing list may target any
// of them. A group that would be left empty by this deletion is excluded: moving a list onto it
// would trade one dangling reference for another.
func (s *Store) EndpointReplacements(id string) []string {
	p := s.Profile()
	out := []string{model.OutboundDirect, model.OutboundBlock}
	for _, e := range p.Endpoints {
		if e.ID != id {
			out = append(out, e.ID)
		}
	}
	for _, g := range p.Groups {
		if !onlyMember(g.Members, id) {
			out = append(out, g.ID)
		}
	}
	return out
}

// DeleteEndpointReplacing repoints every dependent onto replacement and then deletes the endpoint,
// as one published revision so no reader ever observes a dangling outbound.
//
// replacement "" keeps the old refuse-if-referenced behaviour, so a caller that has not asked for a
// move cannot silently rewrite routing.
func (s *Store) DeleteEndpointReplacing(id, replacement string) error {
	if replacement == "" {
		return s.DeleteEndpoint(id)
	}
	if replacement == id {
		return fmt.Errorf("endpoint %q cannot replace itself", id)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	if !outboundExists(&p, replacement) {
		return fmt.Errorf("replacement outbound %q does not exist", replacement)
	}
	// A group holds endpoints, not builtins or other groups, so a sole-member group can only be
	// repaired with another endpoint. Refusing here keeps the group valid instead of leaving one
	// that fails Validate() at the next Apply.
	replacementIsEndpoint := p.EndpointByID(replacement) != nil
	for _, g := range p.Groups {
		if onlyMember(g.Members, id) && !replacementIsEndpoint {
			return fmt.Errorf("group %q would be left with no members; choose a connection, not %q", g.ID, replacement)
		}
	}
	if err := carriedOnlyOver(&p, id); err != nil {
		return err
	}
	repointDependents(&p, id, replacement)
	kept := p.Endpoints[:0]
	found := false
	for _, e := range p.Endpoints {
		if e.ID == id {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return fmt.Errorf("endpoint %q not found", id)
	}
	p.Endpoints = kept
	for gi := range p.Groups {
		members := removeString(p.Groups[gi].Members, id)
		if len(members) == 0 && replacementIsEndpoint {
			members = []string{replacement}
		}
		p.Groups[gi].Members = members
	}
	pruneCarrierPath(&p, id)
	return s.publish(&p)
}

// repointDependents moves every rule, routing list, list download and DNS detour that points at id
// onto replacement. Deleting an endpoint and switching one off ask the same question of the same
// dependents, so they share the answer rather than each carrying its own copy of these four loops.
// Groups are NOT touched here: their membership rules differ between the two callers (a delete
// prunes the member, a disable swaps it), and that difference is the caller's to state.
func repointDependents(p *model.Profile, id, replacement string) {
	// A DNS detour and a list download are not routing decisions: "block" is a route action there, and
	// Validate refuses it. They fall back to no detour (direct), as parkDependents leaves them.
	viaReplacement := replacement
	if replacement == model.OutboundBlock {
		viaReplacement = ""
	}
	// A fastest list's tunnels first: Outbound follows them, so the loop below only moves a list that
	// was left with no tunnel at all.
	model.RepointListCandidates(p, id, replacement)
	for i := range p.Rules {
		if p.Rules[i].Outbound == id {
			p.Rules[i].Outbound = replacement
		}
	}
	for i := range p.RoutingLists {
		if p.RoutingLists[i].Outbound == id {
			p.RoutingLists[i].Outbound = replacement
		}
		if p.RoutingLists[i].DownloadVia == id {
			p.RoutingLists[i].DownloadVia = viaReplacement
		}
	}
	if p.DNS == nil {
		return
	}
	for i := range p.DNS.Servers {
		if p.DNS.Servers[i].Detour == id {
			p.DNS.Servers[i].Detour = viaReplacement
		}
	}
	// A server asking id's pushed resolvers can only move to another connection of the same protocol
	// that sing-box runs, is on, and has no such server yet (one per connection, model.validateDNS).
	// `direct`, a group or any other connection has no pushed resolvers, so there it is parked instead.
	for i := range p.DNS.Servers {
		ds := &p.DNS.Servers[i]
		if !usesVPNResolvers(*ds, id) {
			continue
		}
		if vpnResolverTarget(p, ds.Type, replacement) {
			ds.Endpoint = replacement
		} else {
			parkVPNResolver(p.DNS, ds.Tag)
		}
	}
}

// vpnResolverTarget reports whether connection id can take over a DNS server of type typ.
func vpnResolverTarget(p *model.Profile, typ, id string) bool {
	e := p.EndpointByID(id)
	if e == nil || !e.Enabled || e.Engine != model.EngineSingBox || string(e.Protocol) != typ {
		return false
	}
	for _, ds := range p.DNS.Servers {
		if usesVPNResolvers(ds, id) {
			return false
		}
	}
	return true
}

// parkDependents is the other half of that shared answer: everything pointing at id is moved onto
// `direct` and switched off, keeping its name, scope and CIDRs while routing nothing. It cannot
// simply blank the outbound — Validate() resolves the outbound of EVERY routing list and rule,
// enabled or not, so an empty tag would block every later Apply. Disabling matters as much as the
// retarget: left enabled on `direct`, those destinations would get real ISP routes, which is a
// routing decision nobody made.
func parkDependents(p *model.Profile, id string) {
	// A list with other tunnels keeps routing by them; only one left with none is parked.
	model.RepointListCandidates(p, id, "")
	for i := range p.Rules {
		if p.Rules[i].Outbound == id {
			p.Rules[i].Outbound = model.OutboundDirect
			p.Rules[i].Disabled = true
		}
	}
	for i := range p.RoutingLists {
		if p.RoutingLists[i].Outbound == id {
			p.RoutingLists[i].Outbound = model.OutboundDirect
			p.RoutingLists[i].Enabled = false
		}
		if p.RoutingLists[i].DownloadVia == id {
			p.RoutingLists[i].DownloadVia = ""
		}
	}
	if p.DNS == nil {
		return
	}
	for i := range p.DNS.Servers {
		if p.DNS.Servers[i].Detour == id {
			p.DNS.Servers[i].Detour = ""
		}
		if usesVPNResolvers(p.DNS.Servers[i], id) {
			parkVPNResolver(p.DNS, p.DNS.Servers[i].Tag)
		}
	}
}

// outboundExists reports whether a tag names something a dependent may point at.
func outboundExists(p *model.Profile, tag string) bool {
	switch tag {
	case model.OutboundDirect, model.OutboundBlock:
		return true
	}
	return p.EndpointByID(tag) != nil || p.GroupByID(tag) != nil
}

// DetachEndpointDependents parks everything that routes through an endpoint and then deletes it.
//
// This is the "delete it anyway, I will re-point the list later" path. It cannot simply blank the
// outbound: Validate() resolves the outbound of EVERY routing list and rule, enabled or not, so an
// empty or dangling tag would block every later Apply — the exact breakage the delete guard exists
// to prevent. Each dependent is therefore parked on `direct` and switched off, which keeps its
// CIDRs, its scope and its name intact while routing nothing until the operator chooses an exit.
//
// Disabling matters as much as the retarget: on a router where the kernel plane is live, leaving the
// list enabled on `direct` would install real ISP routes for those destinations, which is a routing
// decision nobody made.
func (s *Store) DetachEndpointDependents(id string) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	// A group with no members fails Validate(). Emptying one here would trade a dangling outbound
	// for an invalid group, so this case still needs a decision the operator has to make.
	for _, g := range p.Groups {
		if onlyMember(g.Members, id) {
			return fmt.Errorf("group %q has no other members; delete that group or pick a replacement connection", g.ID)
		}
	}
	// Nor is a carrier dropped here: the tunnel would then dial its server in the open, which is a
	// decision as well.
	if err := carriedOnlyOver(&p, id); err != nil {
		return err
	}
	parkDependents(&p, id)
	kept := p.Endpoints[:0]
	found := false
	for _, e := range p.Endpoints {
		if e.ID == id {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return fmt.Errorf("endpoint %q not found", id)
	}
	p.Endpoints = kept
	for gi := range p.Groups {
		p.Groups[gi].Members = removeString(p.Groups[gi].Members, id)
	}
	pruneCarrierPath(&p, id)
	return s.publish(&p)
}

// containsString reports membership; the member lists are short enough that a map would cost more
// than the scan.
func containsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

// replaceString swaps old for repl in a member list, dropping the entry rather than duplicating when
// repl is already a member — a group listing the same exit twice fails no validation but weights
// urltest twice, which nobody asked for.
func replaceString(ss []string, old, repl string) []string {
	out := make([]string, 0, len(ss))
	seen := make(map[string]bool, len(ss))
	for _, s := range ss {
		if s == old {
			s = repl
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// putEndpoint writes e over the endpoint carrying the same id. The disable paths below EDIT an exit
// the profile already holds; refusing an unknown id keeps them from quietly creating one.
// endpointRevCheck reads endpoint id's revision in p and refuses a write made At another (see Rev).
func endpointRevCheck(p *model.Profile, id string, rev Rev) (Saved, error) {
	var saved Saved
	cur := p.EndpointByID(id)
	if cur != nil {
		saved.Was = model.EndpointRev(*cur)
	}
	return saved, checkRev(rev, cur != nil, saved.Was)
}

func putEndpoint(p *model.Profile, e model.Endpoint) error {
	e.Import = "" // never stored (model.Endpoint.Import)
	for i := range p.Endpoints {
		if p.Endpoints[i].ID == e.ID {
			p.Endpoints[i] = e
			return nil
		}
	}
	return fmt.Errorf("endpoint %q not found", e.ID)
}

// EndpointDisableBlockers are the dependents that stand in the way of switching an endpoint OFF.
//
// Deleting and disabling break a reference the same way — a disabled endpoint is not emitted as an
// outbound either — so this is the delete set with one difference: EVERY group holding the endpoint
// blocks, not only a group it is the sole member of. Validate() rejects a group with a disabled
// member ("group %q: member %q is disabled"), where a delete merely prunes the membership.
func (s *Store) EndpointDisableBlockers(id string) []EndpointDependent {
	out := s.EndpointDependents(id)
	for _, g := range s.Profile().Groups {
		if containsString(g.Members, id) && !onlyMember(g.Members, id) {
			out = append(out, EndpointDependent{Kind: "group_member", ID: g.ID, Name: g.Name})
		}
	}
	return out
}

// EndpointDisableReplacements are the outbounds those blockers may be moved to. Same set a delete
// offers, minus the two builtins when a failover group holds the endpoint: a group member must be an
// endpoint or another group, so offering `direct` there would be offering a choice the store then refuses.
func (s *Store) EndpointDisableReplacements(id string) []string {
	out := s.EndpointReplacements(id)
	p := s.Profile()
	inGroup := false
	for _, g := range p.Groups {
		if containsString(g.Members, id) {
			inGroup = true
			break
		}
	}
	if !inGroup {
		return out
	}
	kept := out[:0]
	for _, o := range out {
		if o == model.OutboundDirect || o == model.OutboundBlock {
			continue
		}
		// A group that holds id, directly or through nested groups, would end up containing itself:
		// SetEndpointDisabledReplacing refuses it, so offering it would be offering a refusal.
		if groupReaches(&p, o, id) {
			continue
		}
		kept = append(kept, o)
	}
	return kept
}

// groupReaches reports whether group from holds target, directly or through nested groups. An id
// that is not a group reaches nothing. seen stops the walk on a profile that already has a cycle,
// which publish still accepts writes to so that it can be repaired.
func groupReaches(p *model.Profile, from, target string) bool {
	seen := map[string]bool{}
	var walk func(id string) bool
	walk = func(id string) bool {
		if seen[id] {
			return false
		}
		seen[id] = true
		g := p.GroupByID(id)
		if g == nil {
			return false
		}
		for _, m := range g.Members {
			if m == target || walk(m) {
				return true
			}
		}
		return false
	}
	return walk(from)
}

// SetEndpointDisabledReplacing switches an endpoint off and moves everything that routed through it
// onto replacement, as one published revision so no reader observes a dangling outbound.
//
// Switching an exit off was refused outright while anything still pointed at it, and the refusal
// named ids the operator never typed — `routing list "dom-test": outbound "external-nwg0"` — with no
// way forward from the switch they had just clicked. Deleting an endpoint has had the two honest
// answers to that question for a while (move the dependents, or park them); disabling one asks the
// same question of the same dependents, so it now gets the same two answers.
func (s *Store) SetEndpointDisabledReplacing(e model.Endpoint, replacement string) error {
	_, err := s.SetEndpointDisabledReplacingAt(e, replacement, AnyRev)
	return err
}

// SetEndpointDisabledReplacingAt is SetEndpointDisabledReplacing committed only while the stored
// endpoint is still at rev (see Rev).
func (s *Store) SetEndpointDisabledReplacingAt(e model.Endpoint, replacement string, rev Rev) (Saved, error) {
	if e.ID == "" {
		return Saved{}, errors.New("endpoint id is required")
	}
	if replacement == "" {
		return Saved{}, errors.New("a replacement outbound is required")
	}
	if replacement == e.ID {
		return Saved{}, fmt.Errorf("endpoint %q cannot replace itself", e.ID)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	saved, err := endpointRevCheck(&p, e.ID, rev)
	if err != nil {
		return saved, err
	}
	if !outboundExists(&p, replacement) {
		return saved, fmt.Errorf("replacement outbound %q does not exist", replacement)
	}
	if err := putEndpoint(&p, e); err != nil {
		return saved, err
	}
	// Every group holding e gets replacement in its place, so a replacement group that holds e
	// (itself, or through a nested group) ends up containing itself. Measured: g=[a,b], replacement
	// g saved g=[g b] with a 200. That is a self-member/cycle error, not the disabled-reference class
	// publish refuses, so it was stored and every later Apply failed until the group was fixed by hand.
	if groupReaches(&p, replacement, e.ID) {
		return Saved{}, fmt.Errorf("group %q holds this connection, so it cannot take its place; choose a connection or a group that does not contain it", replacement)
	}
	memberable := p.EndpointByID(replacement) != nil || p.GroupByID(replacement) != nil
	for gi := range p.Groups {
		if !containsString(p.Groups[gi].Members, e.ID) {
			continue
		}
		if !memberable {
			return Saved{}, fmt.Errorf("group %q holds this connection; %q cannot be a member — choose a connection or a group", p.Groups[gi].ID, replacement)
		}
		p.Groups[gi].Members = replaceString(p.Groups[gi].Members, e.ID, replacement)
	}
	repointDependents(&p, e.ID, replacement)
	if err := s.publish(&p); err != nil {
		return saved, err
	}
	saved.Rev = model.EndpointRev(e)
	return saved, nil
}

// SetEndpointDisabledDetaching switches an endpoint off and parks everything that routed through it
// — the "switch it off anyway, I will re-point these later" path, and the exact counterpart of
// DetachEndpointDependents for a delete. Dependents keep their names, scopes and CIDRs; each is
// moved onto `direct` and switched off, so nothing silently starts routing over the ISP instead.
//
// A group loses the endpoint from its members rather than keeping a disabled one, which Validate()
// rejects. The dialog that offers this lists the group, so it is a choice and not a surprise.
func (s *Store) SetEndpointDisabledDetaching(e model.Endpoint) error {
	_, err := s.SetEndpointDisabledDetachingAt(e, AnyRev)
	return err
}

// SetEndpointDisabledDetachingAt is SetEndpointDisabledDetaching committed only while the stored
// endpoint is still at rev (see Rev).
func (s *Store) SetEndpointDisabledDetachingAt(e model.Endpoint, rev Rev) (Saved, error) {
	if e.ID == "" {
		return Saved{}, errors.New("endpoint id is required")
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	saved, err := endpointRevCheck(&p, e.ID, rev)
	if err != nil {
		return saved, err
	}
	for _, g := range p.Groups {
		if onlyMember(g.Members, e.ID) {
			return Saved{}, fmt.Errorf("group %q has no other members; delete that group or pick a replacement connection", g.ID)
		}
	}
	if err := putEndpoint(&p, e); err != nil {
		return saved, err
	}
	parkDependents(&p, e.ID)
	for gi := range p.Groups {
		p.Groups[gi].Members = removeString(p.Groups[gi].Members, e.ID)
	}
	if err := s.publish(&p); err != nil {
		return saved, err
	}
	saved.Rev = model.EndpointRev(e)
	return saved, nil
}

// GroupReplacements are the outbounds a dependent may be moved to when a group is deleted: the
// builtins, every connection, and every other group that does not hold this one as a member.
func (s *Store) GroupReplacements(id string) []string {
	p := s.Profile()
	out := []string{model.OutboundDirect, model.OutboundBlock}
	for _, e := range p.Endpoints {
		out = append(out, e.ID)
	}
	for _, g := range p.Groups {
		if g.ID != id && !groupReplacementLoops(&p, id, g.ID) {
			out = append(out, g.ID)
		}
	}
	return out
}

// DeleteGroupReplacing deletes a group together with what points at it, in one published revision,
// so a delete never ends in "remove every mention first".
//
//   - replacement != "": every rule, routing list, list download and DNS detour that used the group
//     moves onto replacement (another group, a connection, or `direct`), and a group that nested this
//     one takes replacement as the member instead when that is a connection or a group;
//   - detach: the same dependents are parked (parkDependents): kept with their addresses, pointed at
//     `direct` and switched off, until the operator gives them an exit;
//   - neither: the old refuse-if-referenced behaviour (DeleteGroup).
func (s *Store) DeleteGroupReplacing(id, replacement string, detach bool) error {
	if replacement == "" && !detach {
		return s.DeleteGroup(id)
	}
	if replacement == id {
		return fmt.Errorf("group %q cannot replace itself", id)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	if p.GroupByID(id) == nil {
		return fmt.Errorf("group %q not found", id)
	}
	holdsMembers := replacement != "" && (p.EndpointByID(replacement) != nil || p.GroupByID(replacement) != nil)
	if replacement != "" {
		if !outboundExists(&p, replacement) {
			return fmt.Errorf("replacement outbound %q does not exist", replacement)
		}
		if groupReplacementLoops(&p, id, replacement) {
			return fmt.Errorf("group %q is part of a group that holds %q, so it cannot take its place: that would make a loop; choose a connection or another group", replacement, id)
		}
	}
	for _, g := range p.Groups {
		if g.ID != id && onlyMember(g.Members, id) && !holdsMembers {
			return fmt.Errorf("group %q has no other member than %q; choose a connection or a group to take its place, or delete group %q first", g.ID, id, g.ID)
		}
	}
	if replacement != "" {
		repointDependents(&p, id, replacement)
	} else {
		parkDependents(&p, id)
	}
	kept := p.Groups[:0]
	for _, g := range p.Groups {
		if g.ID != id {
			kept = append(kept, g)
		}
	}
	p.Groups = kept
	for gi := range p.Groups {
		members := p.Groups[gi].Members
		if !containsString(members, id) {
			continue
		}
		if holdsMembers {
			p.Groups[gi].Members = replaceString(members, id, replacement)
		} else {
			p.Groups[gi].Members = removeString(members, id)
		}
	}
	return s.publish(&p)
}

// RoutingListDNSRules lists the enabled DNS rules that name a routing list as a rule_set, the ones
// DeleteRoutingList refuses on.
func (s *Store) RoutingListDNSRules(id string) []EndpointDependent {
	p := s.Profile()
	var out []EndpointDependent
	if p.DNS == nil {
		return out
	}
	for _, r := range p.DNS.Rules {
		if r.Disabled {
			continue
		}
		if containsString(r.RuleSets, id) {
			out = append(out, EndpointDependent{Kind: "dns_rule", ID: r.ID, Name: r.ID})
		}
	}
	return out
}

// DeleteRoutingListDetaching deletes a routing list and takes it out of the DNS rules that name it, as
// one revision. A rule that matched on nothing but this list is removed with it: left with no matcher
// it would send every query to its server. A rule with other matchers keeps them.
func (s *Store) DeleteRoutingListDetaching(id string) error {
	_, err := s.DeleteRoutingListUndoable(id, true)
	return err
}

// groupReplacementLoops reports whether putting group repl where group id was would close a loop: some
// group that holds id would then hold repl, and repl holds it (directly or through other groups).
func groupReplacementLoops(p *model.Profile, id, repl string) bool {
	if p.GroupByID(repl) == nil {
		return false
	}
	reach := map[string]bool{repl: true}
	stack := []string{repl}
	for len(stack) > 0 {
		g := p.GroupByID(stack[len(stack)-1])
		stack = stack[:len(stack)-1]
		if g == nil {
			continue
		}
		for _, m := range g.Members {
			if m != id && !reach[m] && p.GroupByID(m) != nil {
				reach[m] = true
				stack = append(stack, m)
			}
		}
	}
	for _, g := range p.Groups {
		if g.ID != id && containsString(g.Members, id) && reach[g.ID] {
			return true
		}
	}
	return false
}
