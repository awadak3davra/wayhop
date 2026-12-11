package fakeip

import (
	"bufio"
	"container/list"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMax     = 4096
	defaultIdleTTL = 6 * time.Hour
)

// Config controls a Pool.
type Config struct {
	Prefix  netip.Prefix
	Max     int
	IdleTTL time.Duration
	Now     func() time.Time
	OnEvict func(Entry)
	// Start is where handing out begins; zero or outside the usable range means the first address.
	// A random start keeps a fresh pool from reissuing the addresses clients still cache.
	Start netip.Addr
	// MinEvictAge: a full pool refuses a new name rather than evict a mapping used more recently than
	// this (clients may still hold its answer). Zero evicts the oldest whatever its age.
	MinEvictAge time.Duration
	// Parent names the share a name counts in: the listed suffix it matched. With it, a full pool
	// whose mappings are all fresh makes room inside the parent that holds the most (Assign) instead
	// of refusing the name. Nil: it refuses, whoever filled it. Called from Assign and Load before the
	// pool's own lock is taken.
	Parent func(name string) string
}

// Entry is one name-to-address mapping.
type Entry struct {
	Name     string
	Group    string
	Fake     netip.Addr
	Real     []netip.Addr
	Created  time.Time
	LastUsed time.Time
}

// Pool owns a finite set of FakeIP mappings.
type Pool struct {
	mu          sync.Mutex
	prefix      netip.Prefix
	first       netip.Addr
	last        netip.Addr
	next        netip.Addr
	poolSize    uint64
	max         int
	idleTTL     time.Duration
	minEvictAge time.Duration
	now         func() time.Time
	onEvict     func(Entry)
	parentOf    func(string) string
	byName      map[string]*mapping
	byFake      map[netip.Addr]*mapping
	parents     map[string]int // mappings per parent; no key at zero
	lru         *list.List
}

type mapping struct {
	entry  Entry
	parent string
	elem   *list.Element
}

// New validates cfg and creates an empty pool.
func New(cfg Config) (*Pool, error) {
	if !cfg.Prefix.IsValid() {
		return nil, errors.New("fakeip: prefix is required")
	}
	if !cfg.Prefix.Addr().Is4() {
		return nil, errors.New("fakeip: prefix must be IPv4")
	}
	prefix := cfg.Prefix.Masked()
	size := uint64(1) << uint(32-prefix.Bits())
	if size <= 2 {
		return nil, errors.New("fakeip: prefix has no usable addresses")
	}
	usable := size - 2

	max := cfg.Max
	if max == 0 {
		max = defaultMax
	}
	if max < 0 {
		return nil, errors.New("fakeip: max must be positive")
	}
	if uint64(max) > usable {
		return nil, errors.New("fakeip: max exceeds pool size")
	}

	idleTTL := cfg.IdleTTL
	if idleTTL == 0 {
		idleTTL = defaultIdleTTL
	}
	if idleTTL < 0 {
		return nil, errors.New("fakeip: idle TTL must be positive")
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}

	network := prefix.Addr().As4()
	base := binary.BigEndian.Uint32(network[:])
	var broadcastBytes [4]byte
	binary.BigEndian.PutUint32(broadcastBytes[:], base+uint32(size-1))
	broadcast := netip.AddrFrom4(broadcastBytes)

	first, last := prefix.Addr().Next(), broadcast.Prev()
	start := first
	if s := cfg.Start; s.Is4() && first.Compare(s) <= 0 && s.Compare(last) <= 0 {
		start = s
	}
	return &Pool{
		prefix:      prefix,
		first:       first,
		last:        last,
		next:        start,
		poolSize:    usable,
		max:         max,
		idleTTL:     idleTTL,
		minEvictAge: cfg.MinEvictAge,
		now:         now,
		onEvict:     cfg.OnEvict,
		parentOf:    cfg.Parent,
		byName:      make(map[string]*mapping),
		byFake:      make(map[netip.Addr]*mapping),
		parents:     make(map[string]int),
		lru:         list.New(),
	}, nil
}

// Assign creates or reuses a mapping. Invalid names return an Entry with a
// zero Fake and both flags false.
func (p *Pool) Assign(name, group string) (e Entry, created, changed bool) {
	name, ok := normalizeName(name)
	if !ok {
		return Entry{}, false, false
	}
	now := p.now()
	parent := ""
	if p.parentOf != nil {
		parent = p.parentOf(name)
	}

	p.mu.Lock()
	if m := p.byName[name]; m != nil {
		changed = m.entry.Group != group
		m.entry.Group = group
		m.entry.LastUsed = now
		p.lru.MoveToBack(m.elem)
		e = cloneEntry(m.entry)
		p.mu.Unlock()
		return e, false, changed
	}

	var evicted *mapping
	if len(p.byName) >= p.max {
		// One client asking random names under a wildcard suffix must not push out the mappings other
		// clients are using (their cached fakes would be refused): a full pool whose oldest mapping is
		// still fresh does not evict it.
		if front := p.lru.Front(); front != nil && p.minEvictAge > 0 &&
			now.Sub(front.Value.(*mapping).entry.LastUsed) < p.minEvictAge {
			// Refusing every new name instead was the other half of the same attack: that client
			// asks its names again every few minutes, which costs it nothing and keeps all of them
			// fresh, and no other name got a mapping for as long as it went on. The room is made
			// where the pool is crowded: in the parent that holds the most, its own oldest goes.
			// A new name of that very parent is still refused, so the crowd cannot churn.
			if evicted = p.crowdedOldestLocked(parent); evicted == nil {
				p.mu.Unlock()
				return Entry{}, false, false
			}
			p.removeLocked(evicted)
		} else {
			evicted = p.evictOldestLocked()
		}
	}
	fake := p.allocateLocked()
	if !fake.IsValid() {
		p.mu.Unlock()
		panic("fakeip: free address invariant violated")
	}
	m := &mapping{entry: Entry{
		Name:     name,
		Group:    group,
		Fake:     fake,
		Created:  now,
		LastUsed: now,
	}, parent: parent}
	m.elem = p.lru.PushBack(m)
	p.byName[name] = m
	p.byFake[fake] = m
	p.parents[parent]++
	e = cloneEntry(m.entry)
	p.mu.Unlock()

	if evicted != nil && p.onEvict != nil {
		p.onEvict(cloneEntry(evicted.entry))
	}
	return e, true, false
}

// SetReal replaces the known real IPv4 set without changing its idle time.
func (p *Pool) SetReal(name string, real []netip.Addr) (e Entry, changed bool) {
	name, ok := normalizeName(name)
	if !ok {
		return Entry{}, false
	}
	real = cleanReal(real)

	p.mu.Lock()
	m := p.byName[name]
	if m == nil {
		p.mu.Unlock()
		return Entry{}, false
	}
	changed = !sameAddrSet(m.entry.Real, real)
	if changed {
		m.entry.Real = real
	}
	e = cloneEntry(m.entry)
	p.mu.Unlock()
	return e, changed
}

// ByFake looks up a mapping by its synthetic address.
func (p *Pool) ByFake(fake netip.Addr) (Entry, bool) {
	p.mu.Lock()
	m := p.byFake[fake]
	if m == nil {
		p.mu.Unlock()
		return Entry{}, false
	}
	e := cloneEntry(m.entry)
	p.mu.Unlock()
	return e, true
}

// ByName looks up a normalized name.
func (p *Pool) ByName(name string) (Entry, bool) {
	name, ok := normalizeName(name)
	if !ok {
		return Entry{}, false
	}
	p.mu.Lock()
	m := p.byName[name]
	if m == nil {
		p.mu.Unlock()
		return Entry{}, false
	}
	e := cloneEntry(m.entry)
	p.mu.Unlock()
	return e, true
}

// Touch records traffic on a fake address.
func (p *Pool) Touch(fake netip.Addr) bool {
	now := p.now()
	p.mu.Lock()
	m := p.byFake[fake]
	if m == nil {
		p.mu.Unlock()
		return false
	}
	m.entry.LastUsed = now
	p.lru.MoveToBack(m.elem)
	p.mu.Unlock()
	return true
}

// Expire removes all mappings that have reached IdleTTL.
func (p *Pool) Expire() []Entry {
	now := p.now()
	var expired []Entry

	p.mu.Lock()
	for _, m := range p.byName {
		if now.Sub(m.entry.LastUsed) >= p.idleTTL {
			expired = append(expired, cloneEntry(m.entry))
			p.removeLocked(m)
		}
	}
	p.mu.Unlock()

	sortEntries(expired)
	if p.onEvict != nil {
		for _, e := range expired {
			p.onEvict(cloneEntry(e))
		}
	}
	return expired
}

// Remove deletes a name without invoking OnEvict.
func (p *Pool) Remove(name string) (Entry, bool) {
	name, ok := normalizeName(name)
	if !ok {
		return Entry{}, false
	}
	p.mu.Lock()
	m := p.byName[name]
	if m == nil {
		p.mu.Unlock()
		return Entry{}, false
	}
	p.removeLocked(m)
	e := cloneEntry(m.entry)
	p.mu.Unlock()
	return e, true
}

// Entries returns an address-sorted snapshot.
func (p *Pool) Entries() []Entry {
	p.mu.Lock()
	entries := make([]Entry, 0, len(p.byName))
	for _, m := range p.byName {
		entries = append(entries, cloneEntry(m.entry))
	}
	p.mu.Unlock()
	sortEntries(entries)
	return entries
}

// Len returns the number of live mappings.
func (p *Pool) Len() int {
	p.mu.Lock()
	n := len(p.byName)
	p.mu.Unlock()
	return n
}

// Save writes the line-oriented snapshot format.
func (p *Pool) Save(w io.Writer) error {
	for _, e := range p.Entries() {
		group := e.Group
		if group == "" {
			group = "-"
		}
		real := "-"
		if len(e.Real) != 0 {
			addresses := make([]string, len(e.Real))
			for i, addr := range e.Real {
				addresses[i] = addr.String()
			}
			real = strings.Join(addresses, ",")
		}
		if _, err := fmt.Fprintf(w, "%s %s %s %s %d %d\n",
			e.Fake, e.Name, group, real, e.Created.Unix(), e.LastUsed.Unix()); err != nil {
			return err
		}
	}
	return nil
}

// Load adds valid snapshot lines and counts every line it skips.
func (p *Pool) Load(r io.Reader) (loaded, skipped int, err error) {
	now := p.now()
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 6 {
			skipped++
			continue
		}
		e, ok := p.parseEntry(fields)
		if !ok || now.Sub(e.LastUsed) >= p.idleTTL {
			skipped++
			continue
		}

		parent := ""
		if p.parentOf != nil {
			parent = p.parentOf(e.Name)
		}
		p.mu.Lock()
		if len(p.byName) >= p.max || p.byName[e.Name] != nil || p.byFake[e.Fake] != nil {
			p.mu.Unlock()
			skipped++
			continue
		}
		m := &mapping{entry: e, parent: parent}
		m.elem = p.lru.PushBack(m)
		p.byName[e.Name] = m
		p.byFake[e.Fake] = m
		p.parents[parent]++
		p.mu.Unlock()
		loaded++
	}
	if err := scanner.Err(); err != nil {
		return loaded, skipped, err
	}
	return loaded, skipped, nil
}

func (p *Pool) parseEntry(fields []string) (Entry, bool) {
	fake, err := netip.ParseAddr(fields[0])
	if err != nil || !fake.Is4() || !p.prefix.Contains(fake) ||
		fake.Compare(p.first) < 0 || fake.Compare(p.last) > 0 {
		return Entry{}, false
	}
	name, ok := normalizeName(fields[1])
	if !ok {
		return Entry{}, false
	}
	group := fields[2]
	if group == "-" {
		group = ""
	}

	var real []netip.Addr
	if fields[3] != "-" {
		parts := strings.Split(fields[3], ",")
		real = make([]netip.Addr, 0, len(parts))
		for _, part := range parts {
			addr, err := netip.ParseAddr(part)
			if err != nil || !addr.Is4() {
				return Entry{}, false
			}
			real = append(real, addr)
		}
		real = cleanReal(real)
	}
	created, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return Entry{}, false
	}
	lastUsed, err := strconv.ParseInt(fields[5], 10, 64)
	if err != nil {
		return Entry{}, false
	}
	return Entry{
		Name:     name,
		Group:    group,
		Fake:     fake,
		Real:     real,
		Created:  time.Unix(created, 0),
		LastUsed: time.Unix(lastUsed, 0),
	}, true
}

func (p *Pool) allocateLocked() netip.Addr {
	candidate := p.next
	for i := uint64(0); i < p.poolSize; i++ {
		next := p.advance(candidate)
		if p.byFake[candidate] == nil {
			p.next = next
			return candidate
		}
		candidate = next
	}
	return netip.Addr{}
}

func (p *Pool) advance(addr netip.Addr) netip.Addr {
	if addr == p.last {
		return p.first
	}
	return addr.Next()
}

func (p *Pool) evictOldestLocked() *mapping {
	var oldest *mapping
	for elem := p.lru.Front(); elem != nil; elem = elem.Next() {
		m := elem.Value.(*mapping)
		if oldest == nil || m.entry.LastUsed.Before(oldest.entry.LastUsed) {
			oldest = m
		}
	}
	if oldest != nil {
		p.removeLocked(oldest)
	}
	return oldest
}

// crowdedOldestLocked is the least recently used mapping of the parent that holds the most, for a new
// name of parent newcomer. Nil when there is no room to make: no parent holds a real share of the
// pool (a sixty-fourth, at least two), as in a pool filled evenly by many small parents; or the
// newcomer is of the crowd itself. That last case is what keeps a flood under one suffix costing
// nothing once the pool is full: its names would otherwise push each other out, a kernel program
// apiece, for as long as it ran.
func (p *Pool) crowdedOldestLocked(newcomer string) *mapping {
	if p.parentOf == nil {
		return nil
	}
	share := p.max / 64
	if share < 2 {
		share = 2
	}
	crowd, held := "", 0
	for parent, n := range p.parents {
		if n > held || n == held && parent < crowd {
			crowd, held = parent, n
		}
	}
	if held < share || crowd == newcomer {
		return nil
	}
	var oldest *mapping
	for elem := p.lru.Front(); elem != nil; elem = elem.Next() {
		m := elem.Value.(*mapping)
		if m.parent == crowd && (oldest == nil || m.entry.LastUsed.Before(oldest.entry.LastUsed)) {
			oldest = m
		}
	}
	return oldest
}

func (p *Pool) removeLocked(m *mapping) {
	delete(p.byName, m.entry.Name)
	delete(p.byFake, m.entry.Fake)
	p.lru.Remove(m.elem)
	if p.parents[m.parent]--; p.parents[m.parent] <= 0 {
		delete(p.parents, m.parent)
	}
}

// normalizeName lowercases a host name and strips one trailing dot. Only host-name characters are
// taken: a name is a field of the snapshot line, and anything else in it would split the line.
func normalizeName(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" || len(name) > 253 {
		return "", false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return "", false
		}
	}
	return name, true
}

func cleanReal(real []netip.Addr) []netip.Addr {
	if len(real) == 0 {
		return nil
	}
	clean := make([]netip.Addr, 0, len(real))
	seen := make(map[netip.Addr]struct{}, len(real))
	for _, addr := range real {
		if !addr.Is4() {
			continue
		}
		if _, exists := seen[addr]; exists {
			continue
		}
		seen[addr] = struct{}{}
		clean = append(clean, addr)
	}
	return clean
}

func sameAddrSet(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	set := make(map[netip.Addr]struct{}, len(a))
	for _, addr := range a {
		set[addr] = struct{}{}
	}
	for _, addr := range b {
		if _, exists := set[addr]; !exists {
			return false
		}
	}
	return true
}

func cloneEntry(e Entry) Entry {
	e.Real = append([]netip.Addr(nil), e.Real...)
	return e
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Fake.Compare(entries[j].Fake) < 0
	})
}
