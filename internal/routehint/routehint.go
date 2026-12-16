// Package routehint finds sites that do not open directly (plan stage 3.1): connections that leave
// through the provider and then hang, counted by the address they went to and named by what the
// router's own resolver answered for it. It only collects and counts; checking a candidate through
// an exit and offering it for a list is the server's. Everything here is in RAM and bounded.
package routehint

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Bounds. A name entry is an address and a short string (about 80 bytes with the map's own cost), so
// the table stays near a third of a megabyte; the flow and address tables are smaller still.
const (
	MaxNames = 4096
	MaxFlows = 2048
	MaxAddrs = 512
	// NameLife is how long an answer names its address: long enough to cover the window below, and
	// the answer's own TTL is not used because a client keeps using an address well past it.
	NameLife = 2 * time.Hour
	// Window is how far back hangs are counted.
	Window = 30 * time.Minute
	// Threshold is how many hung connections to one address, with none that worked, make it a
	// candidate.
	Threshold = 3
)

type nameEntry struct {
	name string
	seen time.Time
}

// Names maps an address to the name the resolver last answered it for.
type Names struct {
	mu sync.Mutex
	m  map[netip.Addr]nameEntry
}

// NewNames returns an empty table.
func NewNames() *Names { return &Names{m: map[netip.Addr]nameEntry{}} }

// Note records that name resolved to addrs at now. When full, the oldest entries make room.
func (n *Names) Note(name string, addrs []netip.Addr, now time.Time) {
	if name == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, a := range addrs {
		n.m[a.Unmap()] = nameEntry{name, now}
	}
	if len(n.m) > MaxNames {
		n.evictLocked(now)
	}
}

func (n *Names) evictLocked(now time.Time) {
	type kv struct {
		a    netip.Addr
		seen time.Time
	}
	all := make([]kv, 0, len(n.m))
	for a, e := range n.m {
		if now.Sub(e.seen) > NameLife {
			delete(n.m, a)
			continue
		}
		all = append(all, kv{a, e.seen})
	}
	if len(n.m) <= MaxNames {
		return
	}
	sort.Slice(all, func(i, j int) bool { return all[i].seen.Before(all[j].seen) })
	for _, x := range all[:len(n.m)-MaxNames*3/4] { // down to three quarters, so eviction is rare
		delete(n.m, x.a)
	}
}

// Lookup returns the name addr was last answered for, if that is recent.
func (n *Names) Lookup(addr netip.Addr, now time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	e, ok := n.m[addr.Unmap()]
	if !ok || now.Sub(e.seen) > NameLife {
		return "", false
	}
	return e.name, true
}

// Len is how many addresses are named.
func (n *Names) Len() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.m)
}

// Flow is one connection as the tracker reads it from the kernel's connection table.
type Flow struct {
	Key   string // the flow's identity: protocol, both ends, both ports
	Dst   netip.Addr
	Dport int
	TCP   bool
	State string // TCP state as conntrack prints it; "UNREPLIED" for a flow nothing answered
	Up    int64  // bytes the client sent
	Down  int64  // bytes it got back
	Mark  uint32 // 0 = it left through the provider, which is the only kind looked at
}

// hung reports whether a direct web connection looks stuck: nothing came back to the handshake, or
// the client sent its TLS hello (a few hundred bytes) and got next to nothing. A tracker sees the same
// flow on several reads; Observe counts one only after two reads in a row found it hung.
func (f Flow) hung() bool {
	if !f.TCP || f.Mark != 0 || (f.Dport != 443 && f.Dport != 80) {
		return false
	}
	switch f.State {
	case "SYN_SENT", "UNREPLIED":
		return true
	case "ESTABLISHED":
		return f.Up >= 200 && f.Down < 1024
	}
	return false
}

// worked reports a direct web connection that clearly carried a reply.
func (f Flow) worked() bool {
	return f.TCP && f.Mark == 0 && (f.Dport == 443 || f.Dport == 80) && f.Down >= 16*1024
}

type addrStat struct {
	hung   []time.Time // when each hung flow was counted, oldest first
	worked time.Time   // the last time a flow to it worked
}

// Tracker counts hung and working direct connections per address.
type Tracker struct {
	mu      sync.Mutex
	pending map[string]bool      // flows found hung on the previous read
	counted map[string]time.Time // flows already counted, so one flow counts once
	addrs   map[netip.Addr]*addrStat
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker {
	return &Tracker{pending: map[string]bool{}, counted: map[string]time.Time{}, addrs: map[netip.Addr]*addrStat{}}
}

// Observe takes one full read of the connection table. isPublic filters out the router's own and the
// LAN's addresses.
func (t *Tracker) Observe(now time.Time, flows []Flow, isPublic func(netip.Addr) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := map[string]bool{}
	for _, f := range flows {
		if !f.Dst.IsValid() || !isPublic(f.Dst) {
			continue
		}
		dst := f.Dst.Unmap()
		if f.worked() {
			t.stat(dst).worked = now
			continue
		}
		if !f.hung() {
			continue
		}
		if !t.pending[f.Key] {
			if len(next) < MaxFlows {
				next[f.Key] = true
			}
			continue
		}
		next[f.Key] = true
		if _, done := t.counted[f.Key]; done || len(t.counted) >= MaxFlows {
			continue
		}
		t.counted[f.Key] = now
		if st := t.stat(dst); st != nil {
			st.hung = append(st.hung, now)
		}
	}
	t.pending = next
	t.pruneLocked(now)
}

func (t *Tracker) stat(a netip.Addr) *addrStat {
	st := t.addrs[a]
	if st == nil {
		if len(t.addrs) >= MaxAddrs {
			return &addrStat{} // full: counted nowhere
		}
		st = &addrStat{}
		t.addrs[a] = st
	}
	return st
}

func (t *Tracker) pruneLocked(now time.Time) {
	for k, at := range t.counted {
		if now.Sub(at) > Window {
			delete(t.counted, k)
		}
	}
	for a, st := range t.addrs {
		i := 0
		for i < len(st.hung) && now.Sub(st.hung[i]) > Window {
			i++
		}
		st.hung = st.hung[i:]
		if len(st.hung) == 0 && now.Sub(st.worked) > Window {
			delete(t.addrs, a)
		}
	}
}

// Candidate is a site whose direct connections hang.
type Candidate struct {
	Name  string       `json:"name,omitempty"` // "" when the resolver never answered for these addresses
	Addrs []netip.Addr `json:"addrs"`
	Hung  int          `json:"hung"` // hung connections in the window, all addresses together
}

// Candidates are the addresses with at least Threshold hung connections in the window and none that
// worked in it, grouped by the name they resolved from, most hung first.
func (t *Tracker) Candidates(now time.Time, names *Names) []Candidate {
	t.mu.Lock()
	defer t.mu.Unlock()
	byName := map[string]*Candidate{}
	var out []*Candidate
	for a, st := range t.addrs {
		if len(st.hung) < Threshold || now.Sub(st.worked) <= Window {
			continue
		}
		name, _ := names.Lookup(a, now)
		key := name
		if key == "" {
			key = a.String()
		}
		c := byName[key]
		if c == nil {
			c = &Candidate{Name: name}
			byName[key] = c
			out = append(out, c)
		}
		c.Addrs = append(c.Addrs, a)
		c.Hung += len(st.hung)
	}
	res := make([]Candidate, 0, len(out))
	for _, c := range out {
		sort.Slice(c.Addrs, func(i, j int) bool { return c.Addrs[i].Less(c.Addrs[j]) })
		res = append(res, *c)
	}
	sort.Slice(res, func(i, j int) bool {
		if res[i].Hung != res[j].Hung {
			return res[i].Hung > res[j].Hung
		}
		return res[i].Name < res[j].Name
	})
	return res
}
