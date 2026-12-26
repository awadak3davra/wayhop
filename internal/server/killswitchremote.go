package server

import (
	"log"
	"os"
	"slices"
	"sort"
	"sync"

	"wayhop/internal/pbr"
)

// killswitchremote.go tells the nft guard the prefixes of the kill-switched remote rule-set lists
// (pbr NamesHold.Remote). The plan carries only such a list's id; its content is the daemon's RAM
// copy. Without it the guard, and its boot copy on flash, held none of the list's prefixes: from the
// network's start (S20) until WayHop had loaded the list (S95 and later), while the list was not
// fetched yet, and for up to a reconcile tick whenever wayhop_pbr was lost, they left by the provider.
//
// Where the prefixes come from, in order:
//
//   - The content the plane holds (fastDNS.live), then the RAM copy (fastDNS.remote, which at a start
//     is the copy on flash, remote-lists.json.gz). Only content of the source the plan was reviewed
//     with, as the plane is filled.
//   - Neither: the prefixes the guard last held for that list and source. The boot copy
//     (ks-guard.nft) is read for them once per run, so a start without a copy of the list (none on
//     flash, a source edited since the Apply) keeps the prefixes the boot loaded instead of
//     replacing the guard with one that has none. Fail closed: the plane marks none of them then,
//     the main table sends them to the provider, and the guard drops them there.
//   - Nothing known at all (the list was never loaded on this router with a guard in place): the
//     guard has no prefix of it. Its names are still covered as every kill-switched rule-set list's
//     are (pbr killSwitchedNameSets: the learned addresses, and in hybrid mode the names hold); this
//     is logged once per list.
//
// The snapshot changes only at an install and at the reconcile tick, which reloads the guard when it
// did: the install and the postcheck must render the same guard, or the marker would read as drift
// and the whole plane would be reinstalled for a list refresh.

// ksGuardRemoteMax bounds the remote prefixes the guard copies, all lists together: one list at the
// fast plane's own bound (fastRemoteMaxCIDRs). The boot copy on flash is then a few MB at most. A
// list past it is left out of the guard and logged; Review refuses it (guardRemoteOverFindings), and
// says when the guard is large.
const ksGuardRemoteMax = fastRemoteMaxCIDRs

// ksGuardFileMax bounds the boot copy read back.
const ksGuardFileMax = 32 << 20

type ksRemote struct {
	mu     sync.Mutex
	seeded bool
	lists  map[string]pbr.GuardRemote // by list id
	noted  map[string]bool            // lists already logged as unknown or past the bound
}

// guardRemoteFresh is the content of the plan's kill-switched remote lists the daemon has, of the
// reviewed source: the plane's, else the RAM copy.
func (s *Server) guardRemoteFresh(want map[string]string) map[string]pbr.GuardRemote {
	out := map[string]pbr.GuardRemote{}
	if len(want) == 0 {
		return out
	}
	s.fastDNS.mu.Lock()
	defer s.fastDNS.mu.Unlock()
	for id, src := range want {
		of := func(set pbr.RemoteSet) bool { return src == "" || set.Source == src }
		if l, ok := s.fastDNS.live[id]; ok && of(l) && len(l.CIDRs) > 0 {
			out[id] = pbr.GuardRemote{Source: pbr.GuardSourceSum(src), CIDRs: l.CIDRs}
			continue
		}
		if e, ok := s.fastDNS.remote[id]; ok && !e.fetched.IsZero() && of(e.set) && len(e.set.CIDRs) > 0 {
			out[id] = pbr.GuardRemote{Source: pbr.GuardSourceSum(src), CIDRs: e.set.CIDRs}
		}
	}
	return out
}

// refreshGuardRemote takes the plan's kill-switched remote lists' prefixes into the snapshot the
// guard is rendered from, and reports whether it changed.
func (s *Server) refreshGuardRemote(plan *pbr.Plan) bool {
	if s == nil || plan == nil {
		return false
	}
	want := plan.GuardedRemoteLists()
	fresh := s.guardRemoteFresh(want)
	r := &s.ksRemote
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.seeded {
		r.seeded = true
		if st, err := os.Stat(ksBootGuardFile); err == nil && st.Size() <= ksGuardFileMax {
			if b, err := os.ReadFile(ksBootGuardFile); err == nil {
				r.lists = pbr.GuardRemoteFromProgram(string(b))
			}
		}
	}
	if r.noted == nil {
		r.noted = map[string]bool{}
	}
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	next := map[string]pbr.GuardRemote{}
	total := 0
	for _, id := range ids {
		sum := pbr.GuardSourceSum(want[id])
		g, ok := fresh[id]
		if !ok {
			if old, had := r.lists[id]; had && old.Source == sum {
				g, ok = old, true // the prefixes the guard last held: fail closed until the list is loaded
			}
		}
		if !ok {
			if !r.noted[id] {
				r.noted[id] = true
				log.Printf("kill switch: no prefixes of remote list %s are known yet; until it is loaded the guard holds only its names' learned addresses", id)
			}
			continue
		}
		if total+len(g.CIDRs) > ksGuardRemoteMax {
			if !r.noted[id] {
				r.noted[id] = true
				log.Printf("kill switch: remote list %s is left out of the guard: with it the guard would copy more than %d remote prefixes", id, ksGuardRemoteMax)
			}
			continue
		}
		total += len(g.CIDRs)
		delete(r.noted, id)
		next[id] = g
	}
	changed := !sameGuardRemote(r.lists, next)
	r.lists = next
	return changed
}

// guardRemoteHold is the snapshot for plan's guard (NamesHold.Remote); nil when it has none.
func (s *Server) guardRemoteHold(plan *pbr.Plan) map[string]pbr.GuardRemote {
	if s == nil || plan == nil {
		return nil
	}
	want := plan.GuardedRemoteLists()
	if len(want) == 0 {
		return nil
	}
	r := &s.ksRemote
	r.mu.Lock()
	defer r.mu.Unlock()
	var out map[string]pbr.GuardRemote
	for id := range want {
		if g, ok := r.lists[id]; ok {
			if out == nil {
				out = map[string]pbr.GuardRemote{}
			}
			out[id] = g
		}
	}
	return out
}

// guardRemoteCount is how many remote prefixes plan's guard would copy, from the content the daemon
// has now (Review).
func (s *Server) guardRemoteCount(plan *pbr.Plan) int {
	if s == nil || plan == nil {
		return 0
	}
	n := 0
	for _, g := range s.guardRemoteFresh(plan.GuardedRemoteLists()) {
		n += len(g.CIDRs)
	}
	return n
}

// guardRemoteOver is the lists refreshGuardRemote would leave out of plan's guard, from the content the
// daemon has now and in the same order (Review).
func (s *Server) guardRemoteOver(plan *pbr.Plan) []string {
	if s == nil || plan == nil {
		return nil
	}
	fresh := s.guardRemoteFresh(plan.GuardedRemoteLists())
	ids := make([]string, 0, len(fresh))
	for id := range fresh {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var over []string
	total := 0
	for _, id := range ids {
		if n := len(fresh[id].CIDRs); total+n <= ksGuardRemoteMax {
			total += n
			continue
		}
		over = append(over, id)
	}
	return over
}

func sameGuardRemote(a, b map[string]pbr.GuardRemote) bool {
	if len(a) != len(b) {
		return false
	}
	for id, x := range a {
		y, ok := b[id]
		if !ok || x.Source != y.Source || !slices.Equal(x.CIDRs, y.CIDRs) {
			return false
		}
	}
	return true
}
