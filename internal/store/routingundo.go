package store

import (
	"fmt"

	"wayhop/internal/model"
)

// RemovedRoutingList is what deleting one routing list took away, kept so the panel's "Undo" can put
// it back exactly (UI review cycle 2, B-R3/B-R10): the list as stored, feed caches included (the lite
// profile the page holds has none, so a re-create through POST /api/routing would come back empty
// until the next fetch), where it stood in the match order (order is the rule), and every DNS rule
// the delete changed, as it was before.
type RemovedRoutingList struct {
	List  model.RoutingList
	Index int
	Rules []RemovedDNSRule
}

// RemovedDNSRule is one DNS rule a detaching delete touched: Dropped when it went with the list (it
// matched on nothing else), otherwise it lost only the list's id from its rule_sets.
type RemovedDNSRule struct {
	Rule    model.DNSRule
	Index   int
	Dropped bool
}

// DeleteRoutingListUndoable is DeleteRoutingList (detach false) or DeleteRoutingListDetaching
// (detach true) that also returns what the delete removed, read in the same revision.
func (s *Store) DeleteRoutingListUndoable(id string, detach bool) (RemovedRoutingList, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	var out RemovedRoutingList
	if p.DNS != nil && !detach {
		// Refuse if an ENABLED DNS rule still references this list via rule_sets — a dangling
		// rule_set fails validateDNS ("rule_set %q is not a routing list") and blocks EVERY
		// subsequent Apply, mirroring the endpoint/group detour delete guards. Disabled rules are
		// skipped by validateDNS, so they don't block.
		for i := range p.DNS.Rules {
			r := &p.DNS.Rules[i]
			if !r.Disabled && containsString(r.RuleSets, id) {
				return out, fmt.Errorf("routing list %q is used by DNS rule %q (rule_set); remove or repoint that DNS rule first", id, r.ID)
			}
		}
	}
	kept := p.RoutingLists[:0]
	found := false
	for i, rl := range p.RoutingLists {
		if rl.ID == id {
			found = true
			out.List, out.Index = rl, i
			continue
		}
		kept = append(kept, rl)
	}
	if !found {
		return out, fmt.Errorf("routing list %q not found", id)
	}
	p.RoutingLists = kept
	if p.DNS != nil && detach {
		rules := make([]model.DNSRule, 0, len(p.DNS.Rules))
		for i, r := range p.DNS.Rules {
			if containsString(r.RuleSets, id) {
				before := r
				// removeString filters in place, and cloneProfile shares each rule's RuleSets with the
				// published profile: filter a copy, or the revision readers hold changes under them
				// (the old DeleteRoutingListDetaching did exactly that).
				r.RuleSets = removeString(append([]string(nil), r.RuleSets...), id)
				// A rule that matched on nothing but this list is removed with it: left with no
				// matcher it would send every query to its server. A rule with other matchers keeps them.
				dropped := len(r.RuleSets) == 0 && len(r.DomainSuffix) == 0 && len(r.Domain) == 0 && len(r.GeoSite) == 0
				out.Rules = append(out.Rules, RemovedDNSRule{Rule: before, Index: i, Dropped: dropped})
				if dropped {
					continue
				}
			}
			rules = append(rules, r)
		}
		p.DNS.Rules = rules
	}
	return out, s.publish(&p)
}

// RestoreRoutingLists puts back what DeleteRoutingListUndoable removed, as one revision. items are in
// the order they were deleted and are restored in reverse, so every list lands at the position it had
// (each Index was read after the deletes before it). A list whose id exists again is refused and
// nothing is restored: the undo must not duplicate a list or overwrite one made since.
//
// A dropped DNS rule comes back at its position unless a rule with its id exists again; a rule that
// only lost the list's id gets that id back in its rule_sets at the place it had, and keeps every
// other change made to it since. With no DNS plane any more, the rules are left out.
func (s *Store) RestoreRoutingLists(items []RemovedRoutingList) error {
	if len(items) == 0 {
		return nil
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	p := s.snapshot()
	was := p.Validate()
	have := make(map[string]bool, len(p.RoutingLists))
	for _, rl := range p.RoutingLists {
		have[rl.ID] = true
	}
	for _, it := range items {
		if it.List.ID == "" {
			return fmt.Errorf("routing list id is required")
		}
		if have[it.List.ID] {
			return fmt.Errorf("routing list %q exists again; nothing was restored", it.List.ID)
		}
		have[it.List.ID] = true // two items with the same id are refused too
	}
	for k := len(items) - 1; k >= 0; k-- {
		it := items[k]
		at := clampIndex(it.Index, len(p.RoutingLists))
		lists := make([]model.RoutingList, 0, len(p.RoutingLists)+1)
		lists = append(lists, p.RoutingLists[:at]...)
		lists = append(lists, it.List)
		lists = append(lists, p.RoutingLists[at:]...)
		p.RoutingLists = lists
		if p.DNS == nil {
			continue
		}
		for _, rr := range it.Rules {
			cur := -1
			for i := range p.DNS.Rules {
				if rr.Rule.ID != "" && p.DNS.Rules[i].ID == rr.Rule.ID {
					cur = i
					break
				}
			}
			switch {
			case rr.Dropped && cur < 0:
				at := clampIndex(rr.Index, len(p.DNS.Rules))
				rules := make([]model.DNSRule, 0, len(p.DNS.Rules)+1)
				rules = append(rules, p.DNS.Rules[:at]...)
				rules = append(rules, rr.Rule)
				rules = append(rules, p.DNS.Rules[at:]...)
				p.DNS.Rules = rules
			case cur >= 0 && !containsString(p.DNS.Rules[cur].RuleSets, it.List.ID):
				pos := 0
				for i, x := range rr.Rule.RuleSets {
					if x == it.List.ID {
						pos = i
						break
					}
				}
				sets := p.DNS.Rules[cur].RuleSets
				pos = clampIndex(pos, len(sets))
				next := make([]string, 0, len(sets)+1)
				next = append(next, sets[:pos]...)
				next = append(next, it.List.ID)
				next = append(next, sets[pos:]...)
				p.DNS.Rules[cur].RuleSets = next
			}
		}
	}
	// Nothing guarded what a deleted list names while it was gone: its exit, its download path, a
	// device group or a DNS server may have been deleted or switched off since (the delete guards
	// had no list to refuse for). Put back as it was, the list left a profile that fails validation,
	// so every later Apply failed, and the undo had answered 200. So an undo that takes a profile
	// from valid to failing is refused, whatever the failure: by its class only the references the
	// model types were caught, and a deleted device group is a plain error there. On a profile that
	// was failing already, what can be told is a failure that is not the one it had; a new one hidden
	// behind the old (Validate reports the first) shows once the old one is repaired.
	model.TidyListFastest(&p)
	if err := p.Validate(); err != nil && (was == nil || was.Error() != err.Error()) {
		return fmt.Errorf("the list cannot be put back as it was, so nothing was restored: %w", err)
	}
	return s.publish(&p)
}

func clampIndex(i, n int) int {
	if i < 0 {
		return 0
	}
	if i > n {
		return n
	}
	return i
}
