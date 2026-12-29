package changeset

import (
	"fmt"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// UndoScope selects how much of the pending change set to revert.
type UndoScope string

const (
	// ScopeField reverts ONE field of one object back to its baseline value, leaving that object's
	// other edits intact — the smallest safe semantic unit.
	ScopeField UndoScope = "field"
	// ScopeObject reverts one object wholesale: restore a deleted one, drop a newly added one, or
	// reset a modified one to its baseline.
	ScopeObject UndoScope = "object"
	// ScopeSubsystem reverts every change in one subsystem (all routing edits, all DNS edits, …).
	ScopeSubsystem UndoScope = "subsystem"
	// ScopeAll discards the entire pending change set, restoring the complete baseline.
	ScopeAll UndoScope = "all"
)

// UndoRequest describes what to revert. ID/Field are required only for the narrower scopes.
type UndoRequest struct {
	Scope UndoScope `json:"scope"`
	ID    string    `json:"id,omitempty"` // object id (field/object scope)
	// ObjectType is the row's object_type (field/object scope). Ids are unique within one profile,
	// but the differ's synthetic ids are not reserved: a routing list named "DNS" gets the slug id
	// "dns", the DNS plane's id, and an id can also move between kinds across baseline and desired.
	// Without the type, Undo on the DNS row reverted that list instead. Optional: when it is empty
	// (a client that predates it) every kind is tried in a fixed order.
	ObjectType string    `json:"object_type,omitempty"`
	Field      string    `json:"field,omitempty"`     // field label as reported in the diff (field scope)
	Subsystem  Subsystem `json:"subsystem,omitempty"` // subsystem scope
}

// Object types as the differ labels its rows (Change.ObjectType).
const (
	objEndpoint    = "endpoint"
	objGroup       = "group"
	objRoutingList = "routing_list"
	objRule        = "rule"
	objDeviceGroup = "device_group"
	objDNS         = "dns"
	objSetting     = "setting"
)

// wants reports whether a request naming objType may resolve to kind; an empty objType may resolve
// to any kind.
func wants(objType, kind string) bool { return objType == "" || objType == kind }

// Undo computes the state that results from reverting the requested part of the diff. It returns NEW
// profile/config values — the caller persists them, so the underlying data really changes rather than
// the UI merely hiding a row (§1.5).
//
// It is deliberately pure and total: an unknown id/field is an error rather than a silent no-op, so a
// stale review pane can never make the user believe something was undone when it was not.
func Undo(base, desired model.Profile, baseCfg, desiredCfg config.Config, req UndoRequest) (model.Profile, config.Config, error) {
	switch req.Scope {
	case ScopeAll:
		return undoAll(base, desired, baseCfg, desiredCfg)

	case ScopeSubsystem:
		return undoSubsystem(base, desired, baseCfg, desiredCfg, req.Subsystem)

	case ScopeObject:
		if req.ID == "" {
			return desired, desiredCfg, fmt.Errorf("object undo requires an id")
		}
		p, c, ok := undoObject(base, desired, baseCfg, desiredCfg, req.ObjectType, req.ID, rankSlot)
		if !ok {
			return desired, desiredCfg, fmt.Errorf("no pending change for object %q", req.ID)
		}
		return p, c, nil

	case ScopeField:
		if req.ID == "" || req.Field == "" {
			return desired, desiredCfg, fmt.Errorf("field undo requires an id and a field")
		}
		if err := fieldUndoRefusal(base, desired, req.ObjectType, req.ID, req.Field); err != nil {
			return desired, desiredCfg, err
		}
		p, c, ok := undoField(base, desired, baseCfg, desiredCfg, req.ObjectType, req.ID, req.Field)
		if !ok {
			return desired, desiredCfg, fmt.Errorf("no pending change for field %q of %q", req.Field, req.ID)
		}
		return p, c, nil
	}
	return desired, desiredCfg, fmt.Errorf("unknown undo scope %q", req.Scope)
}

// undoAll reverts every change the differ REPORTED — and nothing else. Returning (base, baseCfg)
// verbatim would also wipe state the review never listed: every config field outside the reviewable
// settings (ports, paths, allowed hosts, secrets). "Discard all pending changes" must mean the rows
// the user was shown, so this replays the same per-object machinery the narrower scopes use — which
// is why every object type Diff reports needs a case in undoObject: a type without one answered
// "undone" here while its rows stayed pending and shipped on the next Apply.
func undoAll(base, desired model.Profile, baseCfg, desiredCfg config.Config) (model.Profile, config.Config, error) {
	outP, outC, touched := undoReported(base, desired, baseCfg, desiredCfg, func(Change) bool { return true })
	if !touched {
		return desired, desiredCfg, fmt.Errorf("no pending changes to discard")
	}
	return outP, outC, nil
}

// undoSubsystem reverts every change the differ attributes to one subsystem.
func undoSubsystem(base, desired model.Profile, baseCfg, desiredCfg config.Config, sub Subsystem) (model.Profile, config.Config, error) {
	if sub == "" {
		return desired, desiredCfg, fmt.Errorf("subsystem undo requires a subsystem")
	}
	outP, outC, touched := undoReported(base, desired, baseCfg, desiredCfg,
		func(ch Change) bool { return ch.Subsystem == sub })
	if !touched {
		return desired, desiredCfg, fmt.Errorf("no pending changes in subsystem %q", sub)
	}
	return outP, outC, nil
}

// undoReported reverts the changes matching keep. Settings are reverted FIELD-BY-FIELD rather than as
// one object: all config changes share the synthetic id "settings" but land in DIFFERENT subsystems
// (routing mode → firewall_pbr, offload → offload, rule-set route → routing), so undoing one
// subsystem as an "object" would silently revert the other two settings as well.
//
// One pass can leave a move pending. Each list goes to the slot that is best among the lists as they
// stand at its turn, and a list placed later can leave an earlier one out of order: over 4000 random
// reorders one "Discard all" still left l2 and l3 swapped, two "Position" rows after it answered
// "undone" (over 197k reorders of up to 10 lists, 2560 needed a second pass and none a third). So
// the pass repeats on what is still pending until nothing is or a pass changes nothing. Only the
// order of routing lists, and of rules, can survive a pass, and each of those rows is in its own
// group (routing, device rules), so a repeat never reaches past the group the user asked to undo.
func undoReported(base, desired model.Profile, baseCfg, desiredCfg config.Config, keep func(Change) bool) (model.Profile, config.Config, bool) {
	outP, outC := desired, desiredCfg
	var touched bool
	for pass := 0; pass < maxUndoPasses; pass++ {
		p, c, did := undoReportedOnce(base, outP, baseCfg, outC, keep)
		if !did {
			break
		}
		outP, outC, touched = p, c, true
	}
	return outP, outC, touched
}

// maxUndoPasses bounds undoReported's repeats, with room over the two the fuzz ever needed.
const maxUndoPasses = 4

func undoReportedOnce(base, desired model.Profile, baseCfg, desiredCfg config.Config, keep func(Change) bool) (model.Profile, config.Config, bool) {
	cs := Diff("", "", base, desired, baseCfg, desiredCfg)
	outP, outC := desired, desiredCfg
	var touched bool
	seenObj := map[string]bool{}
	for _, ch := range cs.Changes {
		if !keep(ch) {
			continue
		}
		if ch.ObjectType == objSetting {
			if _, c, ok := undoField(base, outP, baseCfg, outC, objSetting, ch.ID, ch.Field); ok {
				outC, touched = c, true
			}
			continue
		}
		// Keyed by type as well: the DNS plane's synthetic id can equal a real object's id.
		key := ch.ObjectType + "\x00" + ch.ID
		if seenObj[key] {
			continue
		}
		seenObj[key] = true
		// restoreIndex, not rankSlot: here every list of the batch goes back, one after another, and
		// what counts is the baseline order once the last of them is placed. Placing each by rankSlot
		// left rows behind after 223 of 4000 random reorders; restoreIndex, which keeps the fewest
		// lists out of baseline order, after 1 (which the repeat above clears).
		if p, c, ok := undoObject(base, outP, baseCfg, outC, ch.ObjectType, ch.ID, restoreIndex); ok {
			outP, outC, touched = p, c, true
		}
	}
	return outP, outC, touched
}

// undoObject restores one object to its baseline shape. "settings" is the synthetic id the differ
// uses for config-level changes, so undoing it restores the whole baseline config; "dns" is the DNS
// plane's, which is one object in the profile. listSlot places a routing list (see undoRoutingObject).
func undoObject(base, desired model.Profile, baseCfg, desiredCfg config.Config, objType, id string, listSlot slotFunc) (model.Profile, config.Config, bool) {
	if wants(objType, objSetting) && id == "settings" && !settingsEqual(baseCfg, desiredCfg) {
		return desired, restoreSettings(baseCfg, desiredCfg), true
	}
	type kind struct {
		name string
		undo func(base, desired model.Profile, id string) (model.Profile, bool)
	}
	undoList := func(base, desired model.Profile, id string) (model.Profile, bool) {
		return undoRoutingObject(base, desired, id, listSlot)
	}
	undoRule := func(base, desired model.Profile, id string) (model.Profile, bool) {
		return undoRuleObject(base, desired, id, listSlot)
	}
	for _, k := range []kind{
		{objEndpoint, undoEndpointObject},
		{objGroup, undoGroupObject},
		{objRoutingList, undoList},
		{objRule, undoRule},
		{objDeviceGroup, undoDeviceGroupObject},
		{objDNS, undoDNSObject},
	} {
		if !wants(objType, k.name) {
			continue
		}
		if p, ok := k.undo(base, desired, id); ok {
			return p, desiredCfg, true
		}
	}
	return desired, desiredCfg, false
}

// settingsEqual compares just the settings the differ reports. config.Config as a whole is not
// comparable (it holds slices), and only these fields are reviewable, so equality is scoped to them.
func settingsEqual(a, b config.Config) bool {
	for i := range settingSpecs {
		if settingSpecs[i].value(a) != settingSpecs[i].value(b) {
			return false
		}
	}
	return true
}

// SettingsEqual reports whether no reviewable setting differs between a and b.
func SettingsEqual(a, b config.Config) bool { return settingsEqual(a, b) }

// CarrySettings writes onto live every reviewable setting whose value differs between from and to,
// as to has it, and reports whether there was one. It is how the result of an Undo reaches a
// configuration that may have been saved again since from was read: a setting the undo did not touch
// keeps whatever is live. It reads the same table the review and the undo do, so a row that can be
// undone is also written back; the server's own list of five fields answered "undone" for the other
// rows and wrote nothing.
func CarrySettings(live *config.Config, from, to config.Config) bool {
	changed := false
	for i := range settingSpecs {
		if settingSpecs[i].value(from) != settingSpecs[i].value(to) {
			settingSpecs[i].revert(live, to)
			changed = true
		}
	}
	return changed
}

func restoreSettings(baseCfg, desiredCfg config.Config) config.Config {
	out := desiredCfg
	for i := range settingSpecs {
		settingSpecs[i].revert(&out, baseCfg)
	}
	return out
}

func undoEndpointObject(base, desired model.Profile, id string) (model.Profile, bool) {
	s, ok := undoOrdered(base.Endpoints, desired.Endpoints, id, endpointID, endpointsEqual, nil)
	if ok {
		desired = cloneProfile(desired)
		desired.Endpoints = s
	}
	return desired, ok
}

func undoGroupObject(base, desired model.Profile, id string) (model.Profile, bool) {
	s, ok := undoOrdered(base.Groups, desired.Groups, id, groupID, groupsEqual, nil)
	if ok {
		desired = cloneProfile(desired)
		desired.Groups = s
	}
	return desired, ok
}

// undoRoutingObject also restores ORDER: a reordered rule goes back to its baseline position, since
// routing lists are evaluated in order and a "position" change is a real, reviewable change. slot
// picks that position: rankSlot for one list's own Undo, restoreIndex for a batch.
//
// A modified list keeps the feed timestamps it has now (see keepRefreshClock).
func undoRoutingObject(base, desired model.Profile, id string, slot slotFunc) (model.Profile, bool) {
	baseLists := base.RoutingLists
	if bi, di := indexOfRouting(base.RoutingLists, id), indexOfRouting(desired.RoutingLists, id); bi >= 0 && di >= 0 {
		baseLists = append([]model.RoutingList(nil), baseLists...)
		baseLists[bi] = keepRefreshClock(baseLists[bi], desired.RoutingLists[di])
	}
	s, ok := undoOrdered(baseLists, desired.RoutingLists, id, routingID, routingEqual, slot)
	if ok {
		desired = cloneProfile(desired)
		desired.RoutingLists = s
	}
	return desired, ok
}

// undoRuleObject resets a rule and, with a slot, puts it back in its baseline-relative position: the
// differ reports a rule's move as a "Position" row, as it does a routing list's. Without a slot (the
// undo of the "Rule definition" row alone) the rule is reset where it stands.
func undoRuleObject(base, desired model.Profile, id string, slot slotFunc) (model.Profile, bool) {
	s, ok := undoOrdered(base.Rules, desired.Rules, id, ruleID, rulesEqual, slot)
	if ok {
		desired = cloneProfile(desired)
		desired.Rules = s
	}
	return desired, ok
}

// undoRulePosition moves a rule back to its baseline-relative position without touching what it says.
func undoRulePosition(base, desired model.Profile, id string) (model.Profile, bool) {
	di := indexByID(desired.Rules, id, ruleID)
	if di < 0 || indexByID(base.Rules, id, ruleID) < 0 {
		return desired, false
	}
	target := rankSlot(idsOf(base.Rules, ruleID), idsOf(desired.Rules, ruleID), id)
	if target == di {
		return desired, false
	}
	cur := desired.Rules[di]
	out := cloneProfile(desired)
	out.Rules = append(out.Rules[:di], out.Rules[di+1:]...)
	out.Rules = insertAt(out.Rules, cur, target)
	return out, true
}

func undoDeviceGroupObject(base, desired model.Profile, id string) (model.Profile, bool) {
	s, ok := undoOrdered(base.DeviceGroups, desired.DeviceGroups, id, deviceGroupID, deviceGroupsEqual, nil)
	if ok {
		desired = cloneProfile(desired)
		desired.DeviceGroups = s
	}
	return desired, ok
}

// undoDNSObject puts the whole DNS plane back as the baseline had it: enabled, off, or absent.
func undoDNSObject(base, desired model.Profile, id string) (model.Profile, bool) {
	if id != "dns" || len(diffDNSPlane(base.DNS, desired.DNS)) == 0 {
		return desired, false
	}
	desired.DNS = cloneDNS(base.DNS)
	return desired, true
}

// slotFunc returns where id goes in desired once id itself is taken out of it.
type slotFunc func(baseIDs, desiredIDs []string, id string) int

// undoOrdered reverts one object of an ordered collection: a modified one is reset to its baseline
// value, a removed one restored, an added one dropped. With a slot, a modified one also goes back to
// its baseline-relative position (routing lists, whose order the review reports); without one it
// stays where it is and a restored one goes to restoreIndex.
//
// A restored object is re-inserted RELATIVE to the objects present in both states, never at its
// absolute baseline index: after other objects were added or removed that index points somewhere
// else. Undoing one of two removed lists in [a b c d] put c at index 2 of [b d] — after d, so d
// started winning traffic c used to route and the review grew "Reordered" rows nobody made.
func undoOrdered[T any](base, desired []T, id string, idOf func(T) string, equal func(a, b T) bool, slot slotFunc) ([]T, bool) {
	bi, di := indexByID(base, id, idOf), indexByID(desired, id, idOf)
	if bi < 0 && di < 0 {
		return desired, false
	}
	if bi < 0 { // added -> drop
		out := append([]T(nil), desired[:di]...)
		return append(out, desired[di+1:]...), true
	}
	target := di
	switch {
	case slot != nil:
		target = slot(idsOf(base, idOf), idsOf(desired, idOf), id)
	case di < 0:
		target = restoreIndex(idsOf(base, idOf), idsOf(desired, idOf), id)
	}
	if di >= 0 && target == di && equal(base[bi], desired[di]) {
		return desired, false
	}
	out := make([]T, 0, len(desired)+1)
	for i := range desired {
		if i != di {
			out = append(out, desired[i])
		}
	}
	return insertAt(out, base[bi], target), true
}

// restoreIndex returns where id belongs in desired once id itself is taken out of it: the slot that
// puts the fewest objects present in both states on the other side of id than the baseline had them.
// Counting id's surviving baseline predecessors (the old rule for a move) is not enough: a list the
// user ADDED in front shifts that count by one, and undoing c's move in [n c a b] gave [n a c b].
// Objects absent from the baseline carry no order to keep, so they never count. Ties keep id where
// it already is (an undo of a content edit must not move it past a list added beside it);
// otherwise the earliest slot wins.
func restoreIndex(baseIDs, desiredIDs []string, id string) int {
	rank := make(map[string]int, len(baseIDs))
	for i, x := range baseIDs {
		rank[x] = i
	}
	own, inBase := rank[id]
	rest, cur := make([]string, 0, len(desiredIDs)), -1
	for _, x := range desiredIDs {
		if x == id {
			cur = len(rest)
			continue
		}
		rest = append(rest, x)
	}
	if !inBase {
		if cur >= 0 {
			return cur
		}
		return len(rest)
	}
	// misplaced = shared objects left of the slot that the baseline put after id, plus shared objects
	// right of it that the baseline put before id. Start at slot 0 and slide right.
	misplaced := 0
	for _, x := range rest {
		if r, ok := rank[x]; ok && r < own {
			misplaced++
		}
	}
	best, bestAt, atCur := misplaced, 0, -1
	if cur == 0 {
		atCur = misplaced
	}
	for k, x := range rest {
		if r, ok := rank[x]; ok {
			if r < own {
				misplaced--
			} else {
				misplaced++
			}
		}
		if misplaced < best {
			best, bestAt = misplaced, k+1
		}
		if cur == k+1 {
			atCur = misplaced
		}
	}
	if cur >= 0 && atCur == best {
		return cur
	}
	return bestAt
}

// rankSlot returns where id goes in desired, once id itself is taken out, so that exactly as many
// objects present in both states sit in front of it as did in the baseline. That count is the test
// the differ uses to report a "Position" row (relativeOrder), so a list placed here never shows one;
// restoreIndex's fewest-out-of-order slot can disagree with it. It did: base [a b c], desired
// [b c a] listed b "#2 -> #1" and Undo on that row answered 400 "no pending change" because b
// already held the best slot; [a b c d e] -> [c d e b a] moved b but its row stayed. Over 20k
// random reorders 2304 Position undos were refused.
//
// The slots that satisfy it run from just after the k-th shared object to just before the next one,
// with only objects absent from the baseline between them. Those carry no baseline order, so id
// keeps its slot when it is already in that range (an undo of a renamed list that was never moved
// must not move it) and otherwise takes the nearest end, which keeps it on the same side of an
// object the user added next to it. A restored object takes the first slot. An id the baseline lacks
// keeps its slot.
func rankSlot(baseIDs, desiredIDs []string, id string) int {
	inDesired := make(map[string]bool, len(desiredIDs))
	for _, x := range desiredIDs {
		inDesired[x] = true
	}
	inBase := make(map[string]bool, len(baseIDs))
	k, found := 0, false
	for _, x := range baseIDs {
		inBase[x] = true
		if x == id {
			found = true
		} else if !found && inDesired[x] {
			k++
		}
	}
	rest, cur := make([]string, 0, len(desiredIDs)), -1
	for _, x := range desiredIDs {
		if x == id {
			cur = len(rest)
			continue
		}
		rest = append(rest, x)
	}
	if !found {
		if cur >= 0 {
			return cur
		}
		return len(rest)
	}
	lo, hi, shared := 0, len(rest), 0
	for i, x := range rest {
		if !inBase[x] {
			continue
		}
		if shared == k {
			hi = i
			break
		}
		shared++
		if shared == k {
			lo = i + 1
		}
	}
	switch {
	case cur < 0 || cur < lo:
		return lo
	case cur > hi:
		return hi
	}
	return cur
}

// keepRefreshClock is the baseline list b as it goes back, with the feed timestamps of cur, the
// list as it is now. A stamp says when a feed was last fetched, which did happen; it only seeds the
// refresh clock and is no part of the review. The baseline's can be older or zero, and zero marks a
// feed as never loaded, so the refresher fetched it at once and re-staged the very feed the
// operator had just declined. A zero stamp now (the store zeroes it when that feed's source
// changes) leaves the baseline's, which belongs to the baseline source going back.
func keepRefreshClock(b, cur model.RoutingList) model.RoutingList {
	if cur.CIDRRefreshed != 0 {
		b.CIDRRefreshed = cur.CIDRRefreshed
	}
	if cur.DomainRefreshed != 0 {
		b.DomainRefreshed = cur.DomainRefreshed
	}
	return b
}

// undoField reverts a single field, preserving the object's other pending edits (§1.5's "undo one
// field while preserving other changes"). The field label is the one the differ emitted, so every
// label a differ emits needs a case below: the review gives each row an Undo button, and a label
// without one answered 400 "no pending change for field …", which was false.
func undoField(base, desired model.Profile, baseCfg, desiredCfg config.Config, objType, id, field string) (model.Profile, config.Config, bool) {
	if wants(objType, objSetting) && id == "settings" {
		out := desiredCfg
		if sp := settingSpecFor(field); sp != nil {
			sp.revert(&out, baseCfg)
		}
		if !settingsEqual(out, desiredCfg) {
			return desired, out, true
		}
	}

	// Without an object type the kinds are tried in turn, so a kind that does not know the field
	// falls through to the next one instead of ending the search.
	if bi, di := indexOfEndpoint(base.Endpoints, id), indexOfEndpoint(desired.Endpoints, id); wants(objType, objEndpoint) && bi >= 0 && di >= 0 {
		e := desired.Endpoints[di]
		if revertEndpointField(&e, base.Endpoints[bi], field) {
			out := cloneProfile(desired)
			out.Endpoints[di] = e
			return out, desiredCfg, true
		}
	}
	if bi, di := indexOfGroup(base.Groups, id), indexOfGroup(desired.Groups, id); wants(objType, objGroup) && bi >= 0 && di >= 0 {
		g := desired.Groups[di]
		if revertGroupField(&g, base.Groups[bi], field) {
			out := cloneProfile(desired)
			out.Groups[di] = g
			model.TidyListFastest(&out) // a list pinned to a member the revert removed
			return out, desiredCfg, true
		}
	}
	if bi, di := indexOfRouting(base.RoutingLists, id), indexOfRouting(desired.RoutingLists, id); wants(objType, objRoutingList) && bi >= 0 && di >= 0 {
		// "Position" is emitted as a FIELD on a reordered list, so field-scope undo must handle it —
		// otherwise the one row the review shows for a move cannot be undone individually.
		if field == "Position" {
			if p, ok := undoRoutingPosition(base, desired, id); ok {
				return p, desiredCfg, true
			}
		}
		r := desired.RoutingLists[di]
		if revertRoutingField(&r, base.RoutingLists[bi], field) {
			out := cloneProfile(desired)
			out.RoutingLists[di] = r
			model.TidyListFastest(&out) // a pin or exclusion of a tunnel the revert removed
			return out, desiredCfg, true
		}
	}
	// A rule and a device group each get ONE row, which covers every difference in the object (the
	// rule's matchers and target; the group's name and members), so undoing that row resets the
	// whole object — reverting less would leave the row pending.
	if field == "Rule definition" && wants(objType, objRule) && indexByID(base.Rules, id, ruleID) >= 0 && indexByID(desired.Rules, id, ruleID) >= 0 {
		if p, ok := undoRuleObject(base, desired, id, nil); ok {
			return p, desiredCfg, true
		}
	}
	if field == "Position" && wants(objType, objRule) {
		if p, ok := undoRulePosition(base, desired, id); ok {
			return p, desiredCfg, true
		}
	}
	if field == "Members" && wants(objType, objDeviceGroup) && indexByID(base.DeviceGroups, id, deviceGroupID) >= 0 &&
		indexByID(desired.DeviceGroups, id, deviceGroupID) >= 0 {
		if p, ok := undoDeviceGroupObject(base, desired, id); ok {
			return p, desiredCfg, true
		}
	}
	if wants(objType, objDNS) && id == "dns" && desired.DNS != nil {
		// A plane the baseline did not have is reviewed setting by setting against the empty plane
		// (diffDNSPlane), so each of those rows reverts to the empty plane's value; once nothing is
		// left but the empty plane, the plane itself goes, as the baseline had it.
		var b model.DNSSettings
		if base.DNS != nil {
			b = *base.DNS
		}
		d := *desired.DNS // a copy: the caller's profile may be the store's published one
		if revertDNSField(&d, b, field) {
			out := desired
			out.DNS = &d
			if base.DNS == nil && sameJSON(d, model.DNSSettings{}) {
				out.DNS = nil
			}
			return out, desiredCfg, true
		}
	}
	return desired, desiredCfg, false
}

// fieldUndoRefusal names a row that cannot be undone on its own, where Validate would not: the result
// passes it and breaks the router at Apply. One case so far. A list's explicit feed format going back
// beside a new URL that names the other kind of file (or a plain-text list) is a rule set sing-box
// cannot load, and one such set stops the whole core. The URL row carries the format with it (see
// revertRoutingField), so that is the row to undo.
func fieldUndoRefusal(base, desired model.Profile, objType, id, field string) error {
	if field == "Independent cache" && wants(objType, objDNS) && id == "dns" && undoBlockedDNSCache(base, desired) {
		return fmt.Errorf("the independent DNS cache cannot go back on its own: FakeIP stays on and needs it; undo the \"FakeIP\" row first")
	}
	if field != "Feed format" || !wants(objType, objRoutingList) {
		return nil
	}
	bi, di := indexOfRouting(base.RoutingLists, id), indexOfRouting(desired.RoutingLists, id)
	if bi < 0 || di < 0 {
		return nil
	}
	b, d := base.RoutingLists[bi], desired.RoutingLists[di]
	if b.Format == "" || b.Format == d.Format || b.Source == d.Source || model.CarriedRuleSetFormat(b.Format, d.Source) {
		return nil
	}
	return fmt.Errorf("the feed format of %q cannot go back to %q on its own: the list's new URL names another kind of file, and read as %q it would not load; undo its \"Source URL\" row, which takes the format with it", id, b.Format, b.Format)
}

// undoBlockedDNSCache reports whether the "Independent cache" row cannot be undone alone: FakeIP stays
// on in the desired plane and the baseline value would switch the cache off, which Validate refuses
// ("fakeip requires independent_cache").
func undoBlockedDNSCache(base, desired model.Profile) bool {
	if desired.DNS == nil || !desired.DNS.FakeIP || !desired.DNS.IndependentCache {
		return false
	}
	return base.DNS == nil || !base.DNS.IndependentCache
}

// Codes for a review row that cannot be undone on its own (Change.UndoBlocked). The panel words them;
// the row's Undo is replaced by the reason, so the user is told before pressing, not after.
const (
	UndoBlockedFeedFormat = "feed_format_follows_url"  // undo the list's "Source URL" row instead
	UndoBlockedDNSCache   = "independent_cache_fakeip" // undo the "FakeIP" row first
)

// annotateUndoBlocked marks the rows fieldUndoRefusal would refuse, with the code the panel explains.
func annotateUndoBlocked(base, desired model.Profile, changes []Change) {
	for i := range changes {
		c := &changes[i]
		if c.Field == "" || fieldUndoRefusal(base, desired, c.ObjectType, c.ID, c.Field) == nil {
			continue
		}
		if c.ObjectType == objDNS {
			c.UndoBlocked = UndoBlockedDNSCache
		} else {
			c.UndoBlocked = UndoBlockedFeedFormat
		}
	}
}

// undoRoutingPosition moves a list back to its baseline-relative position WITHOUT touching its
// content (the content edits stay pending, per §1.5's smallest-safe-unit rule). The slot is the
// differ's own test for the row (rankSlot), so the row this undo was made on always clears.
func undoRoutingPosition(base, desired model.Profile, id string) (model.Profile, bool) {
	di := indexOfRouting(desired.RoutingLists, id)
	if di < 0 || indexOfRouting(base.RoutingLists, id) < 0 {
		return desired, false
	}
	target := rankSlot(idsOf(base.RoutingLists, routingID), idsOf(desired.RoutingLists, routingID), id)
	if target == di {
		return desired, false
	}
	cur := desired.RoutingLists[di]
	out := cloneProfile(desired)
	out.RoutingLists = append(out.RoutingLists[:di], out.RoutingLists[di+1:]...)
	out.RoutingLists = insertAt(out.RoutingLists, cur, target)
	return out, true
}

// revertGroupField sets one group field back to baseline.
func revertGroupField(g *model.Group, b model.Group, field string) bool {
	switch field {
	case "Name":
		g.Name = b.Name
	case "Type":
		g.Type = b.Type
		// Only an automatic group elects by throughput (Validate: "requires urltest"). An election
		// mode edited in while the group was automatic cannot stay on the manual type put back, so the
		// baseline mode, which that type did run, comes back with it; otherwise the row could not be
		// undone at all. Between types that both run the mode it is its own row's edit and is kept.
		if g.Type != model.GroupURLTest && g.ElectionMode != "" && g.ElectionMode != model.ElectionLatency {
			g.ElectionMode = b.ElectionMode
		}
	case "Election mode":
		g.ElectionMode = b.ElectionMode
	case "Members":
		g.Members = append([]string(nil), b.Members...)
	case "Health test":
		g.Test = b.Test
	case "Kill switch":
		g.KillSwitch = b.KillSwitch
	case "Interrupt on switch":
		g.InterruptOnSwitch = b.InterruptOnSwitch
	case "Managed by WayHop":
		g.Managed = b.Managed
	default:
		return false
	}
	return true
}

// revertDNSField sets one DNS-plane setting back to baseline, by the label diffDNSPlane gives it.
func revertDNSField(d *model.DNSSettings, b model.DNSSettings, field string) bool {
	switch field {
	case "DNS management":
		d.Enabled = b.Enabled
	case "Leak protection":
		d.LeakProof = b.LeakProof
	case "Answer clients":
		d.ServeClients = b.ServeClients
	case "Router's DNS":
		d.ForwardRouter = b.ForwardRouter
	case "FakeIP":
		d.FakeIP = b.FakeIP
		// The independent cache is FakeIP's implied change (the panel turns it on with FakeIP), so it
		// goes back with it: undoing FakeIP alone left a "Independent cache" row with no control on the
		// DNS page (review cycle 3, C3B-D1). It is kept on only while FakeIP stays on and needs it.
		if d.IndependentCache != b.IndependentCache && (!d.FakeIP || b.IndependentCache) {
			d.IndependentCache = b.IndependentCache
		}
	case "Strategy":
		d.Strategy = b.Strategy
	case "Resolvers":
		d.Servers = b.Servers
		// The default resolver names one of these. One the restored set does not hold, or holds
		// switched off, cannot stay (Validate refuses both, so the row could not be undone at all
		// after a resolver was replaced): the baseline default, which did name one of them, comes
		// back with them. A default they still hold is its own row's edit and is kept. The other
		// direction is left to Validate: putting the baseline default back needs its resolver, and
		// that is this row.
		if d.Final != "" && !hasEnabledDNSServer(d.Servers, d.Final) {
			d.Final = b.Final
		}
	case "DNS rules":
		d.Rules = b.Rules
	case "Default resolver":
		d.Final = b.Final
	case "Intercept DNS":
		d.Intercept = b.Intercept
	case "Reject encrypted DNS":
		d.InterceptRejectEncrypted = b.InterceptRejectEncrypted
	case "DNS cache":
		d.DisableCache = b.DisableCache
	case "Independent cache":
		d.IndependentCache = b.IndependentCache
	case "Client subnet":
		d.ClientSubnet = b.ClientSubnet
	case "Reverse mapping":
		d.ReverseMapping = b.ReverseMapping
	default:
		return false
	}
	return true
}

func hasEnabledDNSServer(servers []model.DNSServer, tag string) bool {
	for i := range servers {
		if servers[i].Tag == tag {
			return servers[i].Enabled
		}
	}
	return false
}

// revertEndpointField sets one field of e back to b's value. Reports false for an unknown field so
// the caller can surface a real error instead of pretending the undo happened.
func revertEndpointField(e *model.Endpoint, b model.Endpoint, field string) bool {
	switch field {
	case "Name":
		e.Name = b.Name
	case "Server":
		e.Server = b.Server
	case "Port":
		e.Port = b.Port
	case "Protocol":
		e.Protocol = b.Protocol
	case "Engine":
		e.Engine = b.Engine
	case "Enabled":
		e.Enabled = b.Enabled
	case "MTU":
		e.MTU = b.MTU
	case fieldAWGEngine:
		e.AWGUserspace = b.AWGUserspace
	case "Owner":
		e.Owner = b.Owner
	case "Keepalive":
		e.PersistentKeepalive = b.PersistentKeepalive
	case "TLS settings":
		e.TLS = b.TLS
	case "Transport":
		e.Transport = b.Transport
	case "Multiplex":
		e.Multiplex = b.Multiplex
	case "Carrier":
		e.Carrier = b.Carrier
	case "Health test":
		e.Health = b.Health
	default:
		// Params are reported with humanised labels ("Peer public key" -> peer_public_key).
		key := paramKeyFromLabel(field)
		if key == "" {
			return false
		}
		bv, hadBase := b.Params[key]
		if _, hadDesired := e.Params[key]; !hadBase && !hadDesired {
			return false
		}
		e.Params = cloneParams(e.Params)
		if !hadBase {
			delete(e.Params, key)
		} else {
			e.Params[key] = bv
		}
	}
	model.SettleFirstPeer(e) // the server and keys are in the list of peers too
	return true
}

func revertRoutingField(r *model.RoutingList, b model.RoutingList, field string) bool {
	switch field {
	case "Name":
		r.Name = b.Name
	case "Outbound":
		r.Outbound = b.Outbound
		// A fastest list's Outbound IS its first tunnel (model.NormalizeRoutingList): reverting one
		// without the other leaves "outbound must be the first candidate", which fails every Apply.
		// Only that first slot is this row's. The rest of the tunnel set is the "Tunnels" row's edit
		// and stays, so a tunnel added in the same sitting is not discarded with the outbound.
		switch {
		case len(r.Candidates) > 0 && len(b.Candidates) > 0:
			r.Candidates = withFirstTunnel(r.Candidates, b.Outbound)
		case len(r.Candidates) > 0 || len(b.Candidates) > 0:
			// Fastest mode itself was switched on or off: there is no first tunnel to swap on one
			// side, and the baseline outbound need not be a tunnel at all (direct, block, a policy).
			r.Candidates = append([]string(nil), b.Candidates...)
		}
	case "Enabled":
		r.Enabled = b.Enabled
	case "Source URL":
		r.Source = b.Source
		// The format says how that URL's file is read, so an edited one the restored URL contradicts
		// goes back with it (the store drops it the same way on a URL edit). Left behind, the
		// old .srs would be read as JSON, which Validate accepts and the core cannot load. A format the
		// URL does not contradict is the operator's own edit and keeps its row.
		if r.Format != b.Format && r.Format != "" && !model.CarriedRuleSetFormat(r.Format, r.Source) {
			r.Format = b.Format
		}
	case "Entries":
		r.Manual = append([]string(nil), b.Manual...)
	case "Feed format":
		r.Format = b.Format
	case "IP feed":
		// Only the cache, not CIDRRefreshed: that stamp says when the last fetch ran, which did
		// happen, and it only seeds the refresh clock (it is kept out of the revision). Rewinding it
		// to the baseline's older value would make the list due at once, and the refresher would
		// re-stage the very feed the operator just declined. The slice is shared, not copied: a feed
		// runs to tens of thousands of prefixes and every writer replaces it whole.
		r.CIDRCache = b.CIDRCache
	case "Name feed":
		r.DomainCache = b.DomainCache // as "IP feed"
	case "IP feed source":
		// A source goes back with what it last returned and when: the cache held now is the OTHER
		// source's fetch (or empty, the store clears it on a source edit), and Apply would route those
		// prefixes under the restored source's name until its next refresh. The baseline cache is that
		// source's own and is what the router runs. The fetch time goes with it, unlike under "IP
		// feed": the time kept there is of a fetch of the source being undone, and it would hold off a
		// baseline source that was never fetched.
		r.CIDRSource, r.CIDRCache, r.CIDRRefreshed = b.CIDRSource, b.CIDRCache, b.CIDRRefreshed
	case "Name feed source":
		r.DomainSource, r.DomainCache, r.DomainRefreshed = b.DomainSource, b.DomainCache, b.DomainRefreshed // as "IP feed source"
	case "Download via":
		r.DownloadVia = b.DownloadVia
	case "Auto-update":
		r.RefreshHours = b.RefreshHours
	case "Applies to":
		r.ScopeMode, r.ScopeGroups = b.ScopeMode, b.ScopeGroups
	case "TLS fragmentation":
		r.TLSFragment = b.TLSFragment
	case "FakeIP":
		r.FakeIP = b.FakeIP
	case "Look up names through the list's exit":
		r.OwnDNS = b.OwnDNS
	case "Tunnels":
		r.Candidates = append([]string(nil), b.Candidates...)
		if len(b.Candidates) > 0 {
			r.Outbound = b.Candidates[0] // the two travel together (model.NormalizeRoutingList)
		}
	case "Fastest tunnel":
		if b.Fastest == nil {
			r.Fastest = nil
		} else {
			f := *b.Fastest
			f.Targets = append([]string(nil), b.Fastest.Targets...)
			f.Excluded = append([]string(nil), b.Fastest.Excluded...)
			r.Fastest = &f
		}
	default:
		return false
	}
	return true
}

// withFirstTunnel is a list's tunnels with first leading them: moved up when it is already one of
// them, else in place of the tunnel that led. A new slice; the caller's may be the store's.
func withFirstTunnel(cands []string, first string) []string {
	out := make([]string, 0, len(cands))
	out = append(out, first)
	has := false
	for _, c := range cands {
		has = has || c == first
	}
	for i, c := range cands {
		if c == first || (i == 0 && !has) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// paramKeyFromLabel inverts fieldLabel ("Peer public key" -> "peer_public_key").
func paramKeyFromLabel(label string) string {
	s := strings.TrimSpace(label)
	if s == "" {
		return ""
	}
	return strings.ToLower(strings.ReplaceAll(s, " ", "_"))
}

// ---- small pure helpers ------------------------------------------------------------------------

func cloneProfile(p model.Profile) model.Profile {
	out := p
	out.Endpoints = append([]model.Endpoint(nil), p.Endpoints...)
	out.Groups = append([]model.Group(nil), p.Groups...)
	out.RoutingLists = append([]model.RoutingList(nil), p.RoutingLists...)
	out.Rules = append([]model.Rule(nil), p.Rules...)
	out.DeviceGroups = append([]model.DeviceGroup(nil), p.DeviceGroups...)
	return out
}

func cloneParams(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// insertAt puts v at index i, clamping i into range (a baseline position can exceed the current
// slice length after other removals).
func insertAt[T any](ss []T, v T, i int) []T {
	if i < 0 || i > len(ss) {
		i = len(ss)
	}
	ss = append(ss, v)
	copy(ss[i+1:], ss[i:])
	ss[i] = v
	return ss
}

func indexOfEndpoint(ss []model.Endpoint, id string) int {
	for i := range ss {
		if ss[i].ID == id {
			return i
		}
	}
	return -1
}

func indexOfGroup(ss []model.Group, id string) int {
	for i := range ss {
		if ss[i].ID == id {
			return i
		}
	}
	return -1
}

func indexOfRouting(ss []model.RoutingList, id string) int {
	for i := range ss {
		if ss[i].ID == id {
			return i
		}
	}
	return -1
}

func indexByID[T any](ss []T, id string, idOf func(T) string) int {
	for i := range ss {
		if idOf(ss[i]) == id {
			return i
		}
	}
	return -1
}

func idsOf[T any](ss []T, idOf func(T) string) []string {
	out := make([]string, len(ss))
	for i := range ss {
		out[i] = idOf(ss[i])
	}
	return out
}

func endpointID(e model.Endpoint) string       { return e.ID }
func groupID(g model.Group) string             { return g.ID }
func routingID(r model.RoutingList) string     { return r.ID }
func ruleID(r model.Rule) string               { return r.ID }
func deviceGroupID(g model.DeviceGroup) string { return g.ID }

// cloneDNS copies the plane's top-level struct so a restored plane never shares one pointer between
// the baseline record and the live profile.
func cloneDNS(d *model.DNSSettings) *model.DNSSettings {
	if d == nil {
		return nil
	}
	c := *d
	return &c
}

// Equality via the differ itself, so "changed" and "undone" can never disagree.
func rulesEqual(a, b model.Rule) bool {
	return len(diffRules([]model.Rule{a}, []model.Rule{b})) == 0
}

func deviceGroupsEqual(a, b model.DeviceGroup) bool {
	return len(diffDeviceGroups([]model.DeviceGroup{a}, []model.DeviceGroup{b})) == 0
}

func endpointsEqual(a, b model.Endpoint) bool {
	return len(diffEndpointFields(a, b)) == 0
}

func groupsEqual(a, b model.Group) bool {
	return len(diffGroups([]model.Group{a}, []model.Group{b})) == 0
}

func routingEqual(a, b model.RoutingList) bool {
	return len(diffRoutingLists([]model.RoutingList{a}, []model.RoutingList{b})) == 0
}
