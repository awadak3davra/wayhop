package health

import "wayhop/internal/model"

// A group has no server of its own: it is down because its members are. Its card said "No response, run
// Diagnostics to the server" whatever the members' cards said beside it, so the one place that names what a
// list goes through sent the reader after the wrong thing.

// passGroupCauses gives a group that is down the cause its members share. Members down for different reasons
// leave it the general one. A group in a group is reached on a later pass.
func passGroupCauses(groups []model.Group, views []View, idx map[string]int) {
	for range groups {
		changed := false
		for _, g := range groups {
			gi, ok := idx[g.ID]
			if !ok || views[gi].State != string(Down) || views[gi].CauseID != causeNoResponse {
				continue
			}
			var from *View
			same := true
			for _, id := range g.Members {
				mi, ok := idx[id]
				if !ok || views[mi].State != string(Down) {
					continue
				}
				if m := &views[mi]; from == nil {
					from = m
				} else if m.Cause != from.Cause || m.CauseFix != from.CauseFix {
					same = false
				}
			}
			if from != nil && same && from.CauseID != causeNoResponse {
				views[gi].CauseID, views[gi].Cause, views[gi].CauseFix = from.CauseID, from.Cause, from.CauseFix
				changed = true
			}
		}
		if !changed {
			return
		}
	}
}

// groupView is one group as Snapshot has it, for a test of it asked for by hand.
func (m *Monitor) groupView(id string) View {
	for _, v := range m.Snapshot() {
		if v.ID == id {
			return v
		}
	}
	return m.viewWithCause(id)
}
