package server

import (
	"context"
	"net/http"
	"time"

	"wayhop/internal/model"
)

// groupreturn.go is "works again · switch back?" for a manual group (automation item b, G4-04). A
// manual group whose picked member failed moves to another member and, unlike before, stays there
// when the pick works again (failover.Config.KeepAfterRecovery): the operator chose that member, so
// going back is the operator's call too, offered on the Exit groups card. This is that call. It does
// not edit the profile: the pick is already the group's first member.

// handleGroupReturn sends a manual group back to its first member now.
func (s *Server) handleGroupReturn(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p := s.store.Profile()
	g := p.GroupByID(id)
	if g == nil {
		writeErr(w, http.StatusNotFound, "no such group")
		return
	}
	if g.Type != model.GroupSelector {
		writeErr(w, http.StatusBadRequest, "only a manual group is switched back by hand; the others choose by themselves")
		return
	}
	members, _ := model.GroupMembersHeld(&p, g) // what the core and the elector have of it
	if len(members) == 0 {
		writeErr(w, http.StatusBadRequest, "the group has no members")
		return
	}
	pick := members[0]
	if s.config().Demo {
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "member": pick, "via": "demo"})
		return
	}
	for _, owned := range s.selfSwitchingGroups() {
		if owned == id && s.kernelElectionPlatform() {
			// The kernel elector owns the table: it moves on its next cycle, once the pick is alive.
			s.kernelElector().RequestReturn("group:"+id, time.Now().UnixMilli())
			writeJSON(w, http.StatusOK, map[string]any{"id": id, "member": pick, "via": "elector"})
			return
		}
	}
	if s.clash == nil {
		writeErr(w, http.StatusServiceUnavailable, "the proxy core is not running, so there is nothing to switch")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	if err := s.clash.Select(ctx, id, pick); err != nil {
		writeErr(w, http.StatusBadGateway, "switch back: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "member": pick, "via": "core"})
}
