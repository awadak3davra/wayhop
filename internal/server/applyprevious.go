package server

import (
	"log"
	"net/http"
	"time"

	"wayhop/internal/changeset"
)

// The settings from before the last Apply. A Test goes back by itself, but "Apply & Save" had no way
// back: what it broke is often noticed an hour later, when the configuration that worked is gone.
//
// Nothing extra is written for it: the replaced revision's desired snapshot is already a blob on flash
// (applystateblobs.go), and the record keeps its name for a day instead of letting the sweep take it.
// Only the name stays in memory.

// previousFor is how long the settings from before an Apply are offered, and kept.
const previousFor = 24 * time.Hour

// previousRevision names the desired snapshot the last Apply that changed something replaced.
type previousRevision struct {
	Rev  string `json:"rev"`
	At   int64  `json:"at"` // when it was replaced
	Blob string `json:"blob"`
}

// previousView is previousRevision as GET /api/state answers it.
type previousView struct {
	Rev string `json:"rev"`
	At  int64  `json:"at"`
}

// keepPreviousLocked notes the committed revision that next is about to replace. An Apply that carries
// only downloaded lists (they apply by themselves) or nothing at all leaves the note as it is: it would
// name the very settings the operator wants to leave. Caller holds applyState.mu.
func (s *Server) keepPreviousLocked(rec *applyStateRecord, next *appliedRevision) {
	old := rec.Committed
	if old == nil || old.Desired == nil || next == nil || next.Desired == nil {
		return
	}
	own := false
	cs := changeset.Diff(old.Rev, next.Rev, old.Desired.Profile, next.Desired.Profile, old.Desired.Config, next.Desired.Config)
	for _, c := range cs.Changes {
		own = own || c.Source != "external"
	}
	if !own {
		return
	}
	rec.Previous = nil
	if blob := s.applyState.blobMemo[old].desired; blob != "" {
		rec.Previous = &previousRevision{Rev: old.Rev, At: time.Now().Unix(), Blob: blob}
		s.expirePreviousLocked()
	}
}

// expirePreviousLocked forgets the previous settings when their day is over: they hold the keys of
// connections that may have been deleted since. Caller holds applyState.mu.
func (s *Server) expirePreviousLocked() {
	p := s.applyState.rec.Previous
	if p == nil {
		return
	}
	// A minute at least, so that a start with an old note does not write while the router boots.
	left := previousFor - time.Since(time.Unix(p.At, 0))
	if left < time.Minute {
		left = time.Minute
	} else if left > previousFor {
		left = previousFor
	}
	time.AfterFunc(left, func() {
		s.applyState.mu.Lock()
		defer s.applyState.mu.Unlock()
		if s.applyState.rec.Previous == p {
			s.applyState.rec.Previous = nil
			s.persistLocked()
		}
	})
}

// previousSettings is what GET /api/state offers to put back: nil without any, or when the day is over.
func (s *Server) previousSettings() *previousView {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	p := s.stateLocked().Previous
	if p == nil || time.Since(time.Unix(p.At, 0)) > previousFor {
		return nil
	}
	return &previousView{Rev: p.Rev, At: p.At}
}

// handleApplyPrevious (POST /api/apply/previous) puts the settings from before the last Apply back into
// the saved configuration. The router runs what it ran: the change waits for Review & Apply like any other.
func (s *Server) handleApplyPrevious(w http.ResponseWriter, r *http.Request) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.applyState.mu.Lock()
	p := s.stateLocked().Previous
	s.applyState.mu.Unlock()
	if p == nil {
		writeErrNoStore(w, http.StatusConflict, "there are no earlier settings to put back")
		return
	}
	var was appliedDesired
	if err := getBlob(s.applyBlobDir(), p.Blob, &was); err != nil {
		log.Printf("apply-state: the settings from before the last Apply could not be read: %v", err)
		writeErrNoStore(w, http.StatusInternalServerError, "the earlier settings could not be read")
		return
	}
	// What the lists downloaded since stays: only the operator's own settings go back.
	for _, l := range s.store.Profile().RoutingLists {
		for i := range was.Profile.RoutingLists {
			o := &was.Profile.RoutingLists[i]
			if o.ID != l.ID {
				continue
			}
			if o.CIDRSource == l.CIDRSource {
				o.CIDRCache, o.CIDRRefreshed = l.CIDRCache, l.CIDRRefreshed
			}
			if o.DomainSource == l.DomainSource {
				o.DomainCache, o.DomainRefreshed = l.DomainCache, l.DomainRefreshed
			}
		}
	}
	s.undoTo(w, &appliedRevision{Rev: p.Rev, Desired: &was}, changeset.UndoRequest{Scope: changeset.ScopeAll})
}
