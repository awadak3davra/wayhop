package server

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"wayhop/internal/store"
)

// Undo of a routing-list delete (UI review cycle 2, B-R3/B-R10). The panel deletes a list at once
// and offers "Undo" for a few seconds instead of asking first. Re-creating the list through
// POST /api/routing could not put it back as it was: the page holds the lite profile, without the
// feed caches, a re-created list lands at the end of the match order, and a detaching delete also
// changed DNS rules. So the delete keeps what it removed here, in RAM, under a random token the
// answer carries, and POST /api/routing/restore puts it back in one revision.
//
// RAM only, short-lived and capped: an undo is for the seconds after a click, not a recycle bin,
// and a daemon restart forgetting it is correct (nothing on flash, see wayhop-flash-and-ram-budget).
const (
	routingUndoTTL = 5 * time.Minute
	routingUndoCap = 64
)

type routingUndoEntry struct {
	removed store.RemovedRoutingList
	at      time.Time
}

type routingUndoBox struct {
	mu sync.Mutex
	m  map[string]routingUndoEntry
}

// put keeps removed and returns its token ("" when no token could be made: the delete stands, it
// just cannot be undone).
func (b *routingUndoBox) put(removed store.RemovedRoutingList, now time.Time) string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return ""
	}
	tok := hex.EncodeToString(raw[:])
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]routingUndoEntry{}
	}
	b.pruneLocked(now)
	for len(b.m) >= routingUndoCap { // drop the oldest
		oldest, when := "", now
		for k, e := range b.m {
			if oldest == "" || e.at.Before(when) {
				oldest, when = k, e.at
			}
		}
		delete(b.m, oldest)
	}
	b.m[tok] = routingUndoEntry{removed: removed, at: now}
	return tok
}

func (b *routingUndoBox) pruneLocked(now time.Time) {
	for k, e := range b.m {
		if now.Sub(e.at) > routingUndoTTL {
			delete(b.m, k)
		}
	}
}

// take returns the entries for tokens, in the order given, or ok=false when any is unknown or
// expired. Nothing is removed until commit says the restore went through.
func (b *routingUndoBox) take(tokens []string, now time.Time) ([]store.RemovedRoutingList, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now)
	out := make([]store.RemovedRoutingList, 0, len(tokens))
	seen := map[string]bool{}
	for _, t := range tokens {
		e, ok := b.m[t]
		if !ok || seen[t] {
			return nil, false
		}
		seen[t] = true
		out = append(out, e.removed)
	}
	return out, true
}

// stash forgets every kept delete and hands them back to the caller: the profile they were taken
// from is being replaced (a backup is restored), and an Undo must not put a list of the old profile
// into the new one. unstash is for the restore that failed and put the old profile back.
func (b *routingUndoBox) stash() map[string]routingUndoEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	m := b.m
	b.m = nil
	return m
}

func (b *routingUndoBox) unstash(m map[string]routingUndoEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]routingUndoEntry{}
	}
	for tok, e := range m {
		if _, ok := b.m[tok]; !ok {
			b.m[tok] = e
		}
	}
}

func (b *routingUndoBox) drop(tokens []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, t := range tokens {
		delete(b.m, t)
	}
}

// handleRoutingRestore puts back the lists named by {"tokens": [...]}, given in the order they were
// deleted. All or nothing: an unknown or expired token, or a list whose id exists again, restores none.
func (s *Server) handleRoutingRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Tokens []string `json:"tokens"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil || len(body.Tokens) == 0 || len(body.Tokens) > routingUndoCap {
		writeErr(w, http.StatusBadRequest, `expected {"tokens": ["…"]} from the delete answers`)
		return
	}
	items, ok := s.routingUndo.take(body.Tokens, time.Now())
	if !ok {
		writeErr(w, http.StatusGone, "too late to undo: the deleted list is no longer kept")
		return
	}
	if err := s.store.RestoreRoutingLists(items); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.routingUndo.drop(body.Tokens)
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.List.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"restored": ids})
}
