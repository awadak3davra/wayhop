package server

import (
	"net/http"
	"reflect"

	"wayhop/internal/changeset"
	"wayhop/internal/config"
	"wayhop/internal/model"
)

// The change set is the diff between the applied baseline (the apply-state record's live or
// committed revision) and the currently saved state. It is what the review panel shows and what
// Undo reverts against.

// handleChangeSetUndo (POST /api/changeset/undo) REVERTS part of the pending change set in the real
// stored data — removing a row from the review must undo the underlying change, not merely hide it.
// Scopes: field | object | subsystem | all.
//
// It is baseline-pinned: an undo computed against a superseded baseline is rejected (409), because
// reverting "to the baseline" is meaningless once the baseline has moved. baseline_rev is optional.
func (s *Server) handleChangeSetUndo(w http.ResponseWriter, r *http.Request) {
	var body struct {
		changeset.UndoRequest
		BaselineRev string `json:"baseline_rev,omitempty"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErrNoStore(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// Serialize with Apply, and do the staleness check + baseline read INSIDE the lock: checking
	// outside would let an Apply land between the check and the write, so the undo would revert
	// against a baseline that is no longer current — the exact race the check exists to stop.
	// The WayHop update row is not an edit: there is nothing saved to put back.
	if body.ObjectType == "engine" || body.Subsystem == changeset.SubEngine {
		writeErrNoStore(w, http.StatusConflict, "the WayHop update is not an edit and cannot be undone: apply it to start using the new version's configuration, or leave it pending")
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()

	base := s.appliedBaseline()
	if base == nil || base.Desired == nil {
		writeErrNoStore(w, http.StatusConflict, "no applied baseline to undo against — apply once first")
		return
	}
	if body.BaselineRev != "" && body.BaselineRev != base.Rev {
		writeErrNoStore(w, http.StatusConflict, "the applied configuration changed since you reviewed it — reload the change list and review again")
		return
	}
	s.undoTo(w, base, body.UndoRequest)
}

// undoTo takes the saved state back to base, as far as req asks, and answers with what is pending over
// the applied one then. Caller holds applyMu.
func (s *Server) undoTo(w http.ResponseWriter, base *appliedRevision, req changeset.UndoRequest) {
	// applyMu does not stop the other writers: a Settings save takes only cfgMu, and a feed refresh or
	// a native-tunnel reconcile only the store's lock. So neither write below may start from a copy
	// read before it waited. The profile undo is computed INSIDE the store's write lock from the
	// profile as it is then; replacing it with a copy read earlier published that copy over a refresh
	// that landed meanwhile. The settings write then touches only what the undo changed (see
	// setUndoneSettings).
	curCfg := s.config()
	var newCfg config.Config
	var undoErr, invalid error
	err := s.store.Reconcile(func(p *model.Profile) bool {
		np, nc, err := changeset.Undo(base.Desired.Profile, *p, base.Desired.Config, curCfg, req)
		if err != nil {
			undoErr = err
			return false
		}
		newCfg = nc
		if reflect.DeepEqual(np, *p) {
			return false // a settings-only undo: no profile write, no flash wear
		}
		// The full gate Replace applies; the store's own publish check refuses less.
		if err := np.Validate(); err != nil {
			invalid = err
			return false
		}
		*p = np
		return true
	})
	if undoErr != nil {
		writeErrNoStore(w, http.StatusBadRequest, undoErr.Error())
		return
	}
	if err == nil {
		err = invalid
	}
	if err != nil {
		writeErrNoStore(w, http.StatusBadRequest, "undo failed: "+err.Error())
		return
	}
	if !changeset.SettingsEqual(curCfg, newCfg) {
		if err := s.setUndoneSettings(curCfg, newCfg); err != nil {
			writeErrNoStore(w, http.StatusInternalServerError, "undo saved the profile but the settings write failed: "+err.Error())
			return
		}
	}
	// Report the RECOMPUTED set so the caller updates its count/banner from truth, not by assuming.
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		writeErrNoStore(w, http.StatusServiceUnavailable, "the saved configuration is changing — retry")
		return
	}
	if now := s.appliedBaseline(); now != nil && now.Desired != nil {
		base = now // going back to earlier settings: what waits is the difference to what runs
	}
	cs := changeset.Diff(base.Rev, desired.DesiredRev, base.Desired.Profile, desired.Profile, base.Desired.Config, desired.Config)
	writeJSONNoStore(w, http.StatusOK, map[string]any{
		"undone":         true,
		"count":          cs.Count(),
		"requires_apply": cs.RequiresApply(),
		"may_interrupt":  cs.MayInterrupt(),
		"changes":        cs.Changes,
		"pending":        base.Rev != desired.DesiredRev,
	})
}

// setUndoneSettings writes the reviewable settings an undo changed (from -> to) onto the LIVE config,
// read under cfgMu at write time, and saves it. Writing a whole config copied before the undo
// waited for the store reverted every Settings save that answered 200 meanwhile (allowed hosts,
// ports, fail-safe), and a reviewable setting the undo did not touch keeps whatever is live now.
// Like persistConfig, a failed Save rolls memory back so it never diverges from config.json.
func (s *Server) setUndoneSettings(from, to config.Config) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	defer s.noteSingBoxPath()
	snap := cloneConfig(s.cfg)
	// Every reviewable setting, from the table the review itself reads (changeset.CarrySettings).
	// Five fields were copied here by name; an Undo of any other row (gateway MTU or address, the
	// ports, the fail-safe settings, the paths) answered "undone" and left it as it was.
	changeset.CarrySettings(s.cfg, from, to)
	if err := s.cfg.Save(); err != nil {
		*s.cfg = snap
		return err
	}
	return nil
}

// handleChangeSet (GET /api/changeset) returns the canonical, structured list of everything an Apply
// would change: the diff between the APPLIED baseline and the currently saved (desired) state.
//
// It is the data behind the review panel — grouped by subsystem, with per-field before/after,
// impact, apply/restart requirements and connectivity risk. Secrets are never included (the differ
// reports only "Not set → Set" / "Changed" / "Removed").
//
// baseline_available=false means no applied baseline exists yet (fresh install). The UI must then
// say "no baseline to compare against" instead of presenting every object as newly added.
func (s *Server) handleChangeSet(w http.ResponseWriter, r *http.Request) {
	desired, err := s.captureDesiredSnapshot()
	if err != nil {
		writeErrNoStore(w, http.StatusServiceUnavailable, "the saved configuration is changing — retry")
		return
	}
	base := s.appliedBaseline()
	// ?against=committed diffs the saved state against the last COMMITTED revision instead: while a
	// Safe Test runs, the live revision already equals what is saved, and this is the list of what the
	// Test is trying out (review cycle 3, C3B-A4: the banner names and shows it).
	against := "applied"
	if r.URL.Query().Get("against") == "committed" {
		against = "committed"
		base = s.committedBaseline()
		// &of=live compares what the running Test applied, not what is saved now: an edit saved
		// while the window is open is not under test, and the banner counted it (U-D1). With no
		// window open there is no live revision and the saved state is used, as before.
		if r.URL.Query().Get("of") == "live" {
			if live := s.liveRevision(); live != nil && live.Desired != nil {
				tested, err := newDesiredSnapshot(live.Desired.Config, live.Desired.Profile, 0)
				if err != nil {
					writeErrNoStore(w, http.StatusInternalServerError, "the tested configuration could not be read")
					return
				}
				desired = tested
			}
		}
	}
	changes := s.planChanges(desired, base)
	resp := map[string]any{
		"against":            against,
		"baseline_available": changes.BaselineAvailable,
		"baseline_rev":       changes.BaselineRev,
		"desired_rev":        desired.DesiredRev,
		"pending":            changes.Pending,
		"changes":            changes.Changes,
	}
	if !changes.BaselineAvailable {
		resp["reason"] = changes.Reason
		writeJSONNoStore(w, http.StatusOK, resp)
		return
	}
	resp["count"] = changes.Count
	resp["requires_apply"] = changes.RequiresApply
	resp["may_interrupt"] = changes.MayInterrupt
	resp["by_subsystem"] = changes.BySubsystem
	resp["feed_count"] = changes.FeedCount
	resp["feed_updates"] = s.feedUpdates(desired.Profile, base)
	if changes.EngineUpdate != nil {
		resp["engine_update"] = changes.EngineUpdate
	}
	writeJSONNoStore(w, http.StatusOK, resp)
}

// committedBaseline is the last revision kept with Keep & Save or Apply & Save: what a rollback of an
// open Test returns to. Nil before anything was committed.
func (s *Server) committedBaseline() *appliedRevision {
	s.applyState.mu.Lock()
	defer s.applyState.mu.Unlock()
	return s.stateLocked().Committed
}
