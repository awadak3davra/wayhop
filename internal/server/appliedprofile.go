package server

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"wayhop/internal/model"
	"wayhop/internal/salvage"
)

// appliedprofile.go: what a start does about a lost profile.json, and the word about it in the panel.

// AppliedProfile returns the connections, groups and lists of the configuration last applied and kept, and
// when that was, from the apply record in dir (the config directory). The router carries that configuration
// anyway; only profile.json, which the panel shows and edits, was gone. nil when nothing was ever applied.
func AppliedProfile(dir string) (*model.Profile, int64) {
	p, at := appliedProfileIn(dir, applyStateFileName)
	if p == nil {
		p, at = appliedProfileIn(dir, applyStateFileName+safeCopyExt)
	}
	return p, at
}

func appliedProfileIn(dir, record string) (*model.Profile, int64) {
	path := filepath.Join(dir, record)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0
	}
	var disk applyStateDisk
	if json.Unmarshal(raw, &disk) == nil && disk.Schema == applyStateSchema {
		if disk.Committed == nil || disk.Committed.Desired == "" {
			return nil, 0
		}
		var was appliedDesired
		if err := getBlob(filepath.Join(dir, applyBlobDirName), disk.Committed.Desired, &was); err != nil {
			log.Printf("apply-state: the applied configuration could not be read: %v", err)
			return nil, 0
		}
		return &was.Profile, disk.Committed.At
	}
	s := &Server{applyStateDir: dir}
	s.applyState.path = path
	rec, err := s.decodeApplyState(raw)
	if err != nil || rec.Committed == nil || rec.Committed.Desired == nil {
		return nil, 0
	}
	return &rec.Committed.Desired.Profile, rec.Committed.At
}

// loadRestored reads what this or an earlier start did about lost settings files. They change only at a
// start, and /api/state is polled: read once.
func (s *Server) loadRestored() {
	if p := s.cfg.Path(); p != "" {
		if ev := salvage.Events(filepath.Dir(p)); len(ev) > 0 {
			s.restored.Store(&ev)
		}
	}
}

// handleRestoredSeen (POST /api/state/restored/seen): somebody read it. The files set aside stay.
func (s *Server) handleRestoredSeen(w http.ResponseWriter, _ *http.Request) {
	if p := s.cfg.Path(); p != "" {
		if err := salvage.Forget(filepath.Dir(p)); err != nil {
			writeErrNoStore(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.restored.Store(nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
