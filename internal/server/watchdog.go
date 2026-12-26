package server

import (
	"net/http"

	"wayhop/internal/watchdog"
)

// handleWatchdog reports the crash-restart supervisor state (restarts, last restart, backoff) for
// the Dashboard / Diagnostics.
func (s *Server) handleWatchdog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.supervisionStats())
}

// supervisionStats is the watchdog's view, empty (unsupervised) when the daemon has none.
func (s *Server) supervisionStats() watchdog.Stats {
	if s == nil || s.watchdog == nil {
		return watchdog.Stats{}
	}
	return s.watchdog.Stats()
}
