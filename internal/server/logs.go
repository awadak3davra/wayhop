package server

import (
	"net/http"

	"wayhop/internal/logring"
)

// handleLogs (GET /api/logs?source=wayhop|sing-box) returns the lines a log keeps in memory, oldest
// first: WayHop's own (its last 1000 lines) or the core's (its ring). They are shown only to the
// signed-in operator, who can read every secret in the panel anyway; the support bundle is what is
// redacted for sharing.
func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	source := r.URL.Query().Get("source")
	var lines []string
	switch source {
	case "", "wayhop":
		source = "wayhop"
		lines = logring.Daemon.Lines()
	case "sing-box":
		if s.singbox != nil {
			lines = s.singbox.LogLines()
		}
	default:
		writeErr(w, http.StatusBadRequest, "unknown log source")
		return
	}
	if lines == nil {
		lines = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"source": source, "lines": lines, "sources": []string{"wayhop", "sing-box"}})
}
