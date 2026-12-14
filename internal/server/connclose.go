package server

import (
	"context"
	"net/http"
	"time"

	"wayhop/internal/clash"
)

// coreConnIDs indexes the core's connections by client "ip:port" (flowKey), each with its id.
func coreConnIDs(conns []clash.Conn) map[string]string {
	out := make(map[string]string, len(conns))
	for i := range conns {
		m := conns[i].Metadata
		if m.SourceIP == "" || m.SourcePort == "" || conns[i].ID == "" {
			continue
		}
		out[flowKey(m.SourceIP, m.SourcePort)] = conns[i].ID
	}
	return out
}

// validCoreConnID accepts what the core uses as a connection id (a UUID) and nothing that could
// change the path it is sent on.
func validCoreConnID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == '-') {
			return false
		}
	}
	return true
}

// handleCloseConnection closes one connection the core carries (DELETE /api/connections/{id}): the
// device's app sees it reset and opens a new one, which the current rules route.
func (s *Server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validCoreConnID(id) {
		writeErr(w, http.StatusBadRequest, "not a connection id")
		return
	}
	if s.clash == nil {
		writeErr(w, http.StatusServiceUnavailable, "the proxy core is not running")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.clash.CloseConnection(ctx, id); err != nil {
		writeErr(w, http.StatusBadGateway, "close connection: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
