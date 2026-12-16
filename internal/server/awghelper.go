package server

import (
	"net/http"

	"wayhop/internal/awg"
	"wayhop/internal/plugin"
)

// The AmneziaWG helper (plan stage 3.2): the connection form asks what is wrong with its settings
// before anything is saved or run, and asks for a ready I-packet.

// handleAWGCheck (POST /api/awg/check) reads a connection's AmneziaWG settings, as the form or the
// import holds them, and answers with the protocol generation they need and everything wrong or risky
// in them (plugin.AWGCheck). Nothing is stored.
func (s *Server) handleAWGCheck(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Params map[string]any `json:"params"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if body.Params == nil {
		body.Params = map[string]any{}
	}
	writeJSON(w, http.StatusOK, awgCheckAnswer(body.Params))
}

// awgCheckAnswer is what the check says about one connection's settings: the generation they need
// (awg.Generation's words: "1", "2", "3.0", "3.1", or "" for plain WireGuard) and the findings.
func awgCheckAnswer(params map[string]any) map[string]any {
	need := ""
	if len(awg.Beyond(params, awg.GenNone)) > 0 { // some AmneziaWG setting is there at all
		need = awg.Need(params).String()
	}
	return map[string]any{"need": need, "findings": plugin.AWGCheck(params)}
}

// handleAWGIPacket (POST /api/awg/ipacket) writes an I-packet of the asked shape ("quic", or "dns"
// with the domain it asks for) for the form to put into I1-I5. Nothing is stored.
func (s *Server) handleAWGIPacket(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	spec, err := awg.GenIPacket(body.Kind, body.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": spec})
}
