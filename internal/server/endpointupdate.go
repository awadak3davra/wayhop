package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"wayhop/internal/changeset"
	"wayhop/internal/config"
	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/plugin"
	"wayhop/internal/store"
)

// importFileMax bounds the text of one imported file: a connection file is a few KB, with inline
// certificates some tens.
const importFileMax = 256 << 10

var errImportFileTooLarge = fmt.Errorf("the file is larger than %d KB, more than a connection can be", importFileMax>>10)

// endpointAddress is where a connection dials, as an update's preview shows it before and after.
type endpointAddress struct {
	Protocol model.Protocol `json:"protocol"`
	Server   string         `json:"server"`
	Port     int            `json:"port"`
}

// endpointUpdate is the preview of an update from a file: what will change, and never a key.
type endpointUpdate struct {
	ID   string          `json:"id"`
	Name string          `json:"name"`
	Rev  string          `json:"rev"` // the save's If-Match: refused if the connection changed since
	Was  endpointAddress `json:"was"`
	Now  endpointAddress `json:"now"`
	// NewKeys: a key, password or other credential differs. Changed names the other settings that do,
	// in the change review's words.
	NewKeys bool     `json:"new_keys"`
	Changed []string `json:"changed"`
	// Kept is what stays from the old server and may not fit the new one (importer.KeptFromOld).
	Kept []string `json:"kept"`
	// SameServer names the other connections that dial the same address with other credentials.
	SameServer []string `json:"same_server"`
	Unchanged  bool     `json:"unchanged"` // the file says what is stored already
	// Problem is why it cannot be saved, in the words the save itself would refuse with.
	Problem string `json:"problem,omitempty"`
	// Findings are the AmneziaWG settings the tunnel cannot come up with (as after an import).
	Findings []string `json:"findings,omitempty"`
}

// handleUpdateFromFile (POST /api/endpoints/{id}/update-from {"link": "<file or link>", "dry_run": true})
// puts the server, keys and protocol options of a new file or link into an existing connection, which
// keeps its id, name, switch, place and own settings, so groups, lists, rules and DNS go on naming it.
// With dry_run it answers what would change and saves nothing; the save is made at the revision the
// preview named (If-Match).
func (s *Server) handleUpdateFromFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Link   string `json:"link"`
		DryRun bool   `json:"dry_run"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rev := profileRevOf(r)
	p := s.store.Profile()
	id := r.PathValue("id")
	have := p.EndpointByID(id)
	if have == nil {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("connection %q does not exist", id))
		return
	}
	// Said before the file is read: no file would do.
	if msg := subscriptionOwns(s.config(), *have); msg != "" {
		writeErr(w, http.StatusConflict, msg)
		return
	}
	file, code, err := oneFromFile(body.Link)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	next, err := importer.UpdateFrom(*have, file)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	code, problem := s.updateProblem(r.Context(), &p, *have, next)
	if body.DryRun {
		writeJSON(w, http.StatusOK, previewUpdate(s.config(), &p, *have, next, file, problem))
		return
	}
	if code != 0 {
		writeErr(w, code, problem)
		return
	}
	if rev == store.AnyRev {
		// Even with no If-Match, what was merged is written only over what it was merged from.
		rev = store.At(model.EndpointRev(*have))
	}
	status, out := s.saveEndpoint(r.Context(), next, url.Values{}, rev)
	writeJSON(w, status, out)
}

// oneFromFile reads the one connection of a file or link; the status is the refusal's, 400 only for the
// importer's own reasons, which the panel words as it does those of an import.
func oneFromFile(text string) (model.Endpoint, int, error) {
	if len(text) > importFileMax {
		return model.Endpoint{}, http.StatusUnprocessableEntity, errImportFileTooLarge
	}
	eps, _, _, err := importer.ParseFile(text)
	if err != nil {
		return model.Endpoint{}, http.StatusBadRequest, err
	}
	if len(eps) > 1 {
		return model.Endpoint{}, http.StatusUnprocessableEntity,
			fmt.Errorf("the file has %d connections, and one connection can only be updated from one: take the one you need out of it", len(eps))
	}
	return eps[0], 0, nil
}

// subscriptionOwns refuses a connection that a configured subscription brought. Changed by hand it would
// leave the subscription, whose next refresh adds the provider's version beside it.
func subscriptionOwns(c config.Config, e model.Endpoint) string {
	if e.Origin == "" {
		return ""
	}
	for _, sub := range c.SubList() {
		if sub.URL == "" || subscriptionOrigin(sub.URL) != e.Origin {
			continue
		}
		name := ""
		if sub.Name != "" {
			name = fmt.Sprintf(" %q", sub.Name)
		}
		return "this connection comes from the subscription" + name + ": refresh the subscription to get the provider's " +
			"new settings, or import the file as a new connection"
	}
	return ""
}

// updateProblem is why next cannot take have's place in p: the save's own checks, a second connection to
// one account, and whatever else would then stop every Apply.
func (s *Server) updateProblem(ctx context.Context, p *model.Profile, have, next model.Endpoint) (int, string) {
	if msg := wgFieldProblem(&have, next); msg != "" {
		return http.StatusBadRequest, msg
	}
	if msg := realityKeyProblem(&have, next); msg != "" {
		return http.StatusBadRequest, msg
	}
	if next.Server != have.Server && !plausibleServer(next.Server) {
		return http.StatusBadRequest, fmt.Sprintf("server %q: enter a valid host or IP address", next.Server)
	}
	if ck := importer.ContentKey(next); ck != importer.ContentKey(have) {
		for _, o := range p.Endpoints {
			if o.ID != have.ID && importer.ContentKey(o) == ck {
				// One key used by two tunnels makes the server drop each in turn.
				return http.StatusConflict, fmt.Sprintf("the connection %q already has this server and these keys: delete it first, or use it instead", nameOrID(o.Name, o.ID))
			}
		}
	}
	if code, msg := s.endpointSaveProblem(ctx, p, next); code != 0 {
		return code, msg
	}
	// Another tunnel may ride over this one, a DNS server may ask its resolvers: only the whole profile
	// says whether they still can. A profile that was wrong before is not this change's doing.
	if p.Validate() == nil {
		after := *p
		after.Endpoints = append([]model.Endpoint(nil), p.Endpoints...)
		for i := range after.Endpoints {
			if after.Endpoints[i].ID == next.ID {
				after.Endpoints[i] = next
			}
		}
		if err := after.Validate(); err != nil {
			return http.StatusConflict, err.Error()
		}
	}
	return 0, ""
}

// previewUpdate says what next changes in have. The settings that differ are named by the change review's
// own diff, which knows which of them are secret.
func previewUpdate(c config.Config, p *model.Profile, have, next, file model.Endpoint, problem string) endpointUpdate {
	addr := func(e model.Endpoint) endpointAddress {
		return endpointAddress{Protocol: e.Protocol, Server: e.ServerAddress(), Port: e.Port}
	}
	u := endpointUpdate{ID: have.ID, Name: have.Name, Rev: model.EndpointRev(have), Was: addr(have), Now: addr(next),
		Changed: []string{}, Kept: importer.KeptFromOld(next, file), SameServer: []string{}, Problem: problem}
	b, d := forCompare(have), forCompare(next)
	if tlsKeys(b.TLS) != tlsKeys(d.TLS) {
		u.NewKeys = true
	}
	b.TLS, d.TLS = withoutTLSKeys(b.TLS), withoutTLSKeys(d.TLS)
	diff := changeset.Diff("", "", model.Profile{Endpoints: []model.Endpoint{b}}, model.Profile{Endpoints: []model.Endpoint{d}}, c, c)
	for _, ch := range diff.Changes {
		switch {
		case ch.Secret || ch.Field == "Peer public key" || ch.Field == "Cert":
			u.NewKeys = true
		case ch.Field == "Server" || ch.Field == "Port" || ch.Field == "Protocol" || ch.Field == "Engine" || ch.Field == "AmneziaWG engine":
			// The addresses say it.
		default:
			u.Changed = append(u.Changed, ch.Field)
		}
	}
	u.Unchanged = u.Was == u.Now && !u.NewKeys && len(u.Changed) == 0
	key := importer.ContentKey(next)
	for _, o := range p.Endpoints {
		if o.ID != have.ID && next.Server != "" && strings.EqualFold(o.Server, next.Server) && o.Port == next.Port &&
			o.Protocol == next.Protocol && importer.ContentKey(o) != key {
			u.SameServer = append(u.SameServer, nameOrID(o.Name, o.ID))
		}
	}
	if next.Protocol == model.ProtoAmneziaWG {
		for _, f := range plugin.AWGCheck(next.Params) {
			if f.Level == "error" {
				u.Findings = append(u.Findings, f.Text)
			}
		}
	}
	return u
}

// forCompare is e as an update's preview compares it: decoded the way the profile keeps it, a WireGuard
// MTU and keepalive in the one place the generator reads first (a rename moves them there), and the
// single peer a .conf lists, which repeats the fields beside it, as its allowed addresses alone.
func forCompare(e model.Endpoint) model.Endpoint {
	var out model.Endpoint
	if raw, err := json.Marshal(e); err != nil || json.Unmarshal(raw, &out) != nil {
		return e
	}
	if out.Protocol != model.ProtoWireGuard && out.Protocol != model.ProtoAmneziaWG {
		return out
	}
	for k, knob := range map[string]*int{"mtu": &out.MTU, "persistent_keepalive": &out.PersistentKeepalive} {
		if n, ok := out.Params[k].(float64); ok && *knob == 0 {
			*knob = int(n)
		}
		delete(out.Params, k)
	}
	if peers, ok := out.Params["peers"].([]any); ok && len(peers) == 1 {
		delete(out.Params, "peers")
		if one, ok := peers[0].(map[string]any); ok && one["allowed_ips"] != nil {
			out.Params["allowed_ips"] = one["allowed_ips"]
		}
	}
	return out
}

func tlsKeys(t *model.TLS) string {
	if t == nil {
		return ""
	}
	return t.PublicKey + "|" + t.ShortID
}

func withoutTLSKeys(t *model.TLS) *model.TLS {
	if t == nil {
		return nil
	}
	c := *t
	c.PublicKey, c.ShortID = "", ""
	return &c
}
