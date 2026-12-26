package server

import (
	"fmt"
	"net/http"
	"strconv"

	"wayhop/internal/generator"
	"wayhop/internal/importer"
	"wayhop/internal/model"
)

// handleImportFile reads ONE of the files chosen for an import of several, saving nothing: the panel asks
// for them one after the other (fifty in one body would be 12 MB in a router's memory), and what is ticked
// is saved together by handleBulkEndpoints. have[i] names the stored connection that entry i already is.
func (s *Server) handleImportFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
		Text string `json:"text"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if len(body.Text) > importFileMax {
		writeErr(w, http.StatusUnprocessableEntity, errImportFileTooLarge.Error())
		return
	}
	eps, errs, notes, err := importer.ParseFile(body.Text)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(eps) > 1 { // a provider's list: its messages (traffic left, expiry) sent as servers are not offered
		split := splitSubscription(body.Text, eps, errs, subFilter{})
		eps, errs = split.keep, split.errs
	}
	importer.NameAfterFile(eps, body.Name)
	if note := holdXHTTP(eps, s.coreVersion(s.config())); note != "" {
		notes = append(notes, note)
	}
	p := s.store.Profile()
	stored := make(map[string]string, len(p.Endpoints))
	for i := range p.Endpoints {
		stored[importer.ContentKey(p.Endpoints[i])] = nameOrID(p.Endpoints[i].Name, p.Endpoints[i].ID)
	}
	have := make([]string, len(eps))
	for i := range eps {
		have[i] = stored[importer.ContentKey(eps[i])]
	}
	if eps == nil {
		eps = []model.Endpoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoints": eps, "have": have,
		"errors": append([]string{}, errs...), "notes": append([]string{}, notes...)})
}

// holdXHTTP keeps the XHTTP entries a core without XHTTP cannot run disabled, and says so once.
func holdXHTTP(eps []model.Endpoint, coreVer string) string {
	held := 0
	for i := range eps {
		if generator.XHTTPNeedsExtended(&eps[i], coreVer) {
			eps[i].HoldXHTTP()
			held++
		}
	}
	if held == 0 {
		return ""
	}
	return fmt.Sprintf("%d XHTTP connection(s) will be added disabled: %s.", held, generator.XHTTPNeedsExtendedReason(coreVer))
}

// importGroupProblem is why a group cannot be made for an import, or "".
func importGroupProblem(p model.Profile, g model.Group) string {
	switch g.Type {
	case model.GroupURLTest, model.GroupFallback, model.GroupSelector:
	default:
		return "unknown group type"
	}
	if g.Name == "" {
		return "group name is required"
	}
	return groupSaveProblem(p, g)
}

// importGroup is the group asked for with an import, holding the imported connections (ids, in their order)
// that are switched on: Validate refuses one that is off. ok is false when that leaves none.
func importGroup(p model.Profile, saved []model.Endpoint, ids []string, g model.Group) (model.Group, bool) {
	taken, on := map[string]bool{}, map[string]bool{}
	for _, eps := range [][]model.Endpoint{p.Endpoints, saved} { // what is saved now is said last
		for i := range eps {
			taken[eps[i].ID], on[eps[i].ID] = true, eps[i].Enabled
		}
	}
	g.Members = nil
	for _, id := range ids {
		if on[id] && id != "" {
			g.Members = append(g.Members, id)
			on[id] = false // the same connection twice in the import joins once
		}
	}
	for i := range p.Groups {
		taken[p.Groups[i].ID] = true
	}
	for i := range p.Rules {
		taken[p.Rules[i].ID] = true
	}
	for i := range p.RoutingLists {
		taken[p.RoutingLists[i].ID] = true
	}
	for i := range p.DeviceGroups {
		taken[p.DeviceGroups[i].ID] = true
	}
	base := "grp"
	if n := slug(g.Name); n != "" {
		base += "-" + n
	}
	g.ID = base
	for n := 2; taken[g.ID]; n++ { // a group's id is never another object's: saving it would replace that one
		g.ID = base + "-" + strconv.Itoa(n)
	}
	return g, len(g.Members) > 0
}
