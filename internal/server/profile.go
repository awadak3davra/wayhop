package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"wayhop/internal/cidrfeed"
	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/netdiag"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
	"wayhop/internal/plugin"
	"wayhop/internal/store"
)

// handleImport parses a share link / conf into an endpoint WITHOUT saving it
// (preview before the user confirms).
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Link string `json:"link"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	e, err := importer.Parse(body.Link)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// An XHTTP link on a core without XHTTP is previewed disabled, so saving it keeps it rather than
	// being refused (gateEndpoint says why).
	if generator.XHTTPNeedsExtended(e, s.coreVersion(s.config())) {
		e.HoldXHTTP()
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	// The full profile carries EVERY endpoint's Params (WireGuard private keys, SS/Trojan/Hy2
	// passwords, VLESS/VMess/TUIC UUIDs, Reality keys) — strictly more secrets than any single
	// export — so it must not be disk-cached by the browser or an intermediary, matching the
	// no-store policy on backup/config-export/subscription/job-snapshot/endpoint-export.
	w.Header().Set("Cache-Control", "no-store")
	p := s.store.Profile()
	if r.URL.Query().Get("lite") == "1" {
		// The panel's form carries each object's revision, which an edit of it sends back in If-Match
		// (see revision.go). The full form is the backup format and does not.
		lp := liteProfileOf(p, s.cidrCheckedAt)
		lp.Revs = profileRevsOf(p)
		writeJSON(w, http.StatusOK, lp)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// liteList is a routing list without its feed cache, carrying the cache's SIZE instead.
//
// The panel reloads the profile on every page render and after every mutation — around thirty call
// sites — and the caches are by far the largest thing in it: one list of about 16k CIDRs makes
// /api/profile answer some 275 KB where the panel needs a few kilobytes of names, ids and toggles. Nothing in the UI reads the cache CONTENTS; two places read its length, to show
// "12 043 entries" and "not fetched yet". So the count is sent and the array is not.
// omitempty on both counts, because most lists have no feed at all: the stress profile carries 66
// lists and none of them a cache, where two always-present zero fields added 1.7 KB to a payload
// this exists to shrink. An absent count reads as zero, which is what it is.
type liteList struct {
	model.RoutingList
	CIDRCacheCount   int `json:"cidr_cache_count,omitempty"`
	DomainCacheCount int `json:"domain_cache_count,omitempty"`
	// CIDRCheckedAt is when this list's feed was last FETCHED, as opposed to CIDRRefreshed, which is
	// when the fetch last CHANGED anything. The two diverge by design: a fetch whose result equals
	// the cache is deliberately not written, so the router does not burn flash rewriting identical
	// bytes. The cost of that is a display that ages without bound — a list on a 12-hour cycle whose
	// upstream is stable reads as "refreshed 129 hours ago", which is indistinguishable from a broken
	// refresh. It misled the author of this field into reporting the refresh as failing; only the
	// code showed the fetch had succeeded every time. This one is in MEMORY, so stating it costs no
	// flash, and it resets to zero on restart — which is honest, not a defect: nothing was checked in
	// this process yet.
	CIDRCheckedAt int64 `json:"cidr_checked,omitempty"`
}

// liteProfile is the profile with lite lists. The embedded Profile supplies every other field, and
// RoutingLists at the outer level shadows the embedded one in the JSON output.
type liteProfile struct {
	model.Profile
	RoutingLists []liteList `json:"routing_lists"`
	// Revs is each connection's, group's and routing list's revision as read here, the If-Match of an
	// edit made from it.
	Revs *profileRevs `json:"revs,omitempty"`
}

// profileRevs maps each object's id to its revision, per kind (the ids of different kinds may meet).
type profileRevs struct {
	Endpoints    map[string]string `json:"endpoints"`
	Groups       map[string]string `json:"groups"`
	RoutingLists map[string]string `json:"routing_lists"`
}

func profileRevsOf(p model.Profile) *profileRevs {
	out := &profileRevs{Endpoints: make(map[string]string, len(p.Endpoints)), Groups: make(map[string]string, len(p.Groups)),
		RoutingLists: make(map[string]string, len(p.RoutingLists))}
	for i := range p.Endpoints {
		out.Endpoints[p.Endpoints[i].ID] = model.EndpointRev(p.Endpoints[i])
	}
	for i := range p.Groups {
		out.Groups[p.Groups[i].ID] = model.GroupRev(p.Groups[i])
	}
	for i := range p.RoutingLists {
		out.RoutingLists[p.RoutingLists[i].ID] = model.RoutingListRev(p.RoutingLists[i])
	}
	return out
}

// liteProfileOf strips the feed caches, keeping their sizes.
//
// Deliberately opt-IN, on ?lite=1, rather than made the default: the JSON this route returns is also
// the BACKUP format that POST /api/profile restores. A default that dropped the caches would produce
// backups whose restore leaves every feed-backed list empty — and an empty cache on a list with a
// source is a hard Apply blocker (see unfetchedFeedFindings), so the router would come back from its
// own backup unable to apply until every feed was re-fetched.
//
// checkedAt reports when a list was last fetched, or 0 when that is unknown. Passed in rather than
// read from a global so the shape stays testable without a Server.
func liteProfileOf(p model.Profile, checkedAt func(id string) int64) liteProfile {
	out := liteProfile{Profile: p, RoutingLists: make([]liteList, 0, len(p.RoutingLists))}
	for _, rl := range p.RoutingLists {
		l := liteList{RoutingList: rl, CIDRCacheCount: len(rl.CIDRCache), DomainCacheCount: len(rl.DomainCache)}
		if checkedAt != nil {
			l.CIDRCheckedAt = checkedAt(rl.ID)
		}
		// Nil, not empty: `cidr_cache` is omitempty, so the key disappears rather than arriving as []
		// — which a client could otherwise read as "fetched, and it is empty".
		l.CIDRCache = nil
		l.DomainCache = nil
		out.RoutingLists = append(out.RoutingLists, l)
	}
	// The embedded copy must not also carry them: it is the source of every other field, and Go would
	// keep the big arrays alive behind a value the encoder never reaches.
	out.Profile.RoutingLists = nil
	return out
}

// restoredProfile is a profile read from a file someone chose. null, {} and any other JSON object decode
// into an empty profile without an error, an empty profile is a valid one, and replacing the stored one
// with it erases every connection, group, rule, list and DNS setting with a 200 "restored". So found says
// whether the object is a profile at all: WayHop always writes "endpoints", null when there are none.
type restoredProfile struct {
	model.Profile
	found bool
}

func (p *restoredProfile) UnmarshalJSON(b []byte) error {
	var has struct {
		Endpoints json.RawMessage `json:"endpoints"`
	}
	if err := json.Unmarshal(b, &has); err != nil {
		return err
	}
	p.found = has.Endpoints != nil
	return json.Unmarshal(b, &p.Profile)
}

// handleRestoreProfile replaces the ENTIRE routing profile (endpoints/groups/rules/lists) from an
// uploaded backup — the JSON that GET /api/profile returns. store.Replace validates it before it
// lands (a bad backup is rejected, the current profile untouched), and persists atomically; the
// change goes live on the next Apply (with the fail-safe net). The companion to handleConfigExport
// for the daemon config — together they let a user back up + restore or migrate a full WayHop
// setup. POST /api/profile.
func (s *Server) handleRestoreProfile(w http.ResponseWriter, r *http.Request) {
	var body restoredProfile
	if err := decodeJSONBody(r.Body, &body); err != nil {
		if writeBodyTooLarge(w, err, "the profile") {
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid profile JSON")
		return
	}
	if !body.found {
		writeErr(w, http.StatusBadRequest, "this is not a WayHop profile (it has no \"endpoints\"): nothing was changed")
		return
	}
	p := body.Profile
	if err := s.store.Restore(p); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid profile: "+err.Error())
		return
	}
	// As after a backup restore: the lists' contents came with the profile and are written now, not
	// with the next Apply or the daily flush, so a power cut in between does not bring them back empty.
	if err := s.store.FlushListCaches(); err != nil {
		log.Printf("profile restore: the restored lists' contents could not be written yet: %v", err)
	}
	out := map[string]any{
		"restored": true, "endpoints": len(p.Endpoints), "groups": len(p.Groups),
		"rules": len(p.Rules), "lists": len(p.RoutingLists),
	}
	if bad := unmatchableEntries(p); len(bad) > 0 {
		out["unmatchable_entries"] = bad
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUpsertEndpoint(w http.ResponseWriter, r *http.Request) {
	rev := profileRevOf(r)
	var e model.Endpoint
	if err := decodeJSONBody(r.Body, &e); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid endpoint JSON")
		return
	}
	// Pins as typed in the form (any case, colons, base64) are stored in one form (model/pin.go).
	e.TLS.CanonicalizePins()
	e.CanonicalizeNames()
	cur := s.store.Profile()
	if msg := wgFieldProblem(cur.EndpointByID(e.ID), e); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	if msg := realityKeyProblem(cur.EndpointByID(e.ID), e); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	// A server with a space, a path or a scheme in it cannot be dialled: it was saved and failed only
	// in the core's check at Apply. A new or changed one is refused here; a stored one stays editable.
	if old := cur.EndpointByID(e.ID); (old == nil || old.Server != e.Server) && !plausibleServer(e.Server) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("server %q: enter a valid host or IP address", e.Server))
		return
	}
	status, body := s.saveEndpoint(r.Context(), e, r.URL.Query(), rev)
	writeJSON(w, status, body)
}

// plausibleServer is false for a server no dialler can use: whitespace, or a URL's "/", "?", "#",
// "@" or "\". Empty is left to the endpoint's own checks (a realm connection has no server).
func plausibleServer(s string) bool {
	return strings.IndexFunc(s, unicode.IsSpace) < 0 && !strings.ContainsAny(s, `/?#@\`)
}

// handlePatchEndpoint switches one connection on or off and changes nothing else.
//
// Posting the whole connection as the page had loaded it would let a switch flipped in a page left
// open put back whatever another tab had changed since. The switch sends only {"enabled": bool};
// the rest is read here, from the profile as it is, and saved through the same checks as a full
// save (the capability gate, ?detach=1 and ?replace_with= for an exit something still routes
// through). The read and the write are one revision of the connection: one that loses a race to
// another write of it is read again rather than saved over it. Any field but "enabled" is refused, so
// a caller that meant to change more hears that it did not.
func (s *Server) handlePatchEndpoint(w http.ResponseWriter, r *http.Request) {
	enabled, ok := decodeEnabledOnly(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, `only {"enabled": true|false} can be changed here; save the whole connection with POST /api/endpoints`)
		return
	}
	id := r.PathValue("id")
	status, out := http.StatusPreconditionFailed, any(nil)
	for attempt := 0; attempt < 3 && status == http.StatusPreconditionFailed; attempt++ {
		p := s.store.Profile()
		cur := p.EndpointByID(id)
		if cur == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("connection %q does not exist", id))
			return
		}
		e := *cur // a value copy: only Enabled changes, so nothing it shares with the profile is written
		e.Enabled = enabled
		ctx := r.Context()
		if !enabled {
			// Switching it off is the operator's answer to a hold: nothing may switch it back on by itself
			// (model.Endpoint.XHTTPHeld and Held).
			ctx = context.WithValue(ctx, dropHoldsKey{}, true)
		}
		status, out = s.saveEndpoint(ctx, e, r.URL.Query(), store.At(model.EndpointRev(*cur)))
	}
	if saved, ok := out.(savedRev[model.Endpoint]); ok {
		// was and rev let a page whose copy had was keep it, its switch flipped, as rev.
		out = map[string]any{"id": id, "enabled": enabled, "rev": saved.Rev, "was": saved.Was}
	}
	writeJSON(w, status, out)
}

// dropHoldsKey marks a save in which the operator switched the endpoint off themselves.
type dropHoldsKey struct{}

// saveEndpoint is the save behind POST /api/endpoints and PATCH /api/endpoints/{id}, committed only
// while the stored connection is still at rev. It returns the status and the body to answer with: on
// success the connection and its revisions (savedRev).
func (s *Server) saveEndpoint(ctx context.Context, e model.Endpoint, q url.Values, rev store.Rev) (int, any) {
	fail := func(code int, msg string) (int, any) { return code, map[string]any{"error": msg} }
	e.Import = "" // a parse's format, never stored (model.Endpoint.Import)
	// The subscription origin is the server's to keep, not the form's to send: a connection keeps the
	// one stored while what it dials is unchanged (renamed, switched on or off), and an edit of the
	// server, credential, transport or TLS makes it the operator's own, so a refresh that no longer
	// finds the provider's original never removes the edited one. A new one from the form is the
	// operator's.
	e.Origin = ""
	stored := s.store.Profile()
	if cur := stored.EndpointByID(e.ID); cur != nil && cur.Origin != "" &&
		importer.ContentKey(*cur) == importer.ContentKey(e) && importer.AgreedKey(*cur) == importer.AgreedKey(e) {
		e.Origin = cur.Origin
	}
	// The same for the XHTTP hold: the form does not send it, and an edit that leaves the endpoint off
	// keeps it, so the refresh on sing-box-extended still switches it on (model.Endpoint.XHTTPHeld).
	if cur := stored.EndpointByID(e.ID); cur != nil {
		e.XHTTPHeld = e.XHTTPHeld || cur.XHTTPHeld
		if cur.Held != nil {
			e.Held = cur.Held
		}
	}
	if drop, _ := ctx.Value(dropHoldsKey{}).(bool); drop {
		e.XHTTPHeld, e.Held = false, nil
	}
	e.SettleHolds()
	// Asked first: an empty id read as a disabled exit further down, and the answer was a 409 naming
	// every list that downloads directly as its dependents.
	if strings.TrimSpace(e.ID) == "" {
		return fail(http.StatusBadRequest, "endpoint id is required")
	}
	// Held for something this router has by now: it goes on with this save.
	if e.Held != nil && s.canGoOn(ctx, &stored, e) {
		e.Enabled = true
		e.SettleHolds()
	}
	if code, msg := s.endpointSaveProblem(ctx, &stored, e); code != 0 {
		return fail(code, msg)
	}
	refused := func(err error, code int) (int, any) {
		if isStale(err) {
			return http.StatusPreconditionFailed, staleBody("This connection")
		}
		return fail(code, err.Error())
	}
	done := func(saved store.Saved) (int, any) {
		return http.StatusOK, savedRev[model.Endpoint]{Object: e, Saved: saved}
	}
	// Switching an exit OFF breaks a reference exactly as deleting it would, so it is answered the
	// same way: ?replace_with= moves what routed through it, ?detach=1 parks those dependents, and a
	// bare refusal carries the full set plus the outbounds they could move to instead of naming one
	// internal id and stopping. See handleDeleteEndpoint — same question, same two answers.
	if !e.Enabled {
		if q.Get("detach") == "1" {
			saved, err := s.store.SetEndpointDisabledDetachingAt(e, rev)
			if err != nil {
				return refused(err, http.StatusConflict)
			}
			return done(saved)
		}
		if replacement := strings.TrimSpace(q.Get("replace_with")); replacement != "" {
			saved, err := s.store.SetEndpointDisabledReplacingAt(e, replacement, rev)
			if err != nil {
				return refused(err, http.StatusConflict)
			}
			return done(saved)
		}
	}
	// ?at=N: a new connection goes in at index N (Undo of a delete puts it back where it was).
	pos := -1
	if v, err := strconv.Atoi(q.Get("at")); err == nil && v >= 0 {
		pos = v
	}
	saved, err := s.store.UpsertEndpointInto(e, rev, pos)
	if err != nil {
		if isStale(err) {
			return http.StatusPreconditionFailed, staleBody("This connection")
		}
		if !e.Enabled {
			if blockers := s.store.EndpointDisableBlockers(e.ID); len(blockers) != 0 {
				return http.StatusConflict, map[string]any{
					"error":        err.Error(),
					"code":         "ENDPOINT_IN_USE",
					"dependents":   blockers,
					"replacements": s.store.EndpointDisableReplacements(e.ID),
				}
			}
		}
		// An edit that would strand a DNS server asking this connection's pushed resolvers (another
		// protocol or engine) is a conflict with something else in the profile, not a bad request.
		var stranded *store.StrandedResolverError
		if errors.As(err, &stranded) {
			return fail(http.StatusConflict, err.Error())
		}
		return fail(http.StatusBadRequest, err.Error())
	}
	return done(saved)
}

// endpointSaveProblem is what refuses to save e into stored whatever else the save does, as a status
// and a reason; 0 is nothing. The preview of an update from a file asks it too, so what the preview
// shows as possible is what the save accepts.
func (s *Server) endpointSaveProblem(ctx context.Context, stored *model.Profile, e model.Endpoint) (int, string) {
	// Switching on a Reality connection whose key cannot work is refused like saving it new. The
	// import stores such a link switched off, with the reason; the list's switch is a PATCH that never
	// passed the form's check, so it turned the connection on and the generator rendered plain TLS.
	// Asked before the host's capabilities: what is wrong with the connection itself comes first.
	if cur := stored.EndpointByID(e.ID); cur != nil && !cur.Enabled && e.Enabled {
		if msg := realityKeyProblem(nil, e); msg != "" {
			return http.StatusBadRequest, msg
		}
	}
	if code, msg := s.gateEndpoint(ctx, e); code != 0 {
		return code, msg
	}
	if msg := s.underlayCarrierProblem(e); msg != "" {
		return http.StatusUnprocessableEntity, msg
	}
	// The carrier's probe and timers, when they change: only model.Validate judged them, at Apply, so
	// "retry 10" was saved and then held every Apply back until the tunnel was found and fixed.
	if cur := stored.EndpointByID(e.ID); cur == nil || !reflect.DeepEqual(cur.Carrier, e.Carrier) {
		if err := model.CarrierSettingsProblem(e); err != nil {
			return http.StatusUnprocessableEntity, err.Error()
		}
	}
	// Enabled, an endpoint the core cannot load fails model.Validate and with it every Apply of the
	// whole profile. Refuse it here, where the caller can still fix it, as the gate does.
	if e.Enabled {
		if p := model.EndpointParamProblem(&e); p != "" {
			name := e.Name
			if name == "" {
				name = e.ID
			}
			return http.StatusUnprocessableEntity, fmt.Sprintf("%s (%s): %s. Save it disabled if you need to retain it as a draft.",
				name, e.Protocol, p)
		}
	}
	return 0, ""
}

// gateEndpoint refuses an ENABLED endpoint unless the host can execute the exact engine/protocol
// operation and roll it back. Native carriage alone never grants create/remove authority.
//
// The capability gate lived only at Apply. Everything before it accepted whatever was posted, so a
// protocol the core cannot run could be created, enabled, listed and reviewed, and the first honest
// answer arrived after the user had built a configuration around it. Worse, the gate could be
// side-stepped entirely by talking to the API directly, which is the path any script takes.
//
// Three outcomes, and the distinction between them is the point:
//
//   - not enabled: allowed. A draft carries no traffic, and refusing to SAVE one would stop someone
//     preparing a configuration for a router they are about to install a core on.
//   - evaluated and not usable: 422. This is not a validation problem the caller can rephrase, and
//     it is not overridable — the host cannot carry it, so accepting it would be storing a promise
//     the daemon knows it will break.
//   - evaluated as unknown: 503. Not knowing is not the same as knowing it is impossible, and
//     answering 422 to an unfinished probe would refuse something that may be perfectly fine.
//
// Missing capability ids are unknown and fail closed. This prevents a future protocol or engine
// from bypassing the activation gate merely because this build forgot to evaluate it.
func (s *Server) gateEndpoint(ctx context.Context, e model.Endpoint) (int, string) {
	if !e.Enabled {
		return 0, ""
	}
	if e.Engine == model.EngineExternal {
		// An adopted tunnel is already up and carrying traffic, brought up by the router itself; WayHop
		// only routes into it. Its Protocol field is descriptive (validate skips it for external), and
		// the capability being consulted here answers a different question — whether the PROXY CORE can
		// build that protocol — so applying it to an interface the core never touches would refuse a
		// tunnel the host is demonstrably running. Today the two lists happen not to overlap; the day
		// wireguard joins singboxRequired, the Native loop stops overriding it (an id already taken is
		// skipped) and every adopted native tunnel would become un-enableable.
		return 0, ""
	}
	// XHTTP exists only in sing-box-extended. Enabled on any other core it reaches no server, so the
	// save refuses it and the bulk import and the subscription refresh store it disabled with this
	// reason, rather than dropping it (it used to be refused at parse, and a refresh dropped it
	// without a word).
	if generator.XHTTPNeedsExtended(&e, s.coreVersion(s.config())) {
		return http.StatusUnprocessableEntity, generator.XHTTPNeedsExtendedReason(s.coreVersion(s.config())) + "." +
			" Save it disabled to keep it until then."
	}
	if e.Engine == model.EngineByeDPI && s.byedpiUnavailable() {
		// The capabilities below can all be met on KeeneticOS (the core and its SOCKS client), and every
		// Apply after it would then fail on the planner's refusal.
		return http.StatusUnprocessableEntity, nativeplan.ByeDPIOnKeenetic + "." +
			" Save it disabled if you are preparing a configuration for elsewhere."
	}
	requirements, err := endpointCapabilityRequirements(e)
	if err != nil {
		return http.StatusUnprocessableEntity, err.Error() +
			" Save it disabled if you need to retain it as a draft."
	}
	set := s.capabilitySet(ctx, false)
	code, msg := s.gateCapabilities(e, requirements, set)
	if code != 0 && time.Since(set.ProbedAt) > gateReprobeAfter {
		// The refusal says what to install. Someone who has just done it by hand was refused with the same
		// words for as long as the observation is kept (capStaleAfter), so a "no" is only given on a fresh one.
		code, msg = s.gateCapabilities(e, requirements, s.capabilitySet(ctx, true))
	}
	return code, msg
}

// gateReprobeAfter is how old an observation a refused save still trusts: enough for a bulk import full of
// refused connections to look at the router once.
const gateReprobeAfter = 5 * time.Second

// routerMakesTunnels reports whether an Apply makes WayHop's own WireGuard and AmneziaWG tunnels as
// interfaces of the router's. On OpenWrt that takes the firewall zone they join (NativeFirewallZone, chosen
// in Settings: tunnelzone.go); without one, or with one the router no longer has, the native planner refuses them (nativeplan), and WayHop runs them itself:
// sing-box a WireGuard one, the engine plugin an AmneziaWG one. The demo's router is asked for nothing.
func (s *Server) routerMakesTunnels() bool {
	switch s.detectedPlatform() {
	case platform.Keenetic:
		return true
	case platform.OpenWrt:
		zone := s.config().NativeFirewallZone
		return zone != "" && !s.tunnelZoneGone(zone)
	}
	return false
}

// coreCarriesWireGuard reports whether sing-box runs a WireGuard connection here when the router does not.
func (s *Server) coreCarriesWireGuard(set platform.CapabilitySet) bool {
	return s.detectedPlatform() == platform.OpenWrt && !s.config().Demo &&
		set.Usable(platform.CapEngineSingbox) && set.Usable(platform.CapProtocolPrefix+string(model.ProtoWireGuard))
}

// gateCapabilities is gateEndpoint's answer for an enabled endpoint whose requirements are known,
// against set. The connection form asks it too (enginePluginOffers), so the panel offers exactly what
// a save accepts.
func (s *Server) gateCapabilities(e model.Endpoint, requirements []string, set platform.CapabilitySet) (int, string) {
	// What WayHop runs itself on OpenWrt asks nothing of netifd: refused for a missing handler, a connection
	// the next Apply would have brought up could not be saved, nor a running one edited. A WireGuard one
	// then asks for sing-box, which runs it: netifd's handler let it be switched on with no sing-box there,
	// and the Apply failed.
	ownEngines := s.detectedPlatform() == platform.OpenWrt && !s.config().Demo && !s.routerMakesTunnels()
	switch {
	case e.Engine == model.EngineSingBox && e.Protocol == model.ProtoWireGuard && s.coreCarriesWireGuard(set),
		e.Engine == model.EngineAmneziaWG && ownEngines:
		requirements = nil
	case e.Engine == model.EngineSingBox && e.Protocol == model.ProtoWireGuard && ownEngines:
		requirements = []string{platform.CapEngineSingbox, platform.CapProtocolPrefix + string(model.ProtoWireGuard)}
	}
	// Get synthesizes unknown for an id this build does not evaluate. That is deliberate here: an
	// enabled future operation must not bypass the gate through an absent matrix entry.
	for _, requirement := range requirements {
		cap := set.Get(requirement)
		switch state := endpointActivationGateState(cap.State); {
		case state == 0:
			continue
		case requirement == platform.CapEngineSingbox && cap.Reason == platform.ReasonBinaryNotRunnable && state != http.StatusServiceUnavailable:
			return state, strings.TrimSuffix(cap.Detail, ".") + ". " + cap.Remedy
		case state == http.StatusServiceUnavailable:
			return http.StatusServiceUnavailable, "this host has not verified capability " + requirement +
				", so enabling this connection would be a guess. Retry the capability check."
		}
		msg := "this host cannot activate this connection because " + requirement + " is unavailable"
		if cap.Detail != "" {
			msg += ": " + cap.Detail
		}
		msg = strings.TrimSuffix(msg, ".") + "."
		if cap.Remedy != "" {
			msg += " " + cap.Remedy
		}
		if ownEngines && requirement == platform.CapEngineSingbox && e.Protocol == model.ProtoWireGuard {
			msg += s.letRouterRun(set)
		}
		// The router's own AmneziaWG definitely cannot create it, and the planner then runs it on
		// WayHop's AmneziaWG engine, which needs none of these operations (otherwise no new
		// AmneziaWG connection could be saved at all before KeeneticOS 4.2). Refused only when that engine cannot
		// run it here either.
		if _, onPlugin := s.enginePluginLane(e, set); onPlugin {
			why := s.awgPluginCannotRun(e)
			if why == "" {
				return 0, ""
			}
			msg += " Nor can WayHop's AmneziaWG engine: " + why + "."
		}
		return http.StatusUnprocessableEntity, msg +
			" Save it disabled if you are preparing a configuration for elsewhere."
	}
	// The router's own could create it, and the planner may still run it on WayHop's engine: settings
	// beyond what the router's own carries (AmneziaWG 2 on KeeneticOS 4.2 to 5.0), or a connection set
	// to run on amneziawg-go. Then the native operations are never used, and only whether the engine can
	// run it here decides - accepted without it, every Apply failed to bring the connection up.
	if lane, onPlugin := s.enginePluginLane(e, set); onPlugin {
		if why := s.awgPluginCannotRun(e); why != "" {
			msg := "this host cannot activate this connection: WayHop's AmneziaWG engine would run it, because " +
				lane.Reason + ". The engine cannot run it here: " + why + "."
			if lane.Remedy != "" {
				msg += " " + lane.Remedy
			}
			return http.StatusUnprocessableEntity, msg +
				" Save it disabled if you are preparing a configuration for elsewhere."
		}
	}
	return 0, ""
}

// byedpiUnavailable reports whether this router cannot run a ByeDPI connection at all: KeeneticOS,
// whose native planner refuses one (nativeplan.ByeDPIOnKeenetic). The demo never takes the native
// plan, so its router runs one as any other.
func (s *Server) byedpiUnavailable() bool {
	return s.detectedPlatform() == platform.Keenetic && !s.config().Demo
}

func endpointCapabilityRequirements(e model.Endpoint) ([]string, error) {
	if e.Engine == model.EngineByeDPI {
		// ciadpi runs beside the core, which reaches it through a SOCKS outbound: the core is what has
		// to be there. A missing ciadpi binary is the Apply review's to report (endpoint.engine.byedpi).
		return []string{platform.CapEngineSingbox, platform.CapProtocolPrefix + string(model.ProtoSOCKS)}, nil
	}
	proto := model.Protocol(strings.ToLower(strings.TrimSpace(string(e.Protocol))))
	if proto == "" {
		return nil, fmt.Errorf("endpoint protocol is empty")
	}
	switch proto {
	case model.ProtoWireGuard, model.ProtoAmneziaWG:
		if e.Engine != model.EngineSingBox && e.Engine != model.EngineAmneziaWG {
			return nil, fmt.Errorf("engine %q cannot create a native %s connection", e.Engine, proto)
		}
		return []string{
			platform.NativeOperationCapabilityID(string(proto), platform.NativeCreate),
			platform.NativeOperationCapabilityID(string(proto), platform.NativeRemove),
		}, nil
	case model.ProtoVLESS, model.ProtoVMess, model.ProtoTrojan, model.ProtoShadowsocks,
		model.ProtoHysteria2, model.ProtoTUIC, model.ProtoAnyTLS, model.ProtoSOCKS, model.ProtoHTTP,
		model.ProtoOpenVPN, model.ProtoSnell, model.ProtoOpenConnect, model.ProtoSSH:
		if e.Engine != model.EngineSingBox {
			return nil, fmt.Errorf("protocol %s requires the sing-box compatibility add-on", proto)
		}
		return []string{platform.CapEngineSingbox, platform.CapProtocolPrefix + string(proto)}, nil
	case model.ProtoOlcRTC:
		return nil, fmt.Errorf("olcRTC is no longer supported: the project ended and WayHop removed it, so this connection cannot be enabled")
	default:
		return nil, fmt.Errorf("protocol %q is not supported by this WayHop build", proto)
	}
}

// An enabled endpoint is an activation claim. Only proven-supported capabilities satisfy it;
// missing dependencies can still be stored as disabled drafts.
func endpointActivationGateState(st platform.CapState) int {
	if st.Usable() {
		return 0
	}
	if st == platform.CapUnknown {
		return http.StatusServiceUnavailable
	}
	return http.StatusUnprocessableEntity
}

// gateState is the one place the WRITE-time policy on a capability state lives, so the gates that
// share it cannot drift apart while each still words its own refusal. It returns the HTTP status a
// write should answer with, or 0 to allow.
//
// available-after-install and blocked-by-dependency are ALLOWED: not yet is not never, and refusing
// them would break the ordinary order of setting a router up — panel first, exits next, core last.
// The review gate still blocks Apply while the dependency is missing, so nothing unsupported reaches
// the datapath either way. The criterion is that unsupported cannot be ACTIVATED; saving is not
// activation. Unknown is not a verdict in either direction, so it asks the caller to come back.
func gateState(st platform.CapState) int {
	switch {
	case st.Usable(), st == platform.CapAvailableAfterInstall, st == platform.CapBlockedByDependency:
		return 0
	case st == platform.CapUnknown:
		return http.StatusServiceUnavailable
	default:
		return http.StatusUnprocessableEntity
	}
}

// handleDeleteEndpoint removes a connection, moving anything that routes through it onto a
// replacement the caller names via ?replace_with=.
//
// Without a replacement it still refuses when something depends on the endpoint — a dangling
// outbound fails Validate() and blocks every later Apply — but the refusal now carries the full
// dependent set and the outbounds they could move to. The previous behaviour named one blocker and
// said "repoint it first", which is a dead end: it does not say what to repoint to, and with several
// dependents the operator discovers them one refusal at a time.
func (s *Server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	replacement := strings.TrimSpace(r.URL.Query().Get("replace_with"))
	if r.URL.Query().Get("detach") == "1" {
		if err := s.store.DetachEndpointDependents(id); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "detached": true})
		return
	}
	if err := s.store.DeleteEndpointReplacing(id, replacement); err != nil {
		if dependents := s.store.EndpointDependents(id); replacement == "" && len(dependents) != 0 {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":        err.Error(),
				"code":         "ENDPOINT_IN_USE",
				"dependents":   dependents,
				"replacements": s.store.EndpointReplacements(id),
			})
			return
		}
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "moved_to": replacement})
}

// groupProbeURLProblem returns g's probe URL when it is new or changed and cannot be probed ("https://",
// "cp.cloudflare.com/x", one with a space): the core is handed it verbatim, every probe of every member
// then fails and the group is taken for down. "" when it is fine, empty, or the stored group's own.
func groupProbeURLProblem(p model.Profile, g model.Group) string {
	if g.Test == nil {
		return ""
	}
	var stored []string
	for _, old := range p.Groups {
		if old.ID == g.ID && old.Test != nil {
			stored = append([]string{old.Test.URL}, old.Test.Backup...)
		}
	}
	for i, u := range append([]string{g.Test.URL}, g.Test.Backup...) {
		if i == 0 && u == "" || config.HTTPURLWithHost(u) || slices.Contains(stored, u) {
			continue
		}
		if u == "" {
			return " " // an empty backup is a mistake to name, not the default
		}
		return u
	}
	return ""
}

func (s *Server) handleUpsertGroup(w http.ResponseWriter, r *http.Request) {
	rev := profileRevOf(r)
	var g model.Group
	if err := decodeJSONBody(r.Body, &g); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid group JSON")
		return
	}
	if msg := groupSaveProblem(s.store.Profile(), g); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	saved, err := s.store.UpsertGroupAt(g, rev)
	if err != nil {
		if isStale(err) {
			writeStale(w, "This group")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, savedRev[model.Group]{Object: g, Saved: saved})
}

// groupSaveProblem is why group g cannot be saved into p, or "": the form's save and an import that makes a
// group ask the same.
func groupSaveProblem(p model.Profile, g model.Group) string {
	// The form asks for five seconds at least. The server enforces it too: an interval of 1 would
	// promise a probe through every member every second.
	// An hour at most: a stored 99999999 was a group that never probed again, so never switched.
	if g.Test != nil && g.Test.Interval != 0 && (g.Test.Interval < minGroupProbeInterval || g.Test.Interval > maxGroupProbeInterval) &&
		!groupKeepsStoredInterval(p, g) {
		return fmt.Sprintf("the probe interval must be %d to %d seconds", minGroupProbeInterval, maxGroupProbeInterval)
	}
	if other := duplicateGroupName(p, g); other != "" {
		return fmt.Sprintf("A group named %q already exists. Choose another name, so the two can be told apart in every list.", other)
	}
	if g.Test != nil && len(g.Test.Backup) > model.MaxHealthBackups {
		return fmt.Sprintf("at most %d backup check addresses", model.MaxHealthBackups)
	}
	if u := groupProbeURLProblem(p, g); u != "" {
		return fmt.Sprintf("the probe URL %q must be a full http:// or https:// address with a host and no spaces", u)
	}
	return ""
}

// duplicateGroupName is the name of another group that g's name repeats (trimmed, case aside), or "".
// Only a name this write sets or changes is compared: two groups stored with one name before this
// check stay saveable as they are.
// duplicateListName is duplicateGroupName for routing lists: the dashboard, Set route and the bot
// name lists by name, so two "Streaming unblock" could not be told apart. A list keeping the name it
// already has is not refused, so lists that already share one stay editable.
func duplicateListName(p model.Profile, rl model.RoutingList) string {
	return duplicateName(p.RoutingLists, rl.ID, rl.Name, func(x model.RoutingList) (string, string) { return x.ID, x.Name })
}

// duplicateDeviceGroupName: a routing list's "Only these devices" picker names device groups, so two
// "Kids" could not be told apart there either.
func duplicateDeviceGroupName(p model.Profile, g model.DeviceGroup) string {
	return duplicateName(p.DeviceGroups, g.ID, g.Name, func(x model.DeviceGroup) (string, string) { return x.ID, x.Name })
}

// duplicateName returns the name of another item already called name (case and outer spaces
// ignored), or "" when there is none or the item with this id already has that name.
func duplicateName[T any](items []T, id, name string, idName func(T) (string, string)) string {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return ""
	}
	other := ""
	for _, it := range items {
		iid, iname := idName(it)
		if strings.ToLower(strings.TrimSpace(iname)) != key {
			continue
		}
		if iid == id {
			return ""
		}
		if other == "" {
			other = iname
		}
	}
	return other
}

// groupKeepsStoredInterval reports whether a save leaves a stored group's probe interval as it is.
// The bounds judge what a save changes, like every other check at this boundary: applied to every
// save, a group stored with 7200 before the upper bound existed could not be renamed or given a
// member until its interval was changed too.
func groupKeepsStoredInterval(p model.Profile, g model.Group) bool {
	for i := range p.Groups {
		if p.Groups[i].ID == g.ID {
			return g.Test != nil && p.Groups[i].Test != nil && p.Groups[i].Test.Interval == g.Test.Interval
		}
	}
	return false
}

func duplicateGroupName(p model.Profile, g model.Group) string {
	key := strings.ToLower(strings.TrimSpace(g.Name))
	if key == "" {
		return ""
	}
	for i := range p.Groups {
		if p.Groups[i].ID == g.ID && strings.ToLower(strings.TrimSpace(p.Groups[i].Name)) == key {
			return ""
		}
	}
	for i := range p.Groups {
		if p.Groups[i].ID != g.ID && strings.ToLower(strings.TrimSpace(p.Groups[i].Name)) == key {
			return p.Groups[i].Name
		}
	}
	return ""
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// ?replace_with=<outbound> moves what points at the group there; ?detach=1 parks it switched off.
	// Neither keeps the refusal, which now carries the choices (see delGroup in the panel).
	replacement := strings.TrimSpace(r.URL.Query().Get("replace_with"))
	if err := s.store.DeleteGroupReplacing(id, replacement, r.URL.Query().Get("detach") == "1"); err != nil {
		// Structured, like the endpoint path: the sentence alone left the panel with nothing to render
		// but the raw error. The panel asks its own question before offering the destructive confirm;
		// this is what it falls back to when that check has not learned about a condition yet.
		if blockers := s.store.GroupDeleteBlockers(id); len(blockers) != 0 {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":        err.Error(),
				"code":         "GROUP_IN_USE",
				"dependents":   blockers,
				"replacements": s.store.GroupReplacements(id),
			})
			return
		}
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleUpsertRule(w http.ResponseWriter, r *http.Request) {
	var ru model.Rule
	if err := decodeJSONBody(r.Body, &ru); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid rule JSON")
		return
	}
	for i := range ru.SourceIface {
		ru.SourceIface[i] = strings.TrimSpace(ru.SourceIface[i]) // " br-lan " is an interface no packet comes from
	}
	if slices.Contains(ru.Port, 0) || slices.Contains(ru.SourcePort, 0) {
		writeErr(w, http.StatusBadRequest, "port 0 matches no traffic: use a port from 1 to 65535")
		return
	}
	if err := s.store.UpsertRule(ru); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ru)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteRule(id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// --- Routing lists (the "Routing" page) ---

func (s *Server) handleUpsertRoutingList(w http.ResponseWriter, r *http.Request) {
	rev := profileRevOf(r)
	var rl model.RoutingList
	if err := decodeJSONBody(r.Body, &rl); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid routing list JSON")
		return
	}
	// Bound the auto-refresh cadence at the write boundary (400), NOT in Validate — a hard Validate
	// failure would brick Apply for profiles persisted before the bounds existed. The ticker clamps
	// legacy values; new writes are rejected here.
	// Outbound follows the first candidate, and "fastest" with one tunnel is switched off: there is
	// nothing to choose from, and the review says so instead of an error.
	cur := s.store.Profile()
	if other := duplicateListName(cur, rl); other != "" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("A list named %q already exists. Choose another name, so the two can be told apart in every list.", other))
		return
	}
	model.NormalizeRoutingList(&cur, &rl)
	if !model.ValidRefreshHours(rl) {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("refresh_hours must be 0 (default 24h) or %d–%d hours for a CIDR-source list (flash protection)", model.MinCIDRRefreshHours, model.MaxCIDRRefreshHours))
		return
	}
	rl.Manual = typedEntries(&cur, rl)
	// Refused when typed, not only at the next Apply: the store keeps an invalid draft, and an entry
	// with a line break in it would otherwise be saved and only block Apply later.
	if err := model.ValidateManualEntries(rl); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// So is an entry with a "/" that is not an IP prefix, which no plane can match and none reports.
	// Only entries this save adds: a list that already holds one keeps working as it did, and a change
	// of its outbound from the row's select is not refused over an entry it does not touch.
	// And an entry that is neither an address nor a name (spaces, "*", "300.1.1.1"): the core would
	// take it as a domain suffix no query has. Same rule as above: only what this save adds. Every such
	// entry is named at once (up to manualBadNamed): one per answer made a paste with nine of them
	// nine rounds of Save.
	added := newManualEntries(&cur, rl)
	if bad := badManualEntries(added); len(bad) > 0 {
		writeErr(w, http.StatusBadRequest, badManualMessage(bad))
		return
	}
	if e := newBroadEntry(&cur, rl); e != "" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("Entry %q covers almost the whole internet. To send everything one way, change the default route instead, or choose the devices this list is for.", e))
		return
	}
	rl.Manual = model.DedupManualEntries(rl.Manual)
	// A feed source this save sets or changes must be one the refresh can fetch: Validate refuses a
	// wrong scheme only at generate, after the list had been saved (and its cache emptied), which
	// left every Apply blocked. A source stored before keeps working as it did.
	var stored *model.RoutingList
	for i := range cur.RoutingLists {
		if cur.RoutingLists[i].ID == rl.ID {
			stored = &cur.RoutingLists[i]
			break
		}
	}
	if stored == nil || stored.CIDRSource != rl.CIDRSource {
		if p := model.CIDRSourceProblem(rl.CIDRSource); p != "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("The CIDR source %q %s.", rl.CIDRSource, p))
			return
		}
	}
	// A rule-set URL is handed to the core as a remote rule-set, which it fetches over HTTP(S) only: an
	// ftp:// or schemeless one was saved, and Apply then failed in the core's check of the whole config.
	if stored == nil || stored.Source != rl.Source {
		if p := model.DomainSourceProblem(rl.Source); p != "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("The source %q %s.", rl.Source, p))
			return
		}
	}
	if stored == nil || stored.DomainSource != rl.DomainSource {
		if p := model.DomainSourceProblem(rl.DomainSource); p != "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("The domain source %q %s.", rl.DomainSource, p))
			return
		}
	}
	// The fastest-tunnel settings this save changes: the store keeps an invalid draft, so a dwell of -1
	// was saved and only failed at the next Apply. A stored policy left as it is stays editable.
	if stored == nil || !reflect.DeepEqual(stored.Fastest, rl.Fastest) {
		if err := model.FastestPolicyProblem(rl); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	// The tick this save adds has to work here; on "direct" and "block" it means nothing and is kept. A list
	// that has it already stays editable, and Review says when it has nothing to work with.
	if rl.OwnDNS && (stored == nil || !stored.OwnDNS) && model.ListDNSApplies(&rl) {
		if why := s.listDNSProblem(r.Context(), &cur, &rl); why != "" {
			writeErr(w, http.StatusBadRequest, listDNSRefusals[why])
			return
		}
	}
	saved, err := s.store.UpsertRoutingListAt(rl, rev)
	if err != nil {
		if isStale(err) {
			writeStale(w, "This routing list")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// The answer is the list as stored, which the store may have adjusted (a carried format dropped),
	// so a page that keeps its copy as saved.Rev keeps what that revision is. Its feed caches
	// are left out, as in the lite profile. A write that landed in between leaves the list as sent.
	p := s.store.Profile()
	for i := range p.RoutingLists {
		if stored := p.RoutingLists[i]; stored.ID == rl.ID && model.RoutingListRev(stored) == saved.Rev {
			rl = stored
			rl.CIDRCache, rl.DomainCache = nil, nil
		}
	}
	// The lines this save did not add are not refused, but they are named: an editor saved unchanged
	// otherwise said "Saved" over entries that route nothing.
	writeJSON(w, http.StatusOK, savedRev[model.RoutingList]{Object: rl, Saved: saved,
		Unmatchable: unmatchableEntries(model.Profile{RoutingLists: []model.RoutingList{rl}})})
}

// newBroadEntry is the first typed prefix by which this save makes a list for ALL devices cover almost
// the whole internet, or "". Such a list beat every other one: with "Block" the home had no internet, and
// the router's own ping still answered, so a safe test passed. Import and feeds refuse the same width
// (cidrfeed.TooBroad). A list for chosen devices may hold it: that is how one device is sent whole
// through a tunnel. So may a list stored with it, which stays editable. The private and multicast
// ranges are not the internet, whatever their width.
func newBroadEntry(p *model.Profile, rl model.RoutingList) string {
	everyone := func(scope string) bool { return scope == "" || scope == "all" }
	if !everyone(rl.ScopeMode) {
		return ""
	}
	entries := rl.Manual
	for i := range p.RoutingLists {
		if p.RoutingLists[i].ID == rl.ID && everyone(p.RoutingLists[i].ScopeMode) {
			entries = newManualEntries(p, rl)
		}
	}
	for _, e := range entries {
		px, err := netip.ParsePrefix(strings.TrimSpace(e))
		if err != nil {
			continue
		}
		px = cidrfeed.Unmap4In6(px.Masked())
		if a := px.Addr(); cidrfeed.TooBroad(px) && !a.IsPrivate() && !a.IsMulticast() {
			return strings.TrimSpace(e)
		}
	}
	return ""
}

// manualBadNamed is how many refused entries one answer names.
const manualBadNamed = 10

// badManualEntries is the entries no plane can match: a "/" that is not an IP prefix
// (MalformedManualPrefix) or neither an address nor a name (BadManualEntry), in the order typed, the
// first manualBadNamed of them.
func badManualEntries(entries []string) []string {
	var bad []string
	rest := entries
	for len(bad) < manualBadNamed {
		b := model.MalformedManualPrefix(rest)
		if b == "" {
			b = model.BadManualEntry(rest)
		}
		if b == "" {
			break
		}
		next := rest[:0:0]
		for _, e := range rest {
			if e != b {
				next = append(next, e)
			}
		}
		if len(next) == len(rest) {
			break // the check named something not in the list as typed: stop rather than loop
		}
		bad, rest = append(bad, strings.TrimSpace(b)), next
	}
	// Each check finds its own kind first; the answer lists them as the operator typed them.
	at := map[string]int{}
	for i, e := range entries {
		if _, ok := at[strings.TrimSpace(e)]; !ok {
			at[strings.TrimSpace(e)] = i
		}
	}
	sort.SliceStable(bad, func(i, j int) bool { return at[bad[i]] < at[bad[j]] })
	return bad
}

// unmatchableEntries is, per routing list of p, the manual entries no plane can match, as
// `List name: "a", "b"`. A restore keeps them, as an older backup may hold them and refusing the whole
// file over a useless line would lose the rest; the answer names them so the operator can fix them,
// where a list save would have refused them.
func unmatchableEntries(p model.Profile) []string {
	var out []string
	for _, rl := range p.RoutingLists {
		bad := badManualEntries(rl.Manual)
		if len(bad) == 0 {
			continue
		}
		q := make([]string, len(bad))
		for i, b := range bad {
			q[i] = strconv.Quote(b)
		}
		name := rl.Name
		if name == "" {
			name = rl.ID
		}
		out = append(out, name+": "+strings.Join(q, ", "))
	}
	return out
}

// badManualMessage says which entries were refused and how to write one that is not.
func badManualMessage(bad []string) string {
	const how = "Type a site as example.com (its subdomains are included; no spaces or *) or an address as 192.0.2.1 or 192.0.2.0/24."
	if len(bad) == 1 {
		return fmt.Sprintf("Entry %q is not a site name or an IP address. %s", bad[0], how)
	}
	q := make([]string, len(bad))
	for i, b := range bad {
		q[i] = strconv.Quote(b)
	}
	return fmt.Sprintf("Entries %s are not site names or IP addresses. %s", strings.Join(q, ", "), how)
}

// typedEntries is rl's list with the lines this save adds read as they were meant (model.TypedEntries).
// Lines the stored list holds stay as they are.
func typedEntries(p *model.Profile, rl model.RoutingList) []string {
	added := map[string]bool{}
	for _, e := range newManualEntries(p, rl) {
		added[e] = true
	}
	if len(added) == 0 {
		return rl.Manual
	}
	out := make([]string, 0, len(rl.Manual))
	for _, e := range rl.Manual {
		if added[e] {
			out = append(out, model.TypedEntries(e)...)
		} else {
			out = append(out, e)
		}
	}
	return out
}

// newManualEntries are the typed entries of rl that the stored list of the same id does not hold.
func newManualEntries(p *model.Profile, rl model.RoutingList) []string {
	var stored []string
	for i := range p.RoutingLists {
		if p.RoutingLists[i].ID == rl.ID {
			stored = p.RoutingLists[i].Manual
			break
		}
	}
	if len(stored) == 0 {
		return rl.Manual
	}
	had := make(map[string]bool, len(stored))
	for _, e := range stored {
		had[e] = true
	}
	var out []string
	for _, e := range rl.Manual {
		if !had[e] {
			out = append(out, e)
		}
	}
	return out
}

// handlePatchRoutingList switches one routing list on or off and changes nothing else, for the same
// reason and in the same way as handlePatchEndpoint: posting the list as the page had loaded it
// would put back the entries, outbound or URL another tab had saved since. The
// refresh-hours bound is not checked again: this write does not change them, and a list saved before
// the bound existed must still be switchable.
func (s *Server) handlePatchRoutingList(w http.ResponseWriter, r *http.Request) {
	enabled, ok := decodeEnabledOnly(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, `only {"enabled": true|false} can be changed here; save the whole list with POST /api/routing`)
		return
	}
	id := r.PathValue("id")
	for attempt := 0; ; attempt++ {
		p := s.store.Profile()
		var rl *model.RoutingList
		for i := range p.RoutingLists {
			if p.RoutingLists[i].ID == id {
				rl = &p.RoutingLists[i]
				break
			}
		}
		if rl == nil {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("routing list %q does not exist", id))
			return
		}
		next := *rl // a value copy: only Enabled changes; the feed caches it shares are kept as they are
		next.Enabled = enabled
		saved, err := s.store.UpsertRoutingListAt(next, store.At(model.RoutingListRev(*rl)))
		switch {
		case err == nil:
			// was and rev as in handlePatchEndpoint.
			writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": enabled, "rev": saved.Rev, "was": saved.Was})
			return
		case isStale(err) && attempt < 2:
			continue // another write of this list landed between the read and this one: read it again
		case isStale(err):
			writeStale(w, "This routing list")
		default:
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
}

func (s *Server) handleDeleteRoutingList(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Both answers carry an undo token: POST /api/routing/restore puts the list back exactly, with
	// its position, feed caches and the DNS rules a detach changed (routingundo.go).
	if r.URL.Query().Get("detach") == "1" {
		removed, err := s.store.DeleteRoutingListUndoable(id, true)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "detached": true, "undo": s.routingUndo.put(removed, time.Now())})
		return
	}
	removed, err := s.store.DeleteRoutingListUndoable(id, false)
	if err == nil {
		writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "undo": s.routingUndo.put(removed, time.Now())})
		return
	}
	if rules := s.store.RoutingListDNSRules(id); len(rules) != 0 {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": err.Error(), "code": "ROUTING_LIST_IN_USE", "dependents": rules,
		})
		return
	}
	writeErr(w, http.StatusConflict, err.Error())
}

// handleUpsertDeviceGroup adds/replaces a device group (named MAC/IP set that RoutingLists scope to).
// Validates the members at the boundary (400) so a malformed group can never brick Apply.
func (s *Server) handleUpsertDeviceGroup(w http.ResponseWriter, r *http.Request) {
	var g model.DeviceGroup
	if err := decodeJSONBody(r.Body, &g); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid device group JSON")
		return
	}
	if err := model.ValidateDeviceGroup(g); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if other := duplicateDeviceGroupName(s.store.Profile(), g); other != "" {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("A device group named %q already exists. Choose another name, so the two can be told apart in every list.", other))
		return
	}
	if err := s.store.UpsertDeviceGroup(g); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, g)
}

// handleDeleteDeviceGroup removes a device group; the store prunes its id from any list's scope.
func (s *Server) handleDeleteDeviceGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteDeviceGroup(id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

// routingCatalog{Once,JSON,ETag} memoize the marshaled preset catalog + its content ETag.
// model.RoutingPresets() is a build-constant (a hardcoded slice, no config/time/rand), so the
// JSON is identical for the whole process life — marshal it once and let the browser 304 it.
var (
	routingCatalogOnce sync.Once
	routingCatalogJSON []byte
	routingCatalogETag string
)

// routingPresetsFor is the catalog as this platform can carry it. A domain feed needs no core only
// where a resolver plane turns its names into set members: KeeneticOS's dnsmasq ipset. Elsewhere the
// names reach no kernel plane and the core matches them, so offering such a preset as coreless on a
// router without sing-box would save a list that then blocks every Apply.
func routingPresetsFor(p platform.Platform) []model.RoutingPreset {
	presets := model.RoutingPresets()
	if p == platform.Keenetic {
		return presets
	}
	for i := range presets {
		if presets[i].DomainSource != "" {
			presets[i].RequiresCore = true
		}
	}
	return presets
}

func routingCatalogCached() ([]byte, string) {
	routingCatalogOnce.Do(func() {
		b, err := json.Marshal(routingPresetsFor(platform.Detect()))
		if err != nil {
			b = []byte("[]") // a static catalog can't really fail to marshal; degrade to empty
		}
		h := fnv.New64a()
		_, _ = h.Write(b)
		routingCatalogJSON = b
		routingCatalogETag = fmt.Sprintf(`W/"cat-%x"`, h.Sum64())
	})
	return routingCatalogJSON, routingCatalogETag
}

// handleRoutingCatalog returns the curated pre-defined rule-set presets. The catalog is
// build-constant, so it's served from a cached buffer with a content ETag: the Routing page
// revalidates cheaply (If-None-Match → 304) instead of re-marshaling the whole list each visit.
func (s *Server) handleRoutingCatalog(w http.ResponseWriter, r *http.Request) {
	body, etag := routingCatalogCached()
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "no-cache") // always revalidate, but a match is a body-less 304
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// routingProbe is one list source's last reachability answer.
type routingProbe struct {
	at     time.Time
	status int
	ok     bool
	err    string
}

// routingProbeTTL is how long an answer stands in for a new request. The Dashboard and the Routing
// page both ask on every render, and a source that answered a minute ago has not usefully changed.
// "Refresh sources" forgets the answers, so the dots after it are fresh.
const routingProbeTTL = time.Minute

func (s *Server) routingProbe(key string, now time.Time) (routingProbe, bool) {
	s.routingProbeMu.Lock()
	defer s.routingProbeMu.Unlock()
	p, ok := s.routingProbes[key]
	if !ok || now.Sub(p.at) >= routingProbeTTL {
		return routingProbe{}, false
	}
	return p, true
}

func (s *Server) rememberRoutingProbe(key string, p routingProbe) {
	s.routingProbeMu.Lock()
	defer s.routingProbeMu.Unlock()
	if s.routingProbes == nil {
		s.routingProbes = map[string]routingProbe{}
	}
	// Keys carry the list's source and path, so an edited list leaves its old key behind. Sweep what
	// has expired here, where the map is already held, so it cannot grow with edits.
	for k, old := range s.routingProbes {
		if p.at.Sub(old.at) >= routingProbeTTL {
			delete(s.routingProbes, k)
		}
	}
	s.routingProbes[key] = p
}

// sourceFailure is a routing list source whose last probe failed: the source and path it was asked
// on (an edited list no longer matches it) and the error the probe got.
type sourceFailure struct {
	src, via, err string
}

// noteSourceProbe records or clears a list's failing-source note from a probe answer.
func (s *Server) noteSourceProbe(id, src, via string, ok bool, errText string) {
	s.routingProbeMu.Lock()
	defer s.routingProbeMu.Unlock()
	if ok {
		delete(s.sourceFailures, id)
		return
	}
	if s.sourceFailures == nil {
		s.sourceFailures = map[string]sourceFailure{}
	}
	s.sourceFailures[id] = sourceFailure{src: src, via: via, err: errText}
}

// sourceFailureFor returns the last probe error of a list's current source and path, if it failed.
func (s *Server) sourceFailureFor(rl *model.RoutingList) (string, bool) {
	via := s.feedVia(*rl)
	s.routingProbeMu.Lock()
	defer s.routingProbeMu.Unlock()
	f, ok := s.sourceFailures[rl.ID]
	if !ok || f.src != rl.Source || f.via != via {
		return "", false
	}
	return f.err, true
}

func (s *Server) forgetRoutingProbes() {
	s.routingProbeMu.Lock()
	s.routingProbes = nil
	s.routingProbeMu.Unlock()
}

// handleRoutingStatus reports, per routing list, whether its remote rule-set source
// is reachable — the signal the Routing UI shows as a green/red dot +
// error code under each list. Manual (no-source) lists are always ok. Probes run
// concurrently and reuse the SSRF-guarded fetch client; an answer is kept for routingProbeTTL.
func (s *Server) handleRoutingStatus(w http.ResponseWriter, r *http.Request) {
	prof := s.store.Profile()
	type st struct {
		ID     string `json:"id"`
		OK     bool   `json:"ok"`
		Status int    `json:"status,omitempty"`
		Error  string `json:"error,omitempty"`
		// Note states where the list's feeds leave when it is not where the row's dropdown reads: held
		// back by a path that is down, or on the provider because the outbound has no link to bind to.
		// Or that a device the list is for has another address now (movedDevices).
		Note string `json:"note,omitempty"`
		// Kept: the source does not answer, and the daemon routes the list by the copy it has.
		Kept bool `json:"kept,omitempty"`
		// Own: WayHop downloads the list's rule-set itself, so "Refresh sources" asks for it too.
		Own bool `json:"own,omitempty"`
		// Past: the list's names are in no kernel set now, so its sites do not take its outbound.
		Past bool `json:"past,omitempty"`
		// Fix is what the panel can do about it, in FindingFix's words.
		Fix string `json:"fix,omitempty"`
	}
	res := make([]st, len(prof.RoutingLists))
	// Bound concurrent source fetches: a profile with many auto-refresh lists would
	// otherwise open one HTTP connection per list at once (each a 12s download),
	// spiking connections/FDs on a low-memory router. Slightly tighter than the exit
	// probe cap since each fetch holds a connection for longer.
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	moved := movedDeviceNotes(movedDevices(&prof, desiredRoutingMode(s.config()), systemLANPairs()))
	for i, rl := range prof.RoutingLists {
		note := cmp.Or(moved[rl.ID], feedPathNote(s, rl))
		if rl.Source == "" {
			res[i] = st{ID: rl.ID, OK: true, Note: note} // manual list — nothing to download
			continue
		}
		if why, known := s.heldRemoteErr(rl); known {
			// WayHop downloads this one itself and knows how that went. A probe of its own could answer
			// 200 a moment after the download failed, and the page then showed nothing wrong.
			res[i] = st{ID: rl.ID, OK: why == "", Error: why, Note: note}
			continue
		}
		// This probe asks the same host the list downloads from, so it takes the same path: opening the
		// Routing page must not name the source to the provider while the list itself goes by tunnel.
		via := s.feedVia(rl)
		wg.Add(1)
		go func(i int, id, src string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cur := st{ID: id, Note: note}
			if _, err := s.feedIface(via); err != nil && !s.viaLends(via) {
				cur.Error = redactSubscriptionError(err.Error())
				res[i] = cur
				return
			}
			probeKey := id + "\x00" + src + "\x00" + via
			if p, ok := s.routingProbe(probeKey, time.Now()); ok {
				cur.Status, cur.OK, cur.Error = p.status, p.ok, p.err
				res[i] = cur
				return
			}
			defer func() {
				// Only an answer the source gave is kept. A request cut short because the panel
				// navigated away says nothing about the source.
				if r.Context().Err() == nil {
					s.rememberRoutingProbe(probeKey, routingProbe{at: time.Now(), status: cur.Status, ok: cur.OK, err: cur.Error})
					s.noteSourceProbe(id, src, via, cur.OK, cur.Error)
				}
			}()
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			defer cancel()
			if err := s.fetchVia(ctx, via, src, nil, func(ctx context.Context, client *http.Client) error {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
				if err != nil {
					return fmt.Errorf("bad url: %w", err)
				}
				req.Header.Set("User-Agent", "wayhop")
				resp, err := client.Do(req)
				if err != nil {
					return err
				}
				// The status line is the whole answer. Reading the body to the end would download every
				// rule set in full (megabytes, through the tunnel, up to 12 s each) on every Dashboard or
				// Routing visit, just to colour a dot.
				resp.Body.Close()
				cur.Status = resp.StatusCode
				cur.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
				if !cur.OK {
					cur.Error = "HTTP " + resp.Status
				}
				return nil
			}); err != nil {
				cur.Error = redactSubscriptionError(err.Error())
			}
			res[i] = cur
		}(i, rl.ID, rl.Source)
	}
	wg.Wait()
	namesWhy, namesZones := s.namesOff()
	namesFix := ""
	if namesWhy != "" && s.dnsFullOffered(r.Context()) {
		namesFix = fixDnsmasqFull
	}
	for i := range res {
		res[i].Kept = !res[i].OK && s.holdsRemote(prof.RoutingLists[i])
		res[i].Own = s.fetchesRemote(prof.RoutingLists[i])
		if why := listNamesOff(namesWhy, namesZones, res[i].ID); why != "" {
			// Whatever its source answers, what it names goes past it.
			res[i].OK, res[i].Kept, res[i].Past, res[i].Error, res[i].Fix = false, false, true, why, namesFix
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// handleGenerate returns the sing-box config for the current profile (preview).
func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	p := s.store.Profile()
	res, err := generator.Generate(&p, s.genOptions(&p))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":  res.Config,
		"plugins": pluginSummary(res.Plugins),
	})
}

// handleEndpointCheck validates ONE connection's config without touching the live setup. It builds an
// isolated single-endpoint profile, runs the generator, and — when the sing-box binary is present —
// runs `sing-box check` on the result (the same validation the Apply path does, scoped to one
// connection). It writes only a throwaway temp file in the system temp dir (tmpfs on the router, so no
// flash write) and deletes it. Always HTTP 200; the "ok" boolean carries the verdict and "error" the
// reason on failure, so the UI can surface a plain toast.
// Who actually produced a connection-check verdict. The two are not equivalent: the engine parses
// and validates the whole outbound, the generator only proves the model could be translated at all.
const (
	checkedBySingbox   = "sing-box"
	checkedByGenerator = "generator"
	checkedByInterface = "interface"
)

func (s *Server) handleEndpointCheck(w http.ResponseWriter, r *http.Request) {
	full := s.store.Profile()
	ep := full.EndpointByID(r.PathValue("id"))
	if ep == nil {
		writeErr(w, http.StatusNotFound, "connection not found")
		return
	}
	// Isolate this endpoint (forced enabled) with no groups/rules, and force a plain sing-box
	// generation (Hybrid off) so the endpoint always emits as an outbound that `sing-box check`
	// actually validates — a hybrid/native plan could omit a kernel-class outbound and check nothing.
	e := *ep
	e.Enabled = true
	mini := model.Profile{Endpoints: []model.Endpoint{e}}
	opts := s.genOptions(&mini)
	opts.Hybrid = false
	opts.KernelExcludeV4 = nil
	opts.KernelExcludeV6 = nil
	// Nor the operator's core override: it is written against the whole config, and its rules and
	// prepended outbounds name tags this one-connection profile does not have, so it would fail the
	// check for reasons that are not this connection's. Apply checks the override with the profile.
	opts.CoreOverride = ""

	res, err := generator.Generate(&mini, opts)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "checked_by": checkedByGenerator})
		return
	}
	// A Hysteria2 realm or gecko obfuscation the known core cannot carry is rendered without it, so
	// the config is valid while the connection can never come up: on 1.13 a realm connection checks
	// "configuration is valid" and Apply then raises an exit with no address. Say so here,
	// as the Apply review does. An unknown core version says nothing, there as here.
	if generator.RealmNeedsNewerCore(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "a Hysteria2 realm needs sing-box 1.14 or newer; this router runs " + opts.CoreVersion + ", so this connection cannot come up"})
		return
	}
	if generator.XHTTPNeedsExtended(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": generator.XHTTPNeedsExtendedReason(opts.CoreVersion)})
		return
	}
	if generator.GeckoNeedsNewerCore(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "gecko obfuscation needs sing-box 1.14 or newer; this router runs " + opts.CoreVersion + ", so this connection cannot reach its server"})
		return
	}
	// ECH the known core leaves out passes the check as a config without it, so it is said here too.
	coreName := strings.TrimSpace(strings.SplitN(opts.CoreVersion, "\n", 2)[0])
	if generator.ECHDroppedByCore(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "this router's " + coreName + " was built with a Go older than 1.24 and has no ECH, so this connection is applied without it and sends its server name in the clear"})
		return
	}
	if generator.ECHQueryNameNeedsNewerCore(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "an ECH query server name needs sing-box 1.13 or newer; this router runs " + coreName + ", so the ECH config is looked up under the server name instead, and the connection fails unless that name publishes one"})
		return
	}
	if generator.QUICTuningNeedsNewerCore(&e, opts.CoreVersion) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "the QUIC packet size settings need sing-box 1.14 or newer; this router runs " + coreName + ", so this connection is applied without them"})
		return
	}
	if need := generator.PinCoreNeeded(&e, opts.CoreVersion); need != "" {
		cov, _ := generator.PinsOf(&e, opts.CoreVersion)
		then := "checks the certificate's chain and name instead, which a self-signed certificate fails"
		switch {
		case cov.Enforced:
			then = "checks only the pins this core can"
		case cov.Insecure:
			then = "accepts any certificate, because its certificate checks are off"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByGenerator,
			"error": "this connection's certificate pin needs sing-box " + need + " or newer; this router runs " + coreName + ", so it is applied without the pin and " + then})
		return
	}

	// An endpoint routed through an interface WayHop does not manage is configured by exactly one
	// field — that interface name — and the engine never looks at it: `sing-box check -c` with
	// bind_interface "iface-that-does-not-exist" exits 0, the same as with a real interface. The
	// engine's opinion of a config it does not carry (pbr routes these, not sing-box) would report
	// "configuration is valid" while a typo'd interface name went unexamined.
	//
	// EngineExternal only: netifd/NDM owns these, so the interface must already exist. An AmneziaWG
	// endpoint is WayHop-managed and its device legitimately does not exist until Apply brings it
	// up, so judging it here would fail every new connection before it was ever applied.
	if ep.Engine == model.EngineExternal && !s.config().Demo {
		iface, _ := ep.Params["interface"].(string)
		if _, ierr := net.InterfaceByName(iface); ierr != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "checked_by": checkedByInterface,
				"error": fmt.Sprintf("interface %q does not exist on this router, so nothing can route through this connection", iface)})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checked_by": checkedByInterface, "iface": iface})
		return
	}
	// No sing-box binary (e.g. a native-only router): the generator accepting the endpoint is the
	// best available verdict — report ok rather than a misleading failure.
	if s.singbox != nil && s.singbox.Available() {
		data, err := json.MarshalIndent(res.Config, "", "  ")
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "checked_by": checkedByGenerator})
			return
		}
		tmpf, err := os.CreateTemp("", endpointCheckPattern)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		tmp := tmpf.Name()
		defer os.Remove(tmp)
		_, werr := tmpf.Write(data)
		if cerr := tmpf.Close(); werr != nil || cerr != nil {
			writeErr(w, http.StatusInternalServerError, firstErr(werr, cerr).Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := s.singbox.CheckConfig(ctx, tmp); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "checked_by": checkedBySingbox})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checked_by": checkedBySingbox})
		return
	}
	// Without the engine binary the only thing that happened is that the generator accepted the
	// endpoint. That is a real but much weaker verdict, and returning a bare ok:true made it
	// indistinguishable from a full `sing-box check` — every connection on a native-only router
	// reported the same "OK" whether or not anything validated it. Name the checker so the panel
	// can say which question was actually answered.
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checked_by": checkedByGenerator})
}

// firstErr returns the first non-nil error (tiny local helper for the two-error temp-file path).
func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// entryIsDomain reports whether a routing-list Manual entry is a domain (not an IP/CIDR), so a list
// carrying domain matchers the kernel/IP plane can't route can be detected.
func entryIsDomain(s string) bool {
	if s == "" {
		return false
	}
	if net.ParseIP(s) != nil {
		return false
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return false
	}
	return true
}

// fastModeDomainWarning (L5) returns a non-blocking warning when RoutingMode is "fast" and the
// profile has domain/geo-based routing rules that sing-box would have to match. In fast mode there
// is NO TUN (genOptionsWithPlan sets TunEnabled=false), so sing-box serves only the local
// mixed-proxy inbound — a domain/geo rule it owns does NOT apply to transparently-routed LAN
// traffic. A user adding a domain rule usually expects it to steer their devices' traffic, so
// surface the gap. Returns "" when there is nothing to warn about, so a clean apply response stays
// byte-identical.
//
// kernelCarriesDomains says the router matches domains WITHOUT sing-box, which makes the whole
// warning wrong rather than merely loud: see keeneticKernelCarriesDomains.
func fastModeDomainWarning(p *model.Profile, mode string, kernelCarriesDomains bool) string {
	if mode != "fast" || p == nil {
		return ""
	}
	n := 0
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Default {
			continue // a default rule's matcher fields are inert (it's the catch-all)
		}
		// Rule-level matchers are sing-box's own: the kernel plane has no equivalent for them, so a
		// wired resolver does not rescue these.
		if len(r.Domain) > 0 || len(r.DomainSuffix) > 0 || len(r.GeoSite) > 0 || len(r.GeoIP) > 0 {
			n++
		}
	}
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if !rl.Enabled {
			continue
		}
		if rl.Source != "" { // a remote rule_set is sing-box-loaded → no LAN match without a TUN
			n++
			continue
		}
		// Names — typed or fetched — are what the resolver plane carries. With it wired they are
		// ipset members at query time and the kernel routes them; without it the list would route
		// nothing at all in fast mode, which is exactly what this warning exists to say.
		//
		// On KeeneticOS in fast mode, with no TUN anywhere, a domain list's set grows as names are
		// looked up and its MARK rule counts packets. Warning there would talk the user out of a
		// configuration that already works, which is worse than silence.
		if kernelCarriesDomains {
			continue
		}
		if rl.DomainSource != "" || len(rl.DomainCache) > 0 {
			n++
			continue
		}
		for _, m := range rl.Manual {
			if entryIsDomain(m) {
				n++
				break
			}
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d domain/geo routing rule(s)/list(s) won't apply to LAN traffic in fast mode: "+
		"with no TUN, sing-box matches domains only for apps using the local proxy port, not "+
		"transparently-routed LAN devices. Use hybrid or tun mode for domain-based LAN routing, or an IP/CIDR list.", n)
}

// handleSubscription parses a subscription (pasted text or a fetched URL) into
// endpoints WITHOUT saving them, so the user can pick which to import.
func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL       string  `json:"url"`
		Text      string  `json:"text"`
		UserAgent *string `json:"user_agent"` // absent: as stored, for the same link
		// HWIDMode chooses the x-hwid (competitor gap 25): "off", "generate" (WayHop's own random ID,
		// made once and kept), "custom" (HWID), or absent to keep the stored one.
		HWIDMode string `json:"hwid_mode"`
		HWID     string `json:"hwid"`
		// Sub is the subscription a fetched URL is stored as: absent = the first (as before 0.6.6),
		// "new" = another one (the first while it has no URL; the one that already has this URL, if
		// any), or a subscription's ID = that one, its URL replaced (a provider that reset the token).
		Sub *string `json:"sub"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	userAgent := strings.TrimSpace(sentOr(body.UserAgent, ""))
	if !validSubscriptionUserAgent(userAgent) {
		writeErr(w, http.StatusBadRequest, "user_agent must be printable ASCII, at most 256 characters")
		return
	}
	body.HWID = strings.TrimSpace(body.HWID)
	text := body.Text
	subID := "" // the subscription a fetched URL was stored as
	name := ""  // subscription display name, from the server's Profile-Title header (URL path only)
	hwid := ""  // the x-hwid the fetch sent (URL path only)
	var eps []model.Endpoint
	var errs, notes []string
	if body.URL != "" {
		inner, aerr := importer.AppLink(body.URL)
		if aerr != nil {
			writeErr(w, http.StatusBadRequest, aerr.Error())
			return
		}
		body.URL = inner
		got, code, err := s.fetchSubscription(r.Context(), body.URL, body.Sub, body.UserAgent, body.HWIDMode, body.HWID)
		if err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if !got.nothing() {
			if subID, code, err = s.rememberSubscription(body.URL, body.Sub, got); err != nil {
				writeErr(w, code, err.Error())
				return
			}
		}
		text, name, hwid, eps, errs, notes = got.text, got.name, got.hwid, got.eps, got.errs, got.notes
	}
	// Notes are what an entry carried that its endpoint keeps differently or not at all (a Clash smux
	// setting sing-box has no field for): said in the preview, where the operator still chooses.
	if body.URL == "" {
		eps, errs, notes = importer.ParseSubscriptionNotes(text)
	}
	if notes == nil {
		notes = []string{}
	}
	// XHTTP entries on a core without XHTTP are kept, disabled, and the preview says why once.
	if note := holdXHTTP(eps, s.coreVersion(s.config())); note != "" {
		notes = append(notes, note)
	}
	// A fetched subscription is previewed as its refresh will read it: the provider's info entries
	// (traffic left, expiry) are said instead of offered as connections, the stored include/exclude
	// setting applies, and what it offers carries the subscription's origin, so a later refresh can
	// tell its own endpoints from the operator's. Pasted text has no source and carries none.
	f := subFilter{} // pasted text is not the stored subscription, so its filter does not apply
	if body.URL != "" {
		var ferr error
		c := s.config()
		target := c.SubByID(subID)
		if target == nil {
			target = &config.Subscription{}
		}
		if f, ferr = compileSubFilter(*target); ferr != nil {
			f = subFilter{} // a hand-edited filter that no longer compiles hides nothing here; refresh refuses it
		}
	}
	split := splitSubscription(text, eps, errs, f)
	eps, errs, infoN, filtered := split.keep, split.errs, split.infoN, split.filtered
	if errs == nil {
		errs = []string{}
	}
	if eps == nil {
		eps = []model.Endpoint{}
	}
	info := append([]string{}, split.info...)
	if origin := subscriptionOrigin(body.URL); origin != "" {
		for i := range eps {
			eps[i].Origin = origin
		}
	}
	out := map[string]any{"endpoints": eps, "errors": errs, "name": name, "notes": notes,
		"info": info, "info_count": infoN, "filtered": filtered}
	if body.URL != "" {
		// The panel shows the ID it was fetched with ("" = none), e.g. one just generated, and reads
		// the mode from it: "generate" when it is the generated one.
		out["hwid"] = hwid
		out["generated_hwid"] = s.config().Subscription.GeneratedHWID
		out["sub"] = subID
	}
	writeJSON(w, http.StatusOK, out)
}

// errSubWebPage is said of a provider's page, a sign-in page or an error page in place of the servers.
var errSubWebPage = errors.New("the subscription address answered with a web page, not with servers")

// fetchedSubscription is what a subscription's address answered, and how it was asked.
type fetchedSubscription struct {
	text, name      string // name from the server's Profile-Title header
	userAgent, hwid string // sent with the request, and kept with the link for its refreshes
	eps             []model.Endpoint
	errs, notes     []string
}

// nothing reports an answer with no server and no message of the provider in it. It is said and not stored:
// the address of the provider's page became a subscription whose every refresh fails, or took the place of
// the working one it was given for.
func (f fetchedSubscription) nothing() bool {
	return len(f.eps) == 0 && len(importer.SubscriptionInfoLines(f.text)) == 0
}

// fetchSubscription downloads the subscription at link as an import does and its refreshes will, and saves
// nothing. sub is where it is to be stored (handleSubscription's "sub"); a nil userAgent is the stored one.
// The error comes with its HTTP status and never carries the link, which is a credential.
func (s *Server) fetchSubscription(ctx context.Context, link string, sub, userAgent *string, hwidMode, hwid string) (fetchedSubscription, int, error) {
	got := fetchedSubscription{userAgent: strings.TrimSpace(sentOr(userAgent, ""))}
	u, perr := url.Parse(link)
	if perr != nil {
		return got, http.StatusBadRequest, errors.New("bad url: " + redactSubscriptionError(perr.Error()))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return got, http.StatusBadRequest, errors.New("subscription url must be an http(s) URL")
	}
	if err := checkHWIDRequest(hwidMode, hwid); err != nil {
		return got, http.StatusBadRequest, err
	}
	if code, msg := s.subImportTargetProblem(sub, link); code != 0 {
		return got, code, errors.New(msg)
	}
	cfgNow := s.config()
	storedID := subImportStoredID(&cfgNow, sub, link)
	// "new" with a link already stored is that subscription fetched again: with no User-Agent
	// given it asks the way it is stored to, as a refresh would. So does any import of the link
	// already stored that says nothing about a User-Agent: it wiped the stored one, and a provider
	// that answers by it sent every later refresh something else.
	if got.userAgent == "" && storedID != "new" && (userAgent == nil || sub != nil && *sub == "new") {
		if stored := cfgNow.SubByID(storedID); stored != nil && stored.URL == link {
			got.userAgent = stored.UserAgent
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return got, http.StatusBadRequest, errors.New("bad url: " + redactSubscriptionError(err.Error()))
	}
	if got.hwid, err = s.subscriptionHWID(hwidMode, hwid, link, storedID); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, errStoredHWID) {
			code = http.StatusBadRequest
		}
		return got, code, err
	}
	setSubscriptionHeaders(req.Header, got.userAgent, got.hwid, s.detectedPlatform())
	resp, err := s.subscriptionFetchClient().Do(req)
	if err != nil {
		return got, http.StatusBadGateway, errors.New("fetch failed: " + redactSubscriptionError(err.Error())) // shown on the page: the link is a credential
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return got, http.StatusBadGateway, errors.New(subscriptionStatusError(resp.Status, resp.StatusCode, got.hwid))
	}
	b, rerr := io.ReadAll(io.LimitReader(resp.Body, subscriptionMaxBytes+1))
	if rerr == nil && len(b) > subscriptionMaxBytes {
		rerr = fmt.Errorf("the subscription is larger than %d bytes", subscriptionMaxBytes)
	}
	if rerr != nil {
		// A connection dropped mid-body leaves a partial one, and its last link cut short would be
		// previewed as a connection (the refresh path refuses this the same way).
		return got, http.StatusBadGateway, errors.New("the subscription download broke off before the end: " + redactSubscriptionError(rerr.Error()))
	}
	got.text = string(b)
	got.name = subscriptionTitle(resp.Header) // "" when the server sends no usable title
	got.eps, got.errs, got.notes = importer.ParseSubscriptionNotes(got.text)
	if got.nothing() && cidrfeed.LooksLikeHTML(resp.Header.Get("Content-Type"), b) {
		return got, http.StatusBadGateway, errSubWebPage
	}
	return got, 0, nil
}

// rememberSubscription stores link as the subscription target names, asked the way got was, and returns
// its id.
func (s *Server) rememberSubscription(link string, target *string, got fetchedSubscription) (subID string, code int, err error) {
	// Remember the URL so the opt-in periodic refresh (SubscriptionRefreshLoop)
	// can re-fetch it later and add newly-rotated endpoints. This does NOT enable
	// refresh (RefreshHours stays untouched — opt-in); it only records the source.
	// Not while a refresh runs: one of the old link, finishing after the new link is stored, would
	// merge the old link's servers under an origin no subscription has any more (never pruned) and
	// report a refresh of the new link that never happened. The delete handler waits the same way.
	s.subStatus.run.Lock()
	s.cfgMu.Lock()
	prevSub, prevMore := s.cfg.Subscription, append([]config.Subscription(nil), s.cfg.MoreSubscriptions...)
	// The User-Agent and HWID that fetched it are kept with it, so the scheduled refresh asks the
	// same way. Only here, after the fetch: the HWID belongs to this URL, and a failed import (or
	// one that never got here) must leave the stored URL asking as before.
	sub, created, terr := s.subImportTargetLocked(target, link)
	if terr != nil {
		s.cfgMu.Unlock()
		s.subStatus.run.Unlock()
		return "", http.StatusBadRequest, terr
	}
	if sub.Name == "" && got.name != "" {
		sub.Name = cleanSubName(got.name)
		created = true // saved below with the rest
	}
	subID = config.SubIDOf(*sub)
	// A NEW subscription removes on refresh what its provider drops (config.Subscription.Prune);
	// the one already stored keeps the setting it had, which for one imported before the setting
	// existed is off, and an operator's explicit choice is never overridden.
	newSub := sub.URL != link && sub.Prune == nil
	relinked := sub.URL != "" && sub.URL != link // its refresh status was the old link's
	if newSub || sub.URL != link || sub.UserAgent != got.userAgent || sub.HWID != got.hwid {
		if newSub {
			on := true
			sub.Prune = &on
		}
		if sub.URL != link {
			sub.TargetGroup = "" // the group belonged to the old subscription; the panel asks again
		}
		sub.URL, sub.UserAgent, sub.HWID = link, got.userAgent, got.hwid
		if err := s.cfg.Save(); err != nil {
			log.Printf("wayhop: could not persist subscription URL for auto-refresh: %v", err)
			if created {
				// A new subscription only in memory would be gone after a restart, its servers
				// with an origin no subscription has: the import stops here instead.
				s.cfg.Subscription, s.cfg.MoreSubscriptions = prevSub, prevMore
				s.cfgMu.Unlock()
				s.subStatus.run.Unlock()
				return "", http.StatusInternalServerError, errors.New("the subscription could not be saved: " + err.Error())
			}
		}
	} else if created {
		if err := s.cfg.Save(); err != nil {
			log.Printf("wayhop: could not persist the subscription's name: %v", err)
		}
	}
	s.cfgMu.Unlock()
	if relinked {
		s.subStatusFor(s.config(), subID).forget()
	}
	s.subStatus.run.Unlock()
	return subID, 0, nil
}

// subscriptionFetchClient is an http.Client for fetching a user-supplied
// subscription URL with an SSRF guard: it refuses to connect to loopback /
// private / link-local addresses (so the panel can't be used to reach the
// router's own Clash API, other LAN hosts, or cloud metadata). The check runs at
// DIAL time on the already-resolved IP, so it also covers redirects and
// DNS-rebinding. Redirects are capped. (allowInternalFetch disables the guard for
// tests that point at a loopback httptest server.)
// subscriptionUserAgent is the User-Agent a subscription is fetched with: the configured one, or
// "wayhop". Provider panels pick the format by it and some refuse a client they do not know
// (OpenClash and Passwall2 let the user set it too).
func subscriptionUserAgent(ua string) string {
	if ua = strings.TrimSpace(ua); ua != "" {
		return ua
	}
	return "wayhop"
}

// validSubscriptionUserAgent accepts what can go in a header unchanged: printable ASCII, no line
// breaks, at most 256 characters. Empty means the default.
func validSubscriptionUserAgent(ua string) bool {
	if len(ua) > 256 {
		return false
	}
	for i := 0; i < len(ua); i++ {
		if ua[i] < 0x20 || ua[i] > 0x7e {
			return false
		}
	}
	return true
}

// fetchIdleTimeout is how long a fetch leaves its connection open; a variable for the test.
var fetchIdleTimeout = 5 * time.Second

func (s *Server) subscriptionFetchClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	if !s.allowInternalFetch {
		dialer.Control = blockInternalDial
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		// A client is made for each fetch, so an idle connection is never used again: without a limit it
		// stayed open, with its two goroutines, until the server chose to close it.
		Transport:     &http.Transport{DialContext: dialer.DialContext, IdleConnTimeout: fetchIdleTimeout},
		CheckRedirect: subscriptionRedirect, // capped; no Referer, no HWID to another host
	}
}

// errInternalHost marks a target that an SSRF guard must refuse (resolves to an
// internal address). The TLS-probe guard (refuseInternalHost) returns it.
var errInternalHost = fmt.Errorf("refusing to reach an internal address")

// cgnatNet is the RFC 6598 carrier-grade NAT (shared address) range 100.64.0.0/10.
// net.IP.IsPrivate covers only RFC1918/ULA, so a host resolving into CGNAT would
// otherwise read as "external" and be dialed — letting a subscription URL / Reality
// probe reach a carrier-side or on-link CGNAT service. Parsed once at init.
var cgnatNet = mustCIDR("100.64.0.0/10")

// #11: IPv6 forms that EMBED an IPv4 address the To4()/IsPrivate family does NOT decode — NAT64
// (well-known prefix 64:ff9b::/96) and 6to4 (2002::/16). The SSRF guards must extract + re-check the
// embedded v4 so a hostname resolving to e.g. 64:ff9b::7f00:1 (127.0.0.1) can't reach an internal host.
var nat64Net = mustCIDR("64:ff9b::/96")
var sixToFourNet = mustCIDR("2002::/16")

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic("server: bad CIDR " + s + ": " + err.Error())
	}
	return n
}

// isInternalDialIP reports whether ip is one the SSRF guards must refuse: loopback,
// RFC1918/ULA private, RFC6598 CGNAT (100.64.0.0/10), link-local (unicast incl.
// 169.254.169.254 metadata, and multicast), or the unspecified address. Single source
// of truth shared by blockInternalDial (subscription-fetch dial guard) and
// refuseInternalHost (the Reality dest/SNI probe guard) so the two can never diverge.
func isInternalDialIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	// Normalize IPv4-mapped-IPv6 to 4 bytes so the CGNAT /10 Contains check matches
	// consistently with the IsPrivate family above (which already handles the mapped form).
	if v4 := ip.To4(); v4 != nil {
		return cgnatNet.Contains(v4)
	}
	// #11: NAT64 / 6to4 embed an IPv4 that To4() above does NOT extract — decode it and re-check, so a
	// host like 64:ff9b::7f00:1 (127.0.0.1) or 2002:7f00:1:: can't slip an internal target past the guard.
	if ip16 := ip.To16(); ip16 != nil {
		if nat64Net.Contains(ip16) {
			return isInternalDialIP(net.IPv4(ip16[12], ip16[13], ip16[14], ip16[15]))
		}
		if sixToFourNet.Contains(ip16) {
			return isInternalDialIP(net.IPv4(ip16[2], ip16[3], ip16[4], ip16[5]))
		}
	}
	return false
}

func init() { netdiag.OwnNetwork = ownNetwork }

// ownNetwork says whether a public ip is this router's or on a network it is attached to.
func ownNetwork(ip net.IP) bool {
	if _, own := localAddrs()[normalizeHost(ip.String())]; own {
		return true
	}
	return slices.ContainsFunc(localNets(), func(n *net.IPNet) bool { return n.Contains(ip) })
}

// blockInternalDial rejects a dial to a loopback/private/link-local/unspecified
// address, to one of the router's own addresses and to a neighbour on a network the
// router is attached to. address is host:port with host already resolved to an IP
// literal. Every refusal starts "refusing to fetch from internal address": the panel
// knows that text (app.js ERR_KINDS) and says it in the reader's language.
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("could not parse dial address %q", address)
	}
	if isInternalDialIP(ip) {
		return fmt.Errorf("refusing to fetch from internal address %s", ip)
	}
	// The router's own addresses. Its WAN address is public, so the predicate passes it, yet a
	// connection the router opens to itself never crosses its WAN firewall: a feed answering with a
	// redirect to http://<WAN address>:8088/ would reach this panel, LuCI or NDM. Read at dial time
	// like the IP itself, so an address that arrived with a new lease is covered.
	if _, own := localAddrs()[normalizeHost(ip.String())]; own {
		return fmt.Errorf("refusing to fetch from internal address %s: it is this router's own", ip)
	}
	// Its neighbours. A LAN that uses the provider's delegated IPv6 prefix (or public IPv4 space) has
	// devices on global addresses, which the predicate passes too; the router reaches them from
	// inside, past the WAN firewall that shields them from everyone else, so a feed that redirects to
	// one would make the router knock on a LAN device for it. A feed or subscription server is never
	// on a network the router is attached to.
	for _, n := range localNets() {
		if n.Contains(ip) {
			return fmt.Errorf("refusing to fetch from internal address %s: it is on %s, a network this router is attached to", ip, n)
		}
	}
	return nil
}

// handleBulkEndpoints upserts many endpoints at once (a subscription, several files), with a new group of
// them when one is asked for.
func (s *Server) handleBulkEndpoints(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Endpoints []model.Endpoint `json:"endpoints"`
		Group     *model.Group     `json:"group"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	// One snapshot for the merge AND the write (At its generation): an import that loses a race to
	// another save is merged again from what that save left, not written over it.
	for attempt := 0; ; attempt++ {
		p, gen := s.store.Snapshot()
		status, out := s.bulkImport(r.Context(), p, body.Endpoints, body.Group, gen)
		if status == http.StatusPreconditionFailed && attempt < 2 {
			continue
		}
		writeJSON(w, status, out)
		return
	}
}

// bulkImport merges incoming into the connections of p, read at generation gen, and saves the result (with
// group, when asked for, holding them) only while the profile is still at gen, returning the answer.
func (s *Server) bulkImport(ctx context.Context, p model.Profile, incoming []model.Endpoint, group *model.Group, gen uint64) (int, any) {
	fail := func(code int, msg string) (int, any) { return code, map[string]any{"error": msg} }
	existing := p.Endpoints
	if group != nil {
		group.Name = strings.TrimSpace(group.Name)
		if msg := importGroupProblem(p, *group); msg != "" {
			return fail(http.StatusBadRequest, msg) // before anything is saved
		}
	}
	// Skip content-duplicate imports: re-fetching a subscription (fresh IDs each time)
	// would otherwise pile up identical endpoints. An incoming endpoint whose ID already
	// exists is an in-place update, not a dupe, and is kept (see importer.DedupeNew).
	eps, ids, dupes := importer.DedupeIDs(existing, incoming)

	// An in-place update is the link's connection with what the user owns carried over
	// (importer.Reimport), so the user's edits survive it. One whose link-derived part is
	// exactly as stored is not written and is counted as unchanged; the answer says how many were
	// added, updated and unchanged instead of calling all of them "imported".
	byID := make(map[string]*model.Endpoint, len(existing))
	for i := range existing {
		byID[existing[i].ID] = &existing[i]
	}
	// A public-key pin kept from the stored connection is said once here: it came from Set up Server,
	// the form, or an imported sing-box config, no share link carries one, and a server whose key
	// changed is refused while it stays - which an operator re-importing to fix an exit needs to know.
	linkOf := make(map[string]model.Endpoint, len(incoming))
	for _, e := range incoming {
		linkOf[e.ID] = e
	}
	importNotes := make([]string, 0)
	added, updated, unchanged := 0, 0, 0
	kept := eps[:0]
	for _, e := range eps {
		have, ok := byID[e.ID]
		if ok && e.ID != "" && importer.KeptServerKeyPin(e, linkOf[e.ID]) {
			importNotes = append(importNotes, nameOrID(e.Name, e.ID)+" ("+string(e.Protocol)+"): kept: server public-key pin. Set up "+
				"Server, the connection form, or an imported sing-box config added it and no share link carries one; if the server's key changed, remove it in the connection's form.")
		}
		if ok && e.ID != "" {
			if cleared := importer.ClearedWireGuardKnobs(*have, e); len(cleared) > 0 {
				importNotes = append(importNotes, nameOrID(e.Name, e.ID)+" ("+string(e.Protocol)+"): cleared by the re-import: "+
					strings.Join(cleared, ", ")+". The incoming link omits them.")
			}
		}
		switch {
		case !ok || e.ID == "":
			added++
		case importer.SameEndpoint(*have, e):
			unchanged++
			continue
		default:
			updated++
		}
		kept = append(kept, e)
	}
	eps = kept

	// The single-endpoint gate is worth nothing if the bulk path walks around it, and bulk is the
	// path a subscription import takes — the largest source of protocols this host may not have.
	//
	// Refusing the whole batch over one unsupported entry would make importing a fifty-exit
	// subscription an all-or-nothing bet on the weakest member, so a permanently unsupported
	// endpoint is stored DISABLED instead and named in the response. That keeps the import while
	// holding the same line as the single gate: nothing the host cannot carry arrives enabled.
	// Changing what the caller sent is only acceptable BECAUSE it is reported; a silent flip would
	// be its own defect.
	//
	// Unknown is different and refuses the batch: the host has not finished answering, so disabling
	// would be a guess in one direction and enabling a guess in the other.
	gated, notes := make([]string, 0), importNotes
	hold := &model.Hold{} // what a connection stored off here goes on for later (switchOnHeld)
	if group != nil {
		hold.Group, hold.Type = group.Name, group.Type
	}
	groupWaits := false
	extended := generator.CoreIsExtended(s.coreVersion(s.config()))
	for i := range eps {
		// Held off in the preview for want of XHTTP, and the core has it now (it was installed, or
		// identified, since): it goes in on, through the same gate as any other.
		if eps[i].XHTTPHeld && !eps[i].Enabled && eps[i].UsesXHTTP() {
			eps[i].Enabled, eps[i].Held = extended, hold
		}
		if eps[i].Held != nil && !eps[i].Enabled && !eps[i].XHTTPHeld {
			eps[i].Enabled = true // held on the router it comes from, or here before
		}
		code, msg := s.gateEndpoint(ctx, eps[i])
		switch code {
		case 0:
			// nothing in the way
		case http.StatusServiceUnavailable:
			return fail(http.StatusServiceUnavailable, "this host has not finished reporting what it can run, "+
				"so this import would be a guess: "+msg)
		default:
			eps[i].Enabled, eps[i].Held = false, hold
			if generator.XHTTPNeedsExtended(&eps[i], s.coreVersion(s.config())) {
				eps[i].HoldXHTTP() // a refresh on sing-box-extended switches it on (model.Endpoint.XHTTPHeld)
			}
			gated = append(gated, nameOrID(eps[i].Name, eps[i].ID)+" ("+string(eps[i].Protocol)+"): "+msg)
		}
		// The same holds for an entry that cannot load at all (for example a sing-box openvpn-client
		// with no certificate). Stored enabled it fails model.Validate, and that blocks every Apply.
		if eps[i].Enabled {
			if p := importProblem(&eps[i]); p != "" {
				eps[i].Enabled = false
				gated = append(gated, nameOrID(eps[i].Name, eps[i].ID)+" ("+string(eps[i].Protocol)+"): "+p)
			} else if p := model.RealityKeyProblem(&eps[i]); p != "" {
				// Reality with no usable key would run as plain TLS against a Reality server.
				eps[i].Enabled = false
				gated = append(gated, nameOrID(eps[i].Name, eps[i].ID)+" ("+string(eps[i].Protocol)+"): "+p)
			}
		}
		// Said once, here, and not on every Apply: nothing about it can or need be changed.
		if generator.ECHConfigOnReality(&eps[i]) {
			notes = append(notes, nameOrID(eps[i].Name, eps[i].ID)+" ("+string(eps[i].Protocol)+"): "+echOnRealityNote)
		}
		eps[i].SettleHolds()
		groupWaits = groupWaits || group != nil && eps[i].Held != nil
	}
	// Persist the whole deduped set in ONE write. A per-endpoint UpsertEndpoint loop rewrites the
	// entire growing profile and fsyncs once per endpoint — O(N^2) bytes + a multi-minute wmu stall +
	// flash wear that an unauthenticated LAN client (or a large legit subscription) could trigger.
	// Endpoints with no ID are skipped and surfaced, mirroring the prior per-endpoint behavior.
	errs := []string{}
	var groups []model.Group
	groupID := ""
	if group != nil {
		if g, ok := importGroup(p, eps, ids, *group); ok {
			groups, groupID = []model.Group{g}, g.ID
		}
	}
	skipped, err := s.store.UpsertEndpointsIfGen(eps, gen, groups...)
	if err != nil {
		if isStale(err) {
			return http.StatusPreconditionFailed, staleBody("The connections")
		}
		// An import that replaces a connection a DNS server asks for its pushed resolvers, with one of
		// another protocol or engine, is refused as a whole: nothing was written.
		var stranded *store.StrandedResolverError
		if errors.As(err, &stranded) {
			return fail(http.StatusConflict, "nothing was imported: "+err.Error())
		}
		var refused *store.RefusedError
		if errors.As(err, &refused) {
			return fail(http.StatusBadRequest, "nothing was imported: "+err.Error())
		}
		return fail(http.StatusInternalServerError, "persist endpoints: "+err.Error())
	}
	for range skipped {
		errs = append(errs, "skipped an endpoint with no id")
	}
	// saved is every connection written (added + updated), as before; the three counts say which. ids is
	// where each entry sent is stored, and group the new group ("" when none of them is switched on;
	// group_waits then says that it is made once one of them goes on by itself).
	return http.StatusOK, map[string]any{"ids": ids, "group": groupID, "group_waits": groupWaits && groupID == "",
		"saved": len(eps) - len(skipped), "added": added - len(skipped),
		"updated": updated, "unchanged": unchanged, "duplicates": dupes,
		"errors": errs, "stored_disabled": gated, "notes": notes}
}

// echOnRealityNote is what an import says of a Reality link that also carries an ECH config (v2rayN
// writes ech= on those too). The connection form says it again under Reality.
const echOnRealityNote = "its link also carries an ECH config, which is not used: sing-box cannot combine ECH " +
	"with Reality, so it runs over Reality without it. The config is kept so that sharing gives the link back whole."

// routingMode resolves the effective routing mode from a config snapshot: "" derives
// from Gateway (back-compat — TUN when gateway is on, else mixed-proxy-only); an explicit
// value ("tun"/"hybrid"/"mixed") wins. One resolver shared by genOptionsWithPlan,
// handleApply, and SyncPlugins so the two planes never disagree on which mode is active.
func (s *Server) routingMode(c config.Config) string {
	mode := c.RoutingMode
	if mode == "" {
		if c.Gateway {
			mode = "tun"
		} else {
			mode = "mixed"
		}
	}
	return mode
}

// hostVerdictCache keeps the kernel-PBR and accelerator verdicts for as long as a capability
// observation stays trustworthy (capStaleAfter), and takes the fresh answer whenever the capability
// set is probed again - an explicit ?refresh=1 included. Detected once for the daemon's lifetime,
// the remedy the review prints for a refused fast or hybrid mode (`opkg install nftables`,
// `opkg install ipset iptables`) would not lift the refusal until a restart, while
// /api/native/capabilities, which probes fresh, already reports the mode usable; and a flow-offload
// module installed later would never be compiled for.
//
// A stale accelerator is probed again inside the request that asks (/api/health among them), and
// the probe is a full platform.DetectCapabilities: accelProbe makes the requests that find it stale
// together wait for one probe instead of each running its own.
type hostVerdictCache struct {
	mu      sync.Mutex
	pbrAt   time.Time
	pbr     bool
	accelAt time.Time
	accel   platform.Accel
	// accelProbe is closed when the accelerator probe in flight has noted its answer; nil when none is.
	accelProbe chan struct{}
	// detectAccel observes the accelerator; nil in production, where it is a full
	// platform.DetectCapabilities. Tests answer for it.
	detectAccel func() platform.Accel
}

// demoAccel is the demo's capable OpenWrt box, so the demo UI can exercise the offload knobs.
var demoAccel = platform.Accel{Kind: "nft-flowtable", HW: true}

// accelKind returns this host's forwarding-accelerator kind ("nft-flowtable" | "ppe" | ""). It gates
// WayHop's nft flow-offload so a flowtable is compiled ONLY on a host whose kernel supports it —
// never on Keenetic (firmware PPE, no nftables) or a kernel without CONFIG_NF_FLOW_TABLE, where the
// best-effort offload transaction would just be rejected.
func (s *Server) accelKind() string {
	return s.accel().Kind
}

// accelHW reports whether a HARDWARE fast path is present. Separate from accelKind because "auto"
// must distinguish a kernel that can only do software offload from one that can do both — resolving
// auto to "hw" on the former would compile a flowtable the kernel then rejects.
func (s *Server) accelHW() bool {
	return s.accel().HW
}

// accel is the accelerator the daemon decides with, kind and HW from one detection so the two can
// never be read from different ones: the last observation while it is fresh (see hostVerdictCache),
// else a new one - the probe already in flight, when another caller started it.
func (s *Server) accel() platform.Accel {
	if s.config().Demo {
		return demoAccel
	}
	v := &s.hostVerdicts
	v.mu.Lock()
	if !v.accelAt.IsZero() && time.Since(v.accelAt) < capStaleAfter {
		a := v.accel
		v.mu.Unlock()
		return a
	}
	if inFlight := v.accelProbe; inFlight != nil {
		v.mu.Unlock()
		<-inFlight
		v.mu.Lock()
		a := v.accel
		v.mu.Unlock()
		return a
	}
	done := make(chan struct{})
	v.accelProbe = done
	detect := v.detectAccel
	v.mu.Unlock()
	defer func() {
		v.mu.Lock()
		v.accelProbe = nil
		v.mu.Unlock()
		close(done)
	}()
	if detect == nil {
		detect = func() platform.Accel { return platform.DetectCapabilities().Accel }
	}
	return s.noteAccel(detect())
}

// noteAccel keeps an accelerator just observed by a full capability probe, so every reader decides
// with it, and returns the one to decide with (the demo's in demo mode).
func (s *Server) noteAccel(observed platform.Accel) platform.Accel {
	if s.config().Demo {
		return demoAccel
	}
	s.hostVerdicts.mu.Lock()
	s.hostVerdicts.accel, s.hostVerdicts.accelAt = observed, time.Now()
	s.hostVerdicts.mu.Unlock()
	return observed
}

// kernelPBRAvailable reports whether this host can run WayHop's nftables kernel-PBR plane. It CANNOT
// on Keenetic (KeeneticOS ships no nftables and the native routing backend is not yet wired into the
// apply path — see cmd/wayhop/main.go) or on any host without the `nft` binary. The answer is kept
// while it is fresh (see hostVerdictCache) and probed again after. When false, the daemon skips the
// nft plane entirely — Apply proceeds in monitor/sing-box mode, and the reconcile loop + PBR health
// probe are no-ops — instead of exec-failing `nft` on every apply and every 30s reconcile (the P0
// that made fast/hybrid unusable on Keenetic).
func (s *Server) kernelPBRAvailable() bool {
	s.hostVerdicts.mu.Lock()
	if !s.hostVerdicts.pbrAt.IsZero() && time.Since(s.hostVerdicts.pbrAt) < capStaleAfter {
		available := s.hostVerdicts.pbr
		s.hostVerdicts.mu.Unlock()
		return available
	}
	s.hostVerdicts.mu.Unlock()
	return s.refreshKernelPBR()
}

// refreshKernelPBR probes the kernel-PBR plane now and keeps the answer: what a capability probe
// asks, so the review's verdict and every later reader move with it.
func (s *Server) refreshKernelPBR() bool {
	available := s.detectKernelPBR()
	s.hostVerdicts.mu.Lock()
	s.hostVerdicts.pbr, s.hostVerdicts.pbrAt = available, time.Now()
	s.hostVerdicts.mu.Unlock()
	return available
}

func (s *Server) detectKernelPBR() bool {
	// A test/mock runner (not the real ExecRunner) records commands without touching the host, so
	// the gate — which exists only to avoid exec-failing `nft` on a live router — does not apply:
	// the plane logic must run so tests observe it. Only the real ExecRunner path is gated.
	if _, isExec := s.pbrRunner.(pbr.ExecRunner); !isExec {
		return true
	}
	switch {
	case s.config().Demo:
		return true // demo poses as a capable OpenWrt box (nft never actually runs)
	case platform.Detect() == platform.Keenetic:
		return keeneticKernelPBRPresent()
	default:
		_, err := exec.LookPath("nft")
		return err == nil
	}
}

// pbrCompileOptions builds the pbr.Options the kernel-PBR compiler is driven with for a
// config, so the read-only preview handler compiles the SAME plan the apply path does — in
// particular the flow-offload flowtable, which is baked into the plan at Compile time, so a
// bare Options{} would silently omit it from the preview (the preview would not match Apply).
// Offload applies to "fast" mode only (it accelerates the general kernel fast-path that
// exists only there; in hybrid, general traffic transits the capture-all TUN). The WAN+LAN
// host probe runs ONLY in the opt-in case: offload set, no explicit device list, not demo.
func (s *Server) pbrCompileOptions(c config.Config) pbr.Options {
	opts := pbr.Options{}
	// KeeneticOS carries domain matchers through dnsmasq rather than the kernel: the resolver adds
	// each answer's address to the zone's ipset at query time, and the existing MARK rule then
	// matches by address. That is how keen-pbr did it, and it is the only way a domain reaches a
	// kernel plane at all — nftables/iptables cannot match names. Collecting the domains here is what
	// turns them into ipset= directives instead of a warning-and-drop.
	//
	// It is deliberately not conditioned on routing mode: the collection is pure, and a zone with no
	// domains renders nothing.
	if platform.Detect() == platform.Keenetic {
		opts.CollectDomainZones = true
		// And an exit only the proxy core carries gets a TUN of the core's, which the same plane routes
		// into: there is no TUN over all traffic underneath (pbr/coretun.go).
		opts.CoreTuns = keeneticKernelPlaneCarriesLists(s.routingMode(c))
	}
	// A routing list in "fastest" mode gets its own mark and table, which the kernel elector re-points
	// (listfastest.go), on both kernel planes. A profile without such a list compiles to the same
	// marks and tables as before: list egresses are numbered after every other one.
	opts.ListEgresses = true
	// Marks and tables stay where the installed plane has them, on the nft plane: a list going into
	// fastest mode, or an outbound no list uses any more, does not renumber every later egress. KeeneticOS keeps its numbering by tag: its plane, its backstop and its hook's
	// stored program are all derived from it.
	if platform.Detect() != platform.Keenetic && s.detectedPlatform() != platform.Keenetic {
		opts.Slots = pbr.SlotsOf(s.installedKernelPlan(), opts)
	}
	if s.routingMode(c) != "fast" {
		return opts
	}
	// The fast DNS plane (fastdns.go): names through dnsmasq's nftset, core-only lists pinned.
	s.fastDNSCompileOptions(c, &opts)
	// "auto" is resolved against the capability probe FIRST, so everything downstream sees a concrete
	// mode. Resolution is a pure function of the probe, so preview, apply and reconcile cannot
	// disagree about what auto meant on this host.
	opts.Offload = c.Offload
	if opts.Offload == "auto" {
		opts.Offload, _ = platform.ResolveOffload("auto", platform.Capabilities{Accel: platform.Accel{
			Kind: s.accelKind(), HW: s.accelHW(),
		}})
	}
	// Compile a flow-offload flowtable ONLY where the kernel supports it. On Keenetic (PPE, no
	// nftables) or a kernel without CONFIG_NF_FLOW_TABLE, force it off so preview/apply/reconcile
	// agree and the best-effort offload transaction has nothing to reject. The UI gates the selector
	// on the same capability, so this only ever silently drops a stale/API-set value on a box that
	// can't honor it — safe, and better than a flowtable that can never load.
	if (opts.Offload == "sw" || opts.Offload == "hw") && s.accelKind() != "nft-flowtable" {
		opts.Offload = ""
	}
	devs := c.OffloadDevices
	if (opts.Offload == "sw" || opts.Offload == "hw") && len(devs) == 0 && !c.Demo {
		devs = probeOffloadDevices()
	}
	opts.OffloadDevices = devs
	return opts
}

// genOptionsWithPlan builds the generator options for the given profile AND returns the
// kernel-routing Plan it compiled (nil unless hybrid). handleApply and the boot sync use
// the SAME returned plan to install the kernel plane (applyPBR), so the TUN route_exclude
// set and the kernel routes are always ONE compile of ONE profile — they can never
// desync. The Plan is the single source of truth for the hybrid partition. NOT demo-gated
// (config generation is identical in demo); the demo guard lives only on the kernel side
// (applyPBR), so a demo daemon produces a byte-identical singbox.json without touching nft/ip.
func (s *Server) genOptionsWithPlan(p *model.Profile, c config.Config) (generator.Options, *pbr.Plan) {
	mode := s.routingMode(c)
	opts := generator.Options{
		MixedPort:   c.Ports.Mixed,
		DNSPort:     c.Ports.DNS,
		ProbePort:   c.Ports.Probe(),
		ClashAddr:   managedClashAddress(c),
		ClashSecret: c.Clash.Secret,
		CacheFile:   filepath.Join(filepath.Dir(c.SingBox.Config), "cache.db"),
		NamesFile:   tunnelNamesFile(c),
		// Default download outbound for remote rule-sets ("" = direct). On a censored WAN direct
		// downloads fail/return block pages, and one failing rule-set aborts the whole core.
		RuleSetDetour: c.RuleSetDetour,
		BlockQUIC:     c.BlockQUIC,
		// The TUN capture-all inbound is driven by the RESOLVED routing mode, not c.Gateway:
		// "tun"/"hybrid" need the TUN, "mixed"/"fast" do not. c.Gateway is only a mode INPUT
		// (routingMode derives "" from it), so keying TunEnabled off it directly meant an
		// explicit routing_mode="tun" with gateway=false emitted NO tun inbound (all LAN
		// traffic egressed clear), and routing_mode="mixed" with gateway=true wrongly emitted
		// one. fast/hybrid re-set this below from the same resolved mode.
		TunEnabled: mode == "tun" || mode == "hybrid",
		TunMTU:     c.GatewayMTU,
		TunAddr:    c.GatewayAddr,
		// The schema follows the core that will read it: 1.15 refuses to start on two fields the
		// 1.12 schema needs (see generator/coreversion.go). "" (unknown) keeps the 1.12 schema.
		CoreVersion:  s.coreVersion(c),
		CoreOverride: c.CoreOverride,
	}
	// A list sent to a KeeneticOS access policy is generated and kernel-routed by the policy's mark,
	// which only the router knows; read only when such a list exists. A policy it does not have stays
	// unknown here, and Generate names it.
	opts.NDMPolicies = s.reviewNDMPolicies(context.Background(), c, p).marks
	opts.ListNames = s.listNames(c, p)
	if (mode != "hybrid" && mode != "fast") || p == nil {
		return opts, nil
	}
	// Flow-offload (fast mode only) is baked into the plan at Compile; see pbrCompileOptions.
	compileOpts := s.pbrCompileOptions(c)
	compileOpts.NDMPolicies = opts.NDMPolicies
	compileOpts.Devices = s.openwrtWireGuardDevices(c, p)
	plan, _, err := pbr.Compile(p, compileOpts)
	if err != nil {
		// Fail-safe: never emit a half-hybrid config that excludes CIDRs nothing routes.
		// Fall back to the non-hybrid (TUN) shape and return no plan — both planes agree
		// (nothing excluded, nothing kernel-routed).
		log.Printf("genOptions: pbr.Compile failed, falling back to non-hybrid: %v", err)
		// Fail SAFE, not open: capture everything through the TUN so nothing leaks while the
		// kernel plane is absent. Only hybrid/fast reach here (past the early return);
		// keying this off c.Gateway could yield TunEnabled=false and silently egress the
		// censored traffic clear on a compile error.
		opts.TunEnabled = true
		return opts, nil
	}
	opts.Hybrid = true
	opts.KernelLists = kernelLists(p, plan)
	if mode == "fast" {
		// "fast": no capture-all TUN. General LAN traffic stays on the kernel fast-path
		// (no userspace-TUN tax → near-line-rate); ONLY the pbr kernel plane (IP/CIDR
		// carve-outs like TG-calls/VoWiFi) steers LAN traffic via fwmark. Domain carve-outs
		// are inactive for LAN here (no TUN to sniff them) — they'd only affect the local
		// mixed-proxy inbound. No route_exclude needed (there is no TUN to exclude from);
		// the plan is still returned so handleApply installs the kernel routes.
		// With the TUN back (core-only lists), the core keeps every list as hybrid emits it: a flow that
		// reaches it anyway (an unpinned source, an address a core list shares with a tunnel list) is
		// still routed by name. Without a TUN the kernel lists leave it.
		opts.FastDNS = plan.FastDNS && !plan.CorePin
		if !plan.CorePin {
			opts.TunEnabled = false
			return opts, plan
		}
		// Phase 2: lists only the core carries keep the hybrid TUN; pbr's wr_corepin pins every
		// other LAN flow past its redirect. Excluded as in hybrid below.
	}
	opts.TunEnabled = true // hybrid always keeps the TUN, regardless of c.Gateway
	// Exclude the CIDRs the kernel plane routes — every zone EXCEPT blackhole — plus
	// the anti-loop bypass (peer server IPs). Block stays in the sing-box reject plane
	// in hybrid (the generator keeps block rules as reject actions), so its CIDRs must
	// NOT be excluded from the TUN: excluding them would let the now-dead reject be
	// bypassed and blocked traffic fall through to WAN. The kernel still models the
	// blackhole zone (for a future kernel-level drop) but it isn't part of the TUN
	// exclude contract here.
	blackhole := map[string]bool{}
	for _, e := range plan.Egresses {
		if e.Kind == pbr.EgressBlackhole {
			blackhole[e.Tag] = true
		}
	}
	for _, z := range plan.Zones {
		if blackhole[z.EgressTag] {
			continue
		}
		// Source-scoped zones (§6.4): the kernel marks this dest ONLY for the matching source.
		// Other sources' traffic to the same dest must still reach it via the TUN default, so its
		// dest CIDR must NOT be excluded from the TUN — excluding it would leave a non-matching
		// client with neither a kernel mark nor a TUN route, falling through to WAN (a leak).
		if z.SrcScoped {
			continue
		}
		opts.KernelExcludeV4 = append(opts.KernelExcludeV4, z.V4...)
		opts.KernelExcludeV6 = append(opts.KernelExcludeV6, z.V6...)
	}
	opts.KernelExcludeV4 = append(opts.KernelExcludeV4, plan.BypassV4...)
	opts.KernelExcludeV6 = append(opts.KernelExcludeV6, plan.BypassV6...)
	return opts, plan
}

// genOptions builds the generator options for the current config, discarding the plan.
// handleGenerate/SyncPlugins/preview use this; handleApply uses genOptionsWithPlan so it
// can drive the kernel plane from the same compile.
func (s *Server) genOptions(p *model.Profile) generator.Options {
	opts, _ := s.genOptionsWithPlan(p, s.config())
	return opts
}

// datapathNativeOnly is the authoritative "skip sing-box" verdict for an apply/sync. It
// resolves the SAME routing mode (s.routingMode) that genOptionsWithPlan uses to drive the
// pbr compile, then delegates the (conservative) decision to the pure shared predicate
// generator.DatapathNativeOnly. Computing it from the identical (config, profile) the kernel
// plane is built from keeps a single source of truth — the verdict can never disagree with
// which mode/plan handleApply + SyncPlugins actually install.
//
// Fail-safe by construction (see docs/NATIVE_P4_DESIGN.md §h) in the development repository:
// DatapathNativeOnly returns true ONLY when the kernel plane provably carries everything (fast
// mode, every endpoint kernel-native, default egress direct/WAN, nothing surviving into sing-box) —
// on ANY doubt it returns false and sing-box is KEPT. Skipping the core is the only change that can
// black-hole traffic; this predicate is the gate that makes the skip safe.
func (s *Server) datapathNativeOnly(c config.Config, p *model.Profile) bool {
	return generator.DatapathNativeOnly(p, s.routingMode(c))
}

// nativeOnlyCached is datapathNativeOnly for the read-only hot path (the ~5s /api/health
// poll). The verdict is a pure function of (profile, routing mode), so it's memoized on
// (store gen, mode): a hit returns instantly, skipping both the full Profile() clone and
// the profile walk. gen is read BEFORE the profile snapshot on a miss, so a mutation racing
// between the two only ever forces one extra recompute — never serves a stale verdict.
func (s *Server) nativeOnlyCached() bool {
	if s.store == nil {
		return false
	}
	// A plan applied without a core runs none, whatever the saved profile has staged since (an
	// endpoint added but not applied): health must not call that router's core down.
	if s.coreFreeDatapath() {
		return true
	}
	gen := s.store.Gen()
	mode := s.routingMode(s.config())
	if zone := s.config().NativeFirewallZone; zone != "" {
		mode += " " + zone // it decides who runs a WireGuard connection (openwrtWireGuardDevices)
	}
	s.nativeOnlyMu.Lock()
	if s.nativeOnlyOK && s.nativeOnlyGen == gen && s.nativeOnlyMode == mode {
		v := s.nativeOnlyVal
		s.nativeOnlyMu.Unlock()
		return v
	}
	s.nativeOnlyMu.Unlock()

	p := s.store.Profile()
	// Ask the question the Apply review asks, not a differently-shaped one. datapathRequiresCore is
	// per-platform (on Keenetic it is keenetic.PlanRequiresCore); generator.DatapathNativeOnly is the
	// generic predicate, and it hard-requires routing mode "fast" in a sense KeeneticOS never
	// satisfies — so this answered false on a router whose datapath is entirely native, and the
	// dashboard called a working, routing router OFFLINE with "proxy core not running".
	v := !s.datapathRequiresCore(s.config(), p)

	s.nativeOnlyMu.Lock()
	s.nativeOnlyGen, s.nativeOnlyMode, s.nativeOnlyVal, s.nativeOnlyOK = gen, mode, v, true
	s.nativeOnlyMu.Unlock()
	return v
}

// failedPluginSummary lists the tracked plugins that are NOT running, with the reason the manager
// recorded. It is the counterpart to pluginSummary, which reports the set the generator WANTED —
// a desired-state list that reads identically whether every engine came up or none did.
func failedPluginSummary(st []plugin.Status) []map[string]any {
	out := make([]map[string]any, 0, len(st))
	for _, p := range st {
		if p.Running {
			continue
		}
		row := map[string]any{"id": p.ID, "engine": p.Engine, "needs_binary": p.NeedsBinary}
		if p.Reason != "" {
			row["reason"] = p.Reason
		}
		out = append(out, row)
	}
	return out
}

func pluginSummary(ps []generator.Plugin) []map[string]any {
	out := make([]map[string]any, 0, len(ps))
	for _, p := range ps {
		out = append(out, map[string]any{
			"id":         p.Endpoint.ID,
			"protocol":   p.Endpoint.Protocol,
			"engine":     p.Endpoint.Engine,
			"socks_port": p.SOCKSPort,
		})
	}
	return out
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

// handleRoutingReorder rewrites the routing-list order.
//
// Order is behaviour: the generator emits one route rule per list in slice order and sing-box takes
// the first match, so moving a list changes which one wins. The store refuses a body that does not
// name every list exactly once, because a reorder that silently drops a rule is worse than one that
// fails loudly.
func (s *Server) handleRoutingReorder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid reorder JSON")
		return
	}
	if err := s.store.ReorderRoutingLists(body.IDs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	p := s.store.Profile()
	out := make([]string, 0, len(p.RoutingLists))
	for i := range p.RoutingLists {
		out = append(out, p.RoutingLists[i].ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ids": out})
}

// minGroupProbeInterval is the shortest probe interval a group may ask for, in seconds.
const minGroupProbeInterval = 5

// maxGroupProbeInterval is the longest, in seconds: a group probing less often than hourly does
// not notice a dead member for hours.
const maxGroupProbeInterval = 3600
