package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/serverstore"
	"wayhop/internal/version"
)

// backupSchemaVersion is the on-disk schema version of a full-setup backup
// bundle. A future incompatible change bumps this; handleBackupRestore refuses a
// bundle whose wayhop_backup is not exactly this value.
const backupSchemaVersion = 1

// backupBundle is the single-file, portable snapshot of the user's whole setup:
// the routing profile (endpoints/groups/rules/lists — which carries connection
// SECRETS, intended for a PERSONAL backup), the saved-server registry, the
// two non-access-critical config knobs that shape routing (routing_mode +
// gateway), and the subscription HWIDs. It deliberately omits the access-critical config (listen/ports/host
// allow-list/clash secret) so a restore can NEVER move the
// panel's address or lock the operator out (see handleBackupRestore).
type backupBundle struct {
	Schema      int                  `json:"wayhop_backup"`          // schema marker; must equal backupSchemaVersion
	Version     string               `json:"version"`                // build version that produced the file (informational)
	Profile     model.Profile        `json:"profile"`                // endpoints/groups/rules/lists (carries secrets)
	Servers     []serverstore.Server `json:"servers,omitempty"`      // saved-server registry (no SSH creds — see serverstore)
	RoutingMode string               `json:"routing_mode,omitempty"` // config.RoutingMode
	Gateway     bool                 `json:"gateway"`                // config.Gateway
	// SubscriptionHWID is config.Subscription.HWID: the ID a device-limited provider knows this router
	// by. The URL can be had from the provider again; this cannot, and a router back from a reflash
	// with a new one takes another device slot. A secret like the rest of this personal file.
	SubscriptionHWID string `json:"subscription_hwid,omitempty"`
	// SubscriptionGeneratedHWID is config.Subscription.GeneratedHWID, carried for the same reason:
	// "Generate" on the restored router must present the device the provider already counts.
	SubscriptionGeneratedHWID string `json:"subscription_generated_hwid,omitempty"`
	// MoreSubscriptionHWIDs are the subscriptions after the first that send an HWID of their own: an
	// ID the operator typed, which a provider counts as a device and nothing on a reflashed router can
	// bring back. The generated ID is the router's, one for all, and travels above. Their links do not
	// travel (by design, like the first's): a restore that finds no subscription with the ID makes a
	// placeholder with the name and the HWID, which the import dialog offers as the target of a link.
	MoreSubscriptionHWIDs []backupSubHWID `json:"more_subscription_hwids,omitempty"`
	backupSwitches
	// PanelTLS is the panel's HTTPS: the setting and the certificate with its private key, not the DNS
	// token (panelbackup.go). A restore offers it; the operator decides.
	PanelTLS *backupPanelTLS `json:"panel_tls,omitempty"`
}

// backupSwitches are the two switches that stand on the DNS and Routing pages, beside what the profile
// holds, and are kept in the config: a restored router had its resolvers back but no longer looked for
// the fastest one, and counted sites that do not open directly after the operator had turned that off.
// nil (an older file) leaves the router's own.
type backupSwitches struct {
	DNSAutoFastest *bool `json:"dns_auto_fastest,omitempty"`
	RouteHintsOff  *bool `json:"route_hints_off,omitempty"`
}

// switchesOf reads them from a config; one never touched there is nil.
func switchesOf(c config.Config) (out backupSwitches) {
	if c.DNSAutoFastest != nil {
		v := c.DNSAutoFastest.Enabled
		out.DNSAutoFastest = &v
	}
	if c.RouteHints != nil {
		v := c.RouteHints.Off
		out.RouteHintsOff = &v
	}
	return out
}

// restoreSwitches sets them on the live config, under cfgMu. New structs: config() copies share the old
// ones. What the router noted beside them (the last switch, the hints set aside) stays its own.
func restoreSwitches(c *config.Config, in backupSwitches) {
	if in.DNSAutoFastest != nil {
		next := config.DNSAutoFastest{}
		if c.DNSAutoFastest != nil {
			next = *c.DNSAutoFastest
		}
		next.Enabled = *in.DNSAutoFastest
		c.DNSAutoFastest = &next
	}
	if in.RouteHintsOff != nil {
		next := config.RouteHints{}
		if c.RouteHints != nil {
			next = *c.RouteHints
		}
		next.Off = *in.RouteHintsOff
		c.RouteHints = &next
	}
}

// backupSubHWID is one subscription's HWID in a backup.
type backupSubHWID struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	HWID string `json:"hwid"`
}

// moreSubHWIDs lists the subscriptions after the first that have an HWID.
func moreSubHWIDs(c config.Config) []backupSubHWID {
	var out []backupSubHWID
	for _, sub := range c.MoreSubscriptions {
		if sub.HWID != "" && sub.ID != "" {
			out = append(out, backupSubHWID{ID: sub.ID, Name: sub.Name, HWID: sub.HWID})
		}
	}
	return out
}

// checkBackupSubHWIDs refuses, before anything is restored, an entry a restore could not keep.
func checkBackupSubHWIDs(in []backupSubHWID) error {
	if len(in) > config.MaxSubscriptions {
		return fmt.Errorf("more_subscription_hwids has %d entries; a router keeps at most %d subscriptions", len(in), config.MaxSubscriptions)
	}
	for _, e := range in {
		if !validSubID(e.ID) {
			return fmt.Errorf("more_subscription_hwids: %q is not a subscription id", e.ID)
		}
		if _, err := restoredHWID(e.HWID, ""); err != nil {
			return fmt.Errorf("more_subscription_hwids %s: %w", e.ID, err)
		}
	}
	return nil
}

// validSubID is an ID newSubID could have made: "sub-" and six hex digits.
func validSubID(id string) bool {
	if len(id) != 10 || id[:4] != "sub-" {
		return false
	}
	for _, c := range id[4:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// restoreMoreSubHWIDs puts each backed-up HWID back on the subscription with its ID, or on a
// placeholder for it while the router has room. Called under cfgMu on the live config.
func restoreMoreSubHWIDs(c *config.Config, in []backupSubHWID) {
	for _, e := range in {
		if sub := c.SubByID(e.ID); sub != nil {
			// The first subscription can carry a later one's ID: deleting the first moves the next one
			// into its place, ID and all. Its HWID is the bundle's first one, restored above; a second
			// subscription with the same ID could never be told apart from it.
			if sub != &c.Subscription {
				if h, err := restoredHWID(e.HWID, sub.HWID); err == nil {
					sub.HWID = h
				}
			}
			continue
		}
		if e.HWID == "" || e.HWID == config.RedactedMark || 1+len(c.MoreSubscriptions) >= config.MaxSubscriptions {
			continue
		}
		c.MoreSubscriptions = append(c.MoreSubscriptions, config.Subscription{ID: e.ID, Name: cleanSubName(e.Name), HWID: e.HWID})
	}
}

// handleBackupExport (GET /api/backup) streams the whole-setup backup as a
// downloadable JSON attachment. It is served behind the same access gate as the
// rest of /api (the panel middleware chain). The bundle carries connection
// secrets by design — it is a PERSONAL backup, not a shareable one.
// buildBackupBundle assembles the current whole-setup snapshot. Shared by the HTTP export
// and the scheduled auto-backup loop so both produce an identical, restore-compatible bundle.
func (s *Server) buildBackupBundle() backupBundle {
	cfg := s.config()
	return backupBundle{
		Schema:      backupSchemaVersion,
		Version:     version.Version,
		Profile:     s.store.Profile(),
		Servers:     s.servers.List(),
		RoutingMode: cfg.RoutingMode,
		Gateway:     cfg.Gateway,

		SubscriptionHWID:          cfg.Subscription.HWID,
		SubscriptionGeneratedHWID: cfg.Subscription.GeneratedHWID,
		MoreSubscriptionHWIDs:     moreSubHWIDs(cfg),
		backupSwitches:            switchesOf(cfg),
		PanelTLS:                  s.backupPanel(cfg),
	}
}

func (s *Server) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	data, err := json.MarshalIndent(s.buildBackupBundle(), "", "  ")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "marshal failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="wayhop-backup.json"`)
	// The bundle carries every endpoint's credentials (keys/passwords/UUIDs); keep it out of any
	// browser/proxy cache, matching the QR and subscription handlers.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// handleBackupRestore (POST /api/backup/restore) restores a whole-setup backup.
// It is SAFE BY DESIGN: it validates the profile BEFORE touching anything, never
// auto-applies (the user reviews and presses Apply, which goes through the
// existing fail-safe path), and NEVER writes the access-critical config — so a
// restore cannot change the panel's bind/port/allow-list and
// lock the operator out (mirrors the handleConfigReset carve-out).
func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		backupBundle
		Profile restoredProfile `json:"profile"` // over the bundle's own: it says whether the file has one
	}
	if err := decodeJSONBody(r.Body, &body); err != nil {
		if writeBodyTooLarge(w, err, "the backup") {
			return
		}
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	bundle := body.backupBundle
	if bundle.Schema == 0 { // some other JSON file
		writeErr(w, http.StatusBadRequest, "this is not a WayHop backup: nothing was changed")
		return
	}
	if bundle.Schema != backupSchemaVersion {
		writeErr(w, http.StatusBadRequest,
			fmt.Sprintf("this backup is of another version (wayhop_backup=%d, want %d)", bundle.Schema, backupSchemaVersion))
		return
	}
	if !body.Profile.found {
		// An empty profile is a valid one, so a file cut short or edited by hand erased every
		// connection, group and list, and the answer was "restored".
		writeErr(w, http.StatusBadRequest, "there is no profile in this backup: nothing was changed")
		return
	}
	bundle.Profile = body.Profile.Profile
	// Validate the profile BEFORE mutating any state so a bad bundle changes
	// NOTHING. store.Replace validates again (defense in depth), but validating
	// here lets us fail closed with a clear 400 before we touch the server store
	// or the config.
	if err := bundle.Profile.ValidateStored(); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid profile in backup: "+err.Error())
		return
	}
	// Validate the config knobs the bundle carries BEFORE any commit too, so an out-of-range
	// routing_mode fails the restore closed (nothing changed) instead of AFTER the profile and
	// server registry were already overwritten — that's the "a bad bundle changes NOTHING" contract.
	if err := s.validateRestoreConfig(bundle.RoutingMode, bundle.Gateway); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid config in backup: "+err.Error())
		return
	}
	if _, _, err := restoredHWIDs(bundle.SubscriptionHWID, bundle.SubscriptionGeneratedHWID, config.Subscription{}); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid config in backup: "+err.Error())
		return
	}
	if err := checkBackupSubHWIDs(bundle.MoreSubscriptionHWIDs); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid config in backup: "+err.Error())
		return
	}
	// What the profile was, to put back if a later step fails: the restore is all of it or none.
	// The registry of saved servers is additive and stays as far as it got.
	before := s.store.Profile()
	var keptUndo map[string]routingUndoEntry
	undo := func(step string, err error) {
		note := "the profile was put back as it was"
		// PutBack, not Replace: Replace validates, and a profile with an unfinished draft in it
		// (accepted write by write) would be refused here, leaving the bundle's in its place.
		if rerr := s.store.PutBack(before); rerr != nil {
			note = "and the profile could not be put back: " + rerr.Error()
		} else {
			s.routingUndo.unstash(keptUndo) // the old profile is back, and so are its undos
		}
		writeErr(w, http.StatusInternalServerError, step+" failed: "+err.Error()+"; "+note)
	}
	// Replace the whole profile (validates + persists atomically).
	if err := s.store.Restore(bundle.Profile); err != nil {
		writeErr(w, http.StatusInternalServerError, "restore profile failed: "+err.Error())
		return
	}
	// A list deleted a moment before belonged to the profile just replaced: its Undo would put it
	// into the restored one. Taken away at once, so no Undo lands between the steps below, and
	// handed back if a later step fails and the old profile returns.
	keptUndo = s.routingUndo.stash()
	// Restore the saved-server registry, additively: existing servers not in the bundle are left
	// untouched, and same-ID records are overwritten. A record the form would refuse is left out and
	// counted in the answer: the connections matter more than one address in a convenience list.
	servers, skipped := make([]serverstore.Server, 0, len(bundle.Servers)), 0
	for _, sv := range bundle.Servers {
		why := "it has no id"
		if sv.ID != "" {
			why = savedServerProblem(&sv)
		}
		if why != "" {
			skipped++
			log.Printf("backup restore: saved server %.60q left out: %s", sv.Name, why)
			continue
		}
		servers = append(servers, sv)
	}
	if err := s.servers.UpsertAll(servers); err != nil {
		undo("restore the saved servers", err)
		return
	}
	// Config: restore ONLY the two routing-shaping knobs, under cfgMu like every
	// other config writer. The access-critical fields (Listen / Ports.UI /
	// AllowedHosts / Clash secret) are deliberately left as
	// they are — preserving them is what keeps the panel reachable after a
	// restore. Validate the resulting config before Save so an unknown
	// routing_mode in the bundle can't persist an unstartable config.
	// A backup is most often carried BETWEEN routers, which is exactly where a mode this host cannot
	// run arrives: hybrid from a box with a kernel plane, restored onto one without. Refusing the whole
	// restore over it would take the operator's exits away with it, and adopting it would leave the
	// panel showing a datapath that will never be realised — so the mode stays where it is and the
	// answer says which one was declined and why. Nothing silent either way.
	mode, gateway := bundle.RoutingMode, bundle.Gateway
	cur := s.config()
	modeNote := ""
	cand := cur
	cand.RoutingMode = bundle.RoutingMode
	cand.Gateway = bundle.Gateway
	declined := ""
	if _, why := s.gateRoutingMode(r.Context(), cur, cand); why != "" {
		// The gateway switch stays with the mode: with no mode chosen (here or in the backup) the
		// switch IS the mode, and the backup's switch alone took a mixed router into the tun mode
		// this gate had just declined, under a note saying it stays in mixed.
		mode, gateway = cur.RoutingMode, cur.Gateway
		declined = s.routingMode(cand)
		// A whole sentence, because the panel shows it as it is beside the restore's own message:
		// that one says the routing mode was restored, so this one has to say it was not.
		modeNote = fmt.Sprintf("The backup's routing mode (%s) was not restored; this router stays in %s mode: %s",
			s.routingMode(cand), s.routingMode(cur), why)
	}
	if err := s.restoreConfig(mode, gateway, bundle.SubscriptionHWID, bundle.SubscriptionGeneratedHWID, bundle.MoreSubscriptionHWIDs, bundle.backupSwitches); err != nil {
		undo("restore config", err)
		return
	}
	// The lists' cached contents came with the profile, and only the profile is on flash yet: the
	// caches are written behind, by the next Apply, a clean shutdown or the daily flush. A router
	// that lost power before that came back with the restored lists empty, which blocks Apply until
	// they are downloaded again. A restore is one deliberate act, so it is one write more.
	if err := s.store.FlushListCaches(); err != nil {
		log.Printf("backup restore: the restored lists' contents could not be written yet: %v", err)
	}
	out := map[string]any{
		"restored":     true,
		"endpoints":    len(bundle.Profile.Endpoints),
		"groups":       len(bundle.Profile.Groups),
		"servers":      len(servers),
		"routing_mode": s.routingMode(s.config()),
		"note":         "review and Apply to activate",
	}
	if bad := unmatchableEntries(bundle.Profile); len(bad) > 0 {
		out["unmatchable_entries"] = bad
	}
	if skipped > 0 {
		out["servers_skipped"] = skipped
	}
	if modeNote != "" {
		out["routing_mode_declined"] = declined
		out["routing_mode_note"] = modeNote
	}
	// The panel's HTTPS is offered, not restored: the page asks the operator (panelbackup.go).
	offer, leftOut := s.offerPanelTLS(bundle.PanelTLS, time.Now())
	if offer != nil {
		out["panel_tls_available"] = offer
	}
	if leftOut != nil {
		// Said, not silent: a certificate that ran out since the backup was made looked restored.
		out["panel_tls_left_out"] = leftOut
	}
	writeJSON(w, http.StatusOK, out)
}

// validateRestoreConfig checks that the routing knobs a backup carries would produce a valid
// config WITHOUT committing, so handleBackupRestore can fail closed before it overwrites the
// profile / server registry. restoreConfig re-validates under the same lock when it commits.
func (s *Server) validateRestoreConfig(routingMode string, gateway bool) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	candidate := *s.cfg
	candidate.RoutingMode = routingMode
	candidate.Gateway = gateway
	return candidate.Validate()
}

// restoreConfig sets only RoutingMode + Gateway, and the subscription HWIDs the
// bundle has ("" keeps the current one), on the live config and saves it,
// under cfgMu (the single authority for s.cfg writes — see (*Server).config()).
// It validates the candidate config before persisting and leaves the live config
// untouched if validation fails, so a bundle carrying an unknown routing_mode
// can never brick startup. Save() can still fail (full overlay / EROFS / IO)
// AFTER the in-memory mutation, so — like persistConfig — we snapshot the
// knobs and roll them back on a failed Save, keeping the live config consistent
// with the (atomically-untouched) disk file rather than diverging until reboot.
func (s *Server) restoreConfig(routingMode string, gateway bool, hwid, generatedHWID string, more []backupSubHWID, sw backupSwitches) error {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	candidate := *s.cfg
	candidate.RoutingMode = routingMode
	candidate.Gateway = gateway
	if err := candidate.Validate(); err != nil {
		return err
	}
	keep, keepGen, err := restoredHWIDs(hwid, generatedHWID, s.cfg.Subscription)
	if err != nil {
		return err
	}
	oldMode, oldGateway, oldSub := s.cfg.RoutingMode, s.cfg.Gateway, s.cfg.Subscription
	oldMore := append([]config.Subscription(nil), s.cfg.MoreSubscriptions...)
	oldAuto, oldHints := s.cfg.DNSAutoFastest, s.cfg.RouteHints
	s.cfg.RoutingMode = routingMode
	s.cfg.Gateway = gateway
	s.cfg.Subscription.HWID, s.cfg.Subscription.GeneratedHWID = keep, keepGen
	// A new slice: config() copies share the old one.
	s.cfg.MoreSubscriptions = append([]config.Subscription(nil), s.cfg.MoreSubscriptions...)
	restoreMoreSubHWIDs(s.cfg, more)
	restoreSwitches(s.cfg, sw)
	if err := s.cfg.Save(); err != nil {
		s.cfg.RoutingMode, s.cfg.Gateway, s.cfg.Subscription = oldMode, oldGateway, oldSub // roll back: keep memory == disk
		s.cfg.MoreSubscriptions = oldMore
		s.cfg.DNSAutoFastest, s.cfg.RouteHints = oldAuto, oldHints
		return err
	}
	return nil
}
