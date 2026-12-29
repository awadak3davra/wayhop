// Package changeset builds a CANONICAL, structured description of what an Apply would change on the
// router: the difference between a baseline revision and the desired state, expressed as semantic
// per-field entries ("DNS upstream: 1.1.1.1 → https://dns.example/dns-query") rather than a raw JSON
// or rendered-HTML diff.
//
// It exists so the user can answer, BEFORE anything touches the live router: what changed, what it
// was, what it becomes, which subsystem it hits, whether Apply/restart/reboot is needed, whether
// connectivity may drop, and whether it can be undone. Secrets are never carried: a changed key,
// password or token is reported only as "Not set → Set" / "Changed" / "Removed".
//
// Pure (no I/O, no clock) so it is exhaustively unit-testable and safe to call on every UI poll.
package changeset

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"wayhop/internal/config"
	"wayhop/internal/generator"
	"wayhop/internal/model"
)

// Action is what happened to an object or field.
type Action string

const (
	ActionAdded     Action = "added"
	ActionModified  Action = "modified"
	ActionRemoved   Action = "removed"
	ActionReordered Action = "reordered"
	// ActionExternal marks a change made OUTSIDE WayHop (router drift) — it is reported, never
	// silently overwritten.
	ActionExternal Action = "externally_changed"
)

// Subsystem groups changes the way the review UI presents them.
type Subsystem string

const (
	SubConnections Subsystem = "connections"
	SubNativeVPN   Subsystem = "native_vpn"
	SubRouting     Subsystem = "routing"
	SubDeviceRules Subsystem = "device_rules"
	SubGroups      Subsystem = "groups"
	SubDNS         Subsystem = "dns"
	SubFirewallPBR Subsystem = "firewall_pbr"
	SubOffload     Subsystem = "offload"
	SubGeneral     Subsystem = "general"
	SubExternal    Subsystem = "external"
	// SubEngine holds the one row a new WayHop binary adds when it generates another configuration for
	// the same saved state (server/engineupdate.go).
	SubEngine Subsystem = "engine"
)

// Redaction placeholders. A secret's VALUE never appears in a change entry — only its transition.
const (
	SecretSet     = "Set"
	SecretNotSet  = "Not set"
	SecretChanged = "Changed"
	SecretRemoved = "Removed"
)

// Change is one reviewable difference. Every field the review UI needs is explicit so the panel can
// render, group, warn and undo without re-deriving anything.
type Change struct {
	ID         string    `json:"id"`          // stable object id (survives renames)
	ObjectType string    `json:"object_type"` // endpoint | group | routing_list | rule | device_group | dns | setting
	ObjectName string    `json:"object_name"`
	Action     Action    `json:"action"`
	Field      string    `json:"field,omitempty"` // human field label; empty for whole-object add/remove
	Before     string    `json:"before,omitempty"`
	After      string    `json:"after,omitempty"`
	Source     string    `json:"source,omitempty"` // user | external | subscription
	Subsystem  Subsystem `json:"subsystem"`

	Impact                 string   `json:"impact,omitempty"` // expected runtime effect, in plain words
	RequiresApply          bool     `json:"requires_apply"`
	RequiresServiceRestart bool     `json:"requires_service_restart"`
	RequiresReboot         bool     `json:"requires_reboot"`
	MayInterrupt           bool     `json:"may_interrupt"`      // connectivity may drop while applying
	Rollbackable           bool     `json:"rollbackable"`       // covered by the fail-safe window
	Secret                 bool     `json:"secret,omitempty"`   // value redacted (never rendered)
	Warnings               []string `json:"warnings,omitempty"` // validation problems / conflicts
	// Restarts names what an Apply of this row restarts, so the review can say it once at the top
	// instead of a tag per row: "core" (the proxy core), "tunnel" (a router-native VPN interface),
	// "datapath" (the capture/routing plane). Empty when RequiresServiceRestart is false.
	Restarts string `json:"restarts,omitempty"`
	// UndoBlocked is set when this row cannot be undone on its own (an UndoBlocked* code); the panel
	// shows the reason in place of the row's Undo.
	UndoBlocked string `json:"undo_blocked,omitempty"`
}

// What a row's Apply restarts (Change.Restarts).
const (
	RestartsCore     = "core"
	RestartsTunnel   = "tunnel"
	RestartsDatapath = "datapath"
)

// ChangeSet is the full reviewable diff, pinned to the baseline it was computed against. Apply MUST
// verify BaselineRev is still current — applying a change set computed against a stale baseline is
// how concurrent edits get silently clobbered.
type ChangeSet struct {
	BaselineRev string   `json:"baseline_rev"`
	DesiredRev  string   `json:"desired_rev"`
	Changes     []Change `json:"changes"`
}

// Count is the number of pending changes (drives the review badge / banner).
func (cs ChangeSet) Count() int { return len(cs.Changes) }

// BySubsystem groups changes for the review panel, preserving within-group order.
func (cs ChangeSet) BySubsystem() map[Subsystem][]Change {
	out := map[Subsystem][]Change{}
	for _, c := range cs.Changes {
		out[c.Subsystem] = append(out[c.Subsystem], c)
	}
	return out
}

// RequiresApply reports whether anything in the set needs an Apply to take effect.
func (cs ChangeSet) RequiresApply() bool {
	for _, c := range cs.Changes {
		if c.RequiresApply {
			return true
		}
	}
	return false
}

// MayInterrupt reports whether applying this set may briefly drop connectivity — the warning the
// review panel must show before "Test changes" / "Apply permanently".
func (cs ChangeSet) MayInterrupt() bool {
	for _, c := range cs.Changes {
		if c.MayInterrupt {
			return true
		}
	}
	return false
}

// secretParamKeys are endpoint Params whose VALUE must never surface in a diff. Kept here as the
// single source of truth so a new protocol's secret can be added in exactly one place.
var secretParamKeys = map[string]bool{
	"private_key": true, "peer_public_key": false, // peer PUBLIC key is not secret
	"pre_shared_key": true, "password": true, "uuid": true, "token": true,
	"obfs_password": true, "auth": true, "auth_str": true, "secret": true,
	"short_id": true, "api_key": true, "subscription": true,
	// An SSH exit's key passphrase (private_key and password are above).
	"private_key_passphrase": true,
	// The Snell pre-shared key and the OpenConnect TOTP seed showed in the change review. An
	// OpenVPN profile's client key, its tls-auth / tls-crypt key and its static key are the same kind
	// of secret under other names (importer/openvpn.go ovpnInline), so they are masked with them.
	"psk": true, "totp_secret": true, "key": true, "control_key": true, "static_key": true,
	// A Snell user key authenticates one user against a multi-user server (sing-box snell.md: "the
	// user key, used to authenticate"), so it is a credential like the psk.
	"userkey": true,
	// A Hysteria realm address carries the rendezvous token, and its realm name is what lets anyone
	// on a shared rendezvous learn the server's address.
	"realm": true,
	// The AmneziaWG 3 header protection key is a shared secret like the preshared key: netvpn's own
	// diff reports it by presence and length, LuCI masks it. The review printed it in full, the old
	// value and the new one.
	"header_protection_key": true,
}

// IsSecretField reports whether a params key carries a secret (used by the diff and by callers that
// render field labels).
func IsSecretField(key string) bool { return secretParamKeys[strings.ToLower(strings.TrimSpace(key))] }

// isEmptyParam reports whether a params value is indistinguishable from "not set" (absent, nil, or
// the empty string). Used so an absent key and an explicitly-empty one never render as a change.
func isEmptyParam(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && s == ""
}

// secretTransition renders a secret's change WITHOUT either value.
func secretTransition(before, after any) (string, string) {
	b, a := fmt.Sprint(before), fmt.Sprint(after)
	hadBefore, hasAfter := !isEmptyParam(before) && b != "<nil>", !isEmptyParam(after) && a != "<nil>"
	switch {
	case !hadBefore && hasAfter:
		return SecretNotSet, SecretSet
	case hadBefore && !hasAfter:
		return SecretSet, SecretRemoved
	default:
		return SecretSet, SecretChanged
	}
}

// Diff computes the canonical change set between a baseline and a desired state. baseRev/desiredRev
// are opaque revision identifiers (e.g. the canonical config hashes) used for stale-baseline checks.
func Diff(baseRev, desiredRev string, base, desired model.Profile, baseCfg, desiredCfg config.Config) ChangeSet {
	cs := ChangeSet{BaselineRev: baseRev, DesiredRev: desiredRev}
	cs.Changes = append(cs.Changes, diffEndpoints(base.Endpoints, desired.Endpoints)...)
	cs.Changes = append(cs.Changes, diffGroups(base.Groups, desired.Groups)...)
	cs.Changes = append(cs.Changes, diffRoutingLists(base.RoutingLists, desired.RoutingLists)...)
	cs.Changes = append(cs.Changes, diffRules(base.Rules, desired.Rules)...)
	cs.Changes = append(cs.Changes, diffDeviceGroups(base.DeviceGroups, desired.DeviceGroups)...)
	cs.Changes = append(cs.Changes, diffDNSPlane(base.DNS, desired.DNS)...)
	cs.Changes = append(cs.Changes, diffSettings(baseCfg, desiredCfg, servesDNS(base), servesDNS(desired))...)
	for i := range cs.Changes {
		cs.Changes[i].Restarts = restartsOf(cs.Changes[i])
	}
	annotateUndoBlocked(base, desired, cs.Changes)
	return cs
}

// restartsOf names what applying c restarts, by the plane its subsystem lives in.
func restartsOf(c Change) string {
	if !c.RequiresServiceRestart {
		return ""
	}
	switch c.Subsystem {
	case SubNativeVPN:
		return RestartsTunnel
	case SubFirewallPBR, SubOffload:
		return RestartsDatapath
	}
	return RestartsCore
}

// servesDNS mirrors the revision's rule for the DNS port (server servedDNSPort): only a plane that
// answers clients puts the port into the generated configuration.
func servesDNS(p model.Profile) bool { return p.DNS != nil && p.DNS.Enabled && p.DNS.ServeClients }

// diffRules covers Profile.Rules (per-device / source routing). Without this the review could report
// "no changes" while an Apply genuinely rewrote the routing plane.
func diffRules(base, desired []model.Rule) []Change {
	var out []Change
	byID := map[string]model.Rule{}
	for _, r := range base {
		byID[r.ID] = r
	}
	seen := map[string]bool{}
	mk := func(id, name string, a Action) Change {
		return Change{
			ID: id, ObjectType: "rule", ObjectName: name, Action: a, Subsystem: SubDeviceRules,
			Source: "user", Impact: "changes which traffic this rule sends where",
			RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
		}
	}
	baseIDs, desiredIDs := idsOf(base, ruleID), idsOf(desired, ruleID)
	relBase, relDesired := sharedRanks(baseIDs, desiredIDs), sharedRanks(desiredIDs, baseIDs)
	for _, d := range desired {
		seen[d.ID] = true
		b, ok := byID[d.ID]
		if !ok {
			out = append(out, mk(d.ID, d.ID, ActionAdded))
			continue
		}
		if !sameJSON(b, d) {
			c := mk(d.ID, d.ID, ActionModified)
			c.Field = "Rule definition"
			c.Before, c.After = summariseRule(b), summariseRule(d)
			out = append(out, c)
		}
		// Rules are matched in order (the generator emits them as they stand), so a move is a change
		// of its own. It had no row: two overlapping rules swapped by a restored backup or an import
		// moved the revision and where traffic goes, under an empty review that Undo could not touch.
		// Compared on relative order, as routing lists are, so an added or removed rule moves nothing.
		if op, ok := relBase[d.ID]; ok && op != relDesired[d.ID] {
			c := mk(d.ID, d.ID, ActionReordered)
			c.Field = "Position"
			c.Before, c.After = "#"+strconv.Itoa(op+1), "#"+strconv.Itoa(relDesired[d.ID]+1)
			c.Impact = "rules are matched in order, so this changes which rule wins for traffic more than one of them matches"
			out = append(out, c)
		}
	}
	for _, b := range base {
		if !seen[b.ID] {
			c := mk(b.ID, b.ID, ActionRemoved)
			c.MayInterrupt = true
			out = append(out, c)
		}
	}
	return out
}

// resolverFieldWords names a resolver's JSON fields in the panel's words.
var resolverFieldWords = map[string]string{
	"tag": "name", "type": "type", "server": "address", "server_port": "port", "path": "path", "sni": "SNI",
	"detour": "route via", "domain_resolver": "bootstrap resolver", "inet4_range": "IPv4 range",
	"inet6_range": "IPv6 range", "endpoint": "connection", "accept_default_resolvers": "accept default resolvers",
	"accept_search_domain": "accept search domain", "enabled": "on/off",
}

// resolverEdits describes an edit of a same-sized resolver list by the resolvers' tags and the names
// of the fields that changed, never their values: before is the tags edited, after what changed in
// each. A list whose tags differ is said as tags added and removed; one only reordered as an order change.
func resolverEdits(base, desired []model.DNSServer) (before, after string) {
	fields := func(s model.DNSServer) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		b, _ := json.Marshal(s)
		_ = json.Unmarshal(b, &m)
		return m
	}
	byTag := map[string]model.DNSServer{}
	for _, b := range base {
		byTag[b.Tag] = b
	}
	var tags, parts []string
	seen := map[string]bool{}
	for _, d := range desired {
		seen[d.Tag] = true
		b, ok := byTag[d.Tag]
		if !ok {
			tags = append(tags, d.Tag)
			parts = append(parts, d.Tag+": added")
			continue
		}
		if sameJSON(b, d) {
			continue
		}
		bf, df := fields(b), fields(d)
		keys := map[string]bool{}
		for k := range bf {
			keys[k] = true
		}
		for k := range df {
			keys[k] = true
		}
		var changed []string
		for k := range keys {
			if string(bf[k]) != string(df[k]) {
				changed = append(changed, nameOr(resolverFieldWords[k], strings.ReplaceAll(k, "_", " ")))
			}
		}
		sort.Strings(changed)
		tags = append(tags, d.Tag)
		parts = append(parts, d.Tag+": "+strings.Join(changed, ", ")+" changed")
	}
	for _, b := range base {
		if !seen[b.Tag] {
			tags = append(tags, b.Tag)
			parts = append(parts, b.Tag+": removed")
		}
	}
	if len(parts) == 0 {
		return "resolver order", "changed"
	}
	if len(parts) == 1 {
		// One resolver: "dns_secure_bk -> address changed".
		return tags[0], strings.TrimPrefix(parts[0], tags[0]+": ")
	}
	return strings.Join(tags, ", "), strings.Join(parts, "; ")
}

// summariseRule renders a rule's routing intent without dumping its raw JSON (and without values that
// could carry anything sensitive).
func summariseRule(r model.Rule) string {
	out := "→ " + nameOr(r.Outbound, "(no outbound)")
	if r.Disabled { // Disabled is the INVERTED toggle in the model (zero value = enabled)
		out += " (disabled)"
	}
	return out
}

// diffDeviceGroups covers Profile.DeviceGroups (named LAN device sets a rule can scope to).
func diffDeviceGroups(base, desired []model.DeviceGroup) []Change {
	var out []Change
	byID := map[string]model.DeviceGroup{}
	for _, g := range base {
		byID[g.ID] = g
	}
	seen := map[string]bool{}
	mk := func(id, name string, a Action) Change {
		return Change{
			ID: id, ObjectType: "device_group", ObjectName: name, Action: a, Subsystem: SubDeviceRules,
			Source: "user", Impact: "changes which devices the rules using this group apply to",
			RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
		}
	}
	for _, d := range desired {
		seen[d.ID] = true
		b, ok := byID[d.ID]
		if !ok {
			out = append(out, mk(d.ID, nameOr(d.Name, d.ID), ActionAdded))
			continue
		}
		if !sameJSON(b, d) {
			c := mk(d.ID, nameOr(d.Name, d.ID), ActionModified)
			c.Field = "Members"
			c.Before, c.After = countWord(len(b.Members), "device", "devices"), countWord(len(d.Members), "device", "devices")
			if was, is := memberDiff(b.Members, d.Members); c.Before == c.After && was != "" && is != "" {
				c.Before, c.After = was, is
			}
			out = append(out, c)
		}
	}
	for _, b := range base {
		if !seen[b.ID] {
			out = append(out, mk(b.ID, nameOr(b.Name, b.ID), ActionRemoved))
		}
	}
	return out
}

// memberDiff is what tells two sets of as many devices apart, "" when that is more than a line holds:
// a row "1 device -> 1 device" says nothing.
func memberDiff(b, d []model.DeviceMember) (was, is string) {
	only := func(a, other []model.DeviceMember) (out []model.DeviceMember) {
		for _, m := range a {
			if !slices.Contains(other, m) {
				out = append(out, m)
			}
		}
		return out
	}
	x, y := only(b, d), only(d, b)
	if len(x) != 1 || len(y) != 1 {
		return "", ""
	}
	word := func(m, o model.DeviceMember) string {
		if m.MAC == "" || m.MAC == o.MAC && m.IP != "" {
			return m.IP
		}
		return m.MAC
	}
	return word(x[0], y[0]), word(y[0], x[0])
}

// defaultResolver is the resolver d asks by default, and the one that looks up its host name.
func defaultResolver(d *model.DNSSettings) (out [2]model.DNSServer) {
	for _, s := range d.Servers {
		if s.Tag != d.Final {
			continue
		}
		out[0] = s
		for _, b := range d.Servers {
			if b.Tag == s.DomainResolver {
				out[1] = b
			}
		}
	}
	return out
}

// diffDNSPlane covers Profile.DNS. Resolver ADDRESSES can embed account tokens (personal DoH URLs), so
// this deliberately reports only structural facts — never a resolver's address.
func diffDNSPlane(base, desired *model.DNSSettings) []Change {
	mk := func(field, before, after string) Change {
		return Change{
			ID: "dns", ObjectType: "dns", ObjectName: "DNS plane", Action: ActionModified,
			Field: field, Before: before, After: after, Subsystem: SubDNS, Source: "user",
			Impact:        "changes how names are resolved for routed traffic",
			RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
		}
	}
	switch {
	case base == nil && desired == nil:
		return nil
	case base == nil:
		// A plane saved for the first time is diffed setting by setting against the empty plane, which
		// is what an absent one does (generator: nothing is emitted unless Enabled). One "DNS plane
		// added" row hid every later DNS edit behind it: the FakeIP switch said "takes effect after
		// Apply" and the review neither listed nor counted it (review cycle 2, B-D1), and its only
		// Undo threw away the whole plane. Only a plane that differs from the empty one in nothing
		// the review shows keeps the single row, so its Undo can still drop it.
		rows := diffDNSPlane(&model.DNSSettings{}, desired)
		if len(rows) == 0 {
			return []Change{{
				ID: "dns", ObjectType: "dns", ObjectName: "DNS plane", Action: ActionAdded, Subsystem: SubDNS,
				Source: "user", Impact: "WayHop starts managing DNS resolution",
				RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
			}}
		}
		return rows
	case desired == nil:
		return []Change{{
			ID: "dns", ObjectType: "dns", ObjectName: "DNS plane", Action: ActionRemoved, Subsystem: SubDNS,
			Source: "user", Impact: "WayHop stops managing DNS; the core falls back to its default resolver",
			RequiresApply: true, RequiresServiceRestart: true, MayInterrupt: true, Rollbackable: true,
		}}
	}
	// Another resolver behind every ordinary name, or another address family in its answers, can leave the
	// home without names: the review leads with the Test, which goes back by itself.
	answers := desired.Enabled && (base.Strategy != desired.Strategy || base.Final != desired.Final ||
		!sameJSON(defaultResolver(base), defaultResolver(desired)))
	risky := func(c Change) Change {
		c.MayInterrupt = answers
		return c
	}
	var out []Change
	if base.Enabled != desired.Enabled {
		c := mk("DNS management", boolWord(base.Enabled), boolWord(desired.Enabled))
		c.MayInterrupt = true
		out = append(out, c)
	}
	if base.LeakProof != desired.LeakProof {
		out = append(out, mk("Leak protection", boolWord(base.LeakProof), boolWord(desired.LeakProof)))
	}
	if base.ServeClients != desired.ServeClients {
		out = append(out, mk("Answer clients", boolWord(base.ServeClients), boolWord(desired.ServeClients)))
	}
	if base.ForwardRouter != desired.ForwardRouter {
		out = append(out, mk("Router's DNS", boolWord(base.ForwardRouter), boolWord(desired.ForwardRouter)))
	}
	if base.FakeIP != desired.FakeIP {
		out = append(out, mk("FakeIP", boolWord(base.FakeIP), boolWord(desired.FakeIP)))
	}
	if base.Strategy != desired.Strategy {
		out = append(out, risky(mk("Strategy", nameOr(base.Strategy, "default"), nameOr(desired.Strategy, "default"))))
	}
	if len(base.Servers) != len(desired.Servers) {
		out = append(out, risky(mk("Resolvers", countWord(len(base.Servers), "resolver", "resolvers"), countWord(len(desired.Servers), "resolver", "resolvers"))))
	} else if !sameJSON(base.Servers, desired.Servers) {
		// Same count but different content: name the resolvers and the settings that changed, never
		// their values (addresses and paths can carry tokens). "Set -> Changed" named nothing, so the
		// operator could not tell which undo row was which edit (U-F6).
		before, after := resolverEdits(base.Servers, desired.Servers)
		out = append(out, risky(mk("Resolvers", before, after)))
	}
	if (len(base.Rules) > 0 || len(desired.Rules) > 0) && (len(base.Rules) != len(desired.Rules) || !sameJSON(base.Rules, desired.Rules)) {
		out = append(out, mk("DNS rules", countWord(len(base.Rules), "rule", "rules"), countWord(len(desired.Rules), "rule", "rules")))
	}
	if base.Final != desired.Final {
		out = append(out, risky(mk("Default resolver", nameOr(base.Final, "none"), nameOr(desired.Final, "none"))))
	}
	if base.Intercept != desired.Intercept {
		c := mk("Intercept DNS", boolWord(base.Intercept), boolWord(desired.Intercept))
		c.MayInterrupt = true
		out = append(out, c)
	}
	if base.InterceptRejectEncrypted != desired.InterceptRejectEncrypted {
		out = append(out, mk("Reject encrypted DNS", boolWord(base.InterceptRejectEncrypted), boolWord(desired.InterceptRejectEncrypted)))
	}
	if base.DisableCache != desired.DisableCache {
		// Rendered as the CACHE, not as the flag behind it: an operator reads "DNS cache: On -> Off",
		// where "Disable cache: Off -> On" makes them decode a double negative to learn the same thing.
		out = append(out, mk("DNS cache", boolWord(!base.DisableCache), boolWord(!desired.DisableCache)))
	}
	if base.IndependentCache != desired.IndependentCache {
		c := mk("Independent cache", boolWord(base.IndependentCache), boolWord(desired.IndependentCache))
		// The page has no control of its own for this: it is FakeIP's implied change, and the row says
		// so, next to its cause (review cycle 3, C3B-D1).
		if desired.FakeIP && desired.IndependentCache {
			c.Impact = "turned on with FakeIP, which needs it; it goes back when FakeIP is undone"
		} else if !desired.FakeIP && desired.IndependentCache {
			c.Impact = "left on by FakeIP, which is off now; undo this row to put it back"
		}
		out = append(out, c)
	}
	if base.ClientSubnet != desired.ClientSubnet {
		out = append(out, mk("Client subnet", nameOr(base.ClientSubnet, "none"), nameOr(desired.ClientSubnet, "none")))
	}
	if base.ReverseMapping != desired.ReverseMapping {
		out = append(out, mk("Reverse mapping", boolWord(base.ReverseMapping), boolWord(desired.ReverseMapping)))
	}
	return out
}

// describeHealth renders a probe the way it was configured: what is fetched, how often, and the
// latency that counts as unhealthy. A nil probe means the built-in default, which is a real
// difference from an explicit one and must not render as an empty string on either side.
func describeHealth(h *model.Health) string {
	if h == nil {
		return "default"
	}
	var parts []string
	if h.URL != "" {
		parts = append(parts, reviewURL(h.URL))
	}
	if h.Interval > 0 {
		parts = append(parts, "every "+strconv.Itoa(h.Interval)+"s")
	}
	if h.Tolerance > 0 {
		parts = append(parts, "tolerance "+strconv.Itoa(h.Tolerance)+"ms")
	}
	if h.FailCycles > 0 {
		parts = append(parts, strconv.Itoa(h.FailCycles)+" failed checks")
	}
	if h.FailbackMin > 0 {
		parts = append(parts, "back to the first after "+strconv.Itoa(h.FailbackMin)+" min")
	}
	if len(parts) == 0 {
		return "default"
	}
	return strings.Join(parts, ", ")
}

// describeTLS renders TLS settings structurally. Reality's PublicKey/ShortID and any fingerprint are
// credential-ish, so only the SHAPE is reported — never the values.
func describeTLS(t *model.TLS) string {
	if t == nil || !t.Enabled {
		return "off"
	}
	parts := []string{nameOr(t.Type, "tls")}
	if t.SNI != "" {
		parts = append(parts, "SNI "+t.SNI)
	}
	if t.Insecure {
		parts = append(parts, "insecure")
	}
	if t.Fragment || t.RecordFragment {
		parts = append(parts, "fragmented")
	}
	// ECH's config is a public key the server publishes, but it is long and says nothing to a
	// reader, so it is shown as a short digest, which is enough to see that a new config replaced the
	// old one; the query name is a DNS name like the SNI.
	if e := t.ECH; e != nil && e.Enabled {
		switch {
		case e.Config != "":
			sum := sha256.Sum256([]byte(e.Config))
			parts = append(parts, "ECH (config "+hex.EncodeToString(sum[:4])+")")
		case e.QueryServerName != "":
			parts = append(parts, "ECH (DNS, "+e.QueryServerName+")")
		default:
			parts = append(parts, "ECH (DNS)")
		}
	}
	// Certificate pins are hashes of public certificates, nothing secret, but 64 digits say little to a
	// reader: each is shown by its first 8, enough to see which pin replaced which.
	pins := func(kind string, list []string) {
		for _, p := range list {
			b, err := model.ParsePinSHA256(p)
			if err != nil {
				parts = append(parts, kind+" pin "+strings.TrimSpace(p))
				continue
			}
			parts = append(parts, kind+" pin "+hex.EncodeToString(b[:4]))
		}
	}
	pins("certificate", t.PinCertSHA256)
	pins("public-key", t.PinPubKeySHA256)
	return strings.Join(parts, ", ")
}

// describeTransport renders the stream transport structurally (type + host; a ws/grpc path can carry
// a token-like secret, so it is not rendered).
func describeTransport(tr *model.Transport) string {
	if tr == nil || tr.Type == "" {
		return "tcp"
	}
	if tr.Host != "" {
		return tr.Type + " (host " + tr.Host + ")"
	}
	return tr.Type
}

// describeCarrier renders a carrier as the row reads it: off, or the paths in order, the direct
// switch and the timers that differ from their defaults.
func describeCarrier(c *model.Carrier) string {
	if c == nil {
		return "off"
	}
	parts := []string{"via " + strings.Join(c.Paths, " > ")}
	if c.Direct {
		parts = append(parts, "direct last")
	} else {
		parts = append(parts, "never direct")
	}
	if c.Probe != "" {
		parts = append(parts, "probe "+c.Probe)
	}
	if c.Retry != 0 {
		parts = append(parts, fmt.Sprintf("retry %d s", c.Retry))
	}
	if c.Quarantine != 0 {
		parts = append(parts, fmt.Sprintf("quarantine %d s", c.Quarantine))
	}
	return strings.Join(parts, ", ")
}

// describeMultiplex renders sing-mux as the row reads it: off, or the protocol and what shapes it.
func describeMultiplex(m *model.Multiplex) string {
	if m == nil || !m.Enabled {
		return "off"
	}
	proto := m.Protocol
	if proto == "" {
		proto = "h2mux"
	}
	var pool []string
	if m.MaxConnections > 0 {
		pool = append(pool, fmt.Sprintf("%d connections", m.MaxConnections))
	}
	if m.MinStreams > 0 {
		pool = append(pool, fmt.Sprintf("min %d streams", m.MinStreams))
	}
	if m.MaxStreams > 0 {
		pool = append(pool, fmt.Sprintf("max %d streams", m.MaxStreams))
	}
	parts := []string{proto}
	if b := m.Brutal; b != nil && b.Enabled {
		parts = append(parts, fmt.Sprintf("TCP Brutal %d/%d Mbps", b.UpMbps, b.DownMbps))
		// The save refuses a pool beside Brutal, but a restored profile can hold one. It is still
		// named, or a change to it alone (or a save that drops it) would read the same before and after.
		if len(pool) > 0 {
			parts = append(parts, "pool unused ("+strings.Join(pool, ", ")+")")
		}
	} else {
		parts = append(parts, pool...)
	}
	if m.Padding {
		parts = append(parts, "padding")
	}
	return strings.Join(parts, ", ")
}

// sameJSON compares two values by their canonical JSON encoding — a dependable deep-equality for the
// model's plain data structs without hand-writing a comparison per type.
func sameJSON(a, b any) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(ab) == string(bb)
}

// ---- endpoints -------------------------------------------------------------------------------

func endpointSubsystem(e model.Endpoint) Subsystem {
	if e.Engine == model.EngineExternal {
		return SubNativeVPN
	}
	return SubConnections
}

func endpointName(e model.Endpoint) string {
	if strings.TrimSpace(e.Name) != "" {
		return e.Name
	}
	return e.ID
}

func diffEndpoints(base, desired []model.Endpoint) []Change {
	var out []Change
	baseByID := map[string]model.Endpoint{}
	for _, e := range base {
		baseByID[e.ID] = e
	}
	seen := map[string]bool{}

	for _, d := range desired {
		seen[d.ID] = true
		b, existed := baseByID[d.ID]
		if !existed {
			out = append(out, Change{
				ID: d.ID, ObjectType: "endpoint", ObjectName: endpointName(d), Action: ActionAdded,
				Subsystem: endpointSubsystem(d), Source: "user",
				Impact:        "a new egress becomes available to routing rules",
				RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
			})
			continue
		}
		out = append(out, diffEndpointFields(b, d)...)
	}
	for _, b := range base {
		if seen[b.ID] {
			continue
		}
		c := Change{
			ID: b.ID, ObjectType: "endpoint", ObjectName: endpointName(b), Action: ActionRemoved,
			Subsystem: endpointSubsystem(b), Source: "user",
			Impact:        "traffic routed through this egress must move elsewhere",
			RequiresApply: true, RequiresServiceRestart: true, MayInterrupt: true, Rollbackable: true,
		}
		// Deleting a WayHop endpoint never destroys an EXTERNAL tunnel — say so, since that is the
		// single most alarming-looking removal in the review list.
		if b.Engine == model.EngineExternal {
			c.Impact = "WayHop stops routing through this native tunnel; the tunnel itself is left running (it is owned by the router, not WayHop)"
			c.MayInterrupt = true
		}
		out = append(out, c)
	}
	return out
}

// endpointScalarFields are the plain, non-secret fields worth reporting individually.
func endpointScalarFields(e model.Endpoint) map[string]string {
	m := map[string]string{
		"Name":      e.Name,
		"Server":    e.Server,
		"Port":      itoaOmitZero(e.Port),
		"Protocol":  string(e.Protocol),
		"Engine":    string(e.Engine),
		"Enabled":   boolWord(e.Enabled),
		"MTU":       itoaOmitZero(e.MTU),
		"Keepalive": itoaOmitZero(e.PersistentKeepalive),
	}
	if e.Owner != "" {
		m["Owner"] = string(e.Owner)
	}
	// Only where there is a choice to report: a WayHop AmneziaWG connection, or a stray flag on
	// anything else (which Validate refuses, and the review should not hide).
	if e.AWGUserspace {
		m[fieldAWGEngine] = "amneziawg-go"
	} else if e.Engine == model.EngineAmneziaWG {
		m[fieldAWGEngine] = "automatic"
	}
	return m
}

// fieldAWGEngine is the review row for Endpoint.AWGUserspace.
const fieldAWGEngine = "AmneziaWG engine"

func diffEndpointFields(b, d model.Endpoint) []Change {
	var out []Change
	sub := endpointSubsystem(d)
	mk := func(field, before, after string, secret bool) Change {
		c := Change{
			ID: d.ID, ObjectType: "endpoint", ObjectName: endpointName(d), Action: ActionModified,
			Field: field, Before: before, After: after, Subsystem: sub, Source: "user",
			RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true, Secret: secret,
		}
		switch field {
		case "Enabled":
			c.MayInterrupt = true
			c.Impact = "turns this egress on/off; traffic using it will move"
		case fieldAWGEngine:
			c.MayInterrupt = true
			c.Impact = "moves this connection between the router's own AmneziaWG and amneziawg-go; its tunnel restarts"
		case "Server", "Port":
			c.MayInterrupt = true
			c.Impact = "reconnects this egress to a different address"
		default:
			c.Impact = "the egress is reconfigured and reconnects"
		}
		return c
	}

	bs, ds := endpointScalarFields(b), endpointScalarFields(d)
	keys := make([]string, 0, len(ds))
	for k := range ds {
		keys = append(keys, k)
	}
	for k := range bs {
		if _, ok := ds[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if bs[k] != ds[k] {
			out = append(out, mk(k, bs[k], ds[k], false))
		}
	}

	// TLS / Transport are whole sub-structs. They carry security-relevant settings (Reality keys,
	// SNI, uTLS fingerprint, ws/grpc paths); left out, a change to them would produce an empty
	// review while Apply genuinely rewrites the outbound. Reported structurally —
	// a Reality private/short id must never be rendered.
	if !sameJSON(b.TLS, d.TLS) {
		out = append(out, mk("TLS settings", describeTLS(b.TLS), describeTLS(d.TLS), false))
	}
	if !sameJSON(b.Transport, d.Transport) {
		out = append(out, mk("Transport", describeTransport(b.Transport), describeTransport(d.Transport), false))
	}
	// Multiplex changes how the outbound dials (one connection or many), so it is a row like the two
	// above, compared whole: a protocol, pool or Brutal rate change rewrites the outbound.
	if !sameJSON(b.Multiplex, d.Multiplex) {
		out = append(out, mk("Multiplex", describeMultiplex(b.Multiplex), describeMultiplex(d.Multiplex), false))
	}
	// The carrier decides which tunnel a carried tunnel rides over (underlay failover): a routing
	// change the daemon makes at once, compared whole.
	if !sameJSON(b.Carrier, d.Carrier) {
		out = append(out, mk("Carrier", describeCarrier(b.Carrier), describeCarrier(d.Carrier), false))
	}
	// Health decides failover. A group can start electing a different member purely because the probe
	// URL, its interval or its latency tolerance moved, so this is a routing change in everything but
	// name. It moved the revision and rendered nothing, which is the banner-over-empty-review defect.
	if !sameJSON(b.Health, d.Health) {
		before, after := sameWordEdited(describeHealth(b.Health), describeHealth(d.Health))
		out = append(out, mk("Health test", before, after, false))
	}

	// Params: secrets report only a transition; non-secrets show real before/after.
	pkeys := map[string]bool{}
	for k := range b.Params {
		pkeys[k] = true
	}
	for k := range d.Params {
		pkeys[k] = true
	}
	sorted := make([]string, 0, len(pkeys))
	for k := range pkeys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		bv, dv := b.Params[k], d.Params[k]
		if fmt.Sprint(bv) == fmt.Sprint(dv) {
			continue
		}
		// An ABSENT key and an explicitly-empty one mean the same thing to every consumer, but they
		// differ as Go values — reporting that as a change produced phantom rows, and for a secret key
		// the flatly false "Set → Removed" (nothing was ever set). Treat both as "not present".
		if isEmptyParam(bv) && isEmptyParam(dv) {
			continue
		}
		if IsSecretField(k) {
			before, after := secretTransition(bv, dv)
			out = append(out, mk(fieldLabel(k), before, after, true))
			continue
		}
		if k == "plugin_opts" {
			before, after := sameWordEdited(pluginOptsWord(valueWord(bv)), pluginOptsWord(valueWord(dv)))
			out = append(out, mk(fieldLabel(k), before, after, false))
			continue
		}
		if k == "local_address" {
			out = append(out, mk(fieldLabel(k), addressesWord(bv), addressesWord(dv), false))
			continue
		}
		if sameJSON(model.PeersBeside(b, k), model.PeersBeside(d, k)) {
			continue // only the copies of the server and keys, which have rows of their own
		}
		out = append(out, mk(fieldLabel(k), valueWord(bv), valueWord(dv), false))
	}
	return out
}

// ---- groups ----------------------------------------------------------------------------------

func diffGroups(base, desired []model.Group) []Change {
	var out []Change
	byID := map[string]model.Group{}
	for _, g := range base {
		byID[g.ID] = g
	}
	seen := map[string]bool{}
	for _, d := range desired {
		seen[d.ID] = true
		b, ok := byID[d.ID]
		if !ok {
			out = append(out, Change{
				ID: d.ID, ObjectType: "group", ObjectName: nameOr(d.Name, d.ID), Action: ActionAdded,
				Subsystem: SubGroups, Source: "user", Impact: "a new failover/selection group becomes available",
				RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
			})
			continue
		}
		mk := func(field, before, after string) Change {
			return Change{
				ID: d.ID, ObjectType: "group", ObjectName: nameOr(d.Name, d.ID), Action: ActionModified,
				Field: field, Before: before, After: after, Subsystem: SubGroups, Source: "user",
				Impact: "changes which egress this group selects", RequiresApply: true,
				RequiresServiceRestart: true, MayInterrupt: true, Rollbackable: true,
			}
		}
		if b.Name != d.Name {
			// The display name reaches no generated config: the sing-box outbound, the kernel tables
			// and sets and the elector all key a group by its id. A rename restarts and drops nothing.
			c := mk("Name", b.Name, d.Name)
			c.Impact = "display name only"
			c.RequiresServiceRestart, c.MayInterrupt = false, false
			out = append(out, c)
		}
		if b.Type != d.Type {
			out = append(out, mk("Type", string(b.Type), string(d.Type)))
		}
		if b.Election() != d.Election() {
			out = append(out, mk("Election mode", string(b.Election()), string(d.Election())))
		}
		if strings.Join(b.Members, ", ") != strings.Join(d.Members, ", ") {
			out = append(out, mk("Members", strings.Join(b.Members, ", "), strings.Join(d.Members, ", ")))
		}
		if !sameJSON(b.Test, d.Test) {
			before, after := sameWordEdited(describeHealth(b.Test), describeHealth(d.Test))
			out = append(out, mk("Health test", before, after))
		}
		if b.KillSwitch != d.KillSwitch {
			c := mk("Kill switch", boolWord(b.KillSwitch), boolWord(d.KillSwitch))
			c.Impact = "when every member is down, traffic is dropped instead of leaking to the provider"
			out = append(out, c)
		}
		if b.InterruptOnSwitch != d.InterruptOnSwitch {
			out = append(out, mk("Interrupt on switch", boolWord(b.InterruptOnSwitch), boolWord(d.InterruptOnSwitch)))
		}
		if b.Managed != d.Managed {
			out = append(out, mk("Managed by WayHop", boolWord(b.Managed), boolWord(d.Managed)))
		}
	}
	for _, b := range base {
		if !seen[b.ID] {
			out = append(out, Change{
				ID: b.ID, ObjectType: "group", ObjectName: nameOr(b.Name, b.ID), Action: ActionRemoved,
				Subsystem: SubGroups, Source: "user", Impact: "rules pointing at this group must be repointed",
				RequiresApply: true, RequiresServiceRestart: true, MayInterrupt: true, Rollbackable: true,
			})
		}
	}
	return out
}

// ---- routing lists (order-sensitive) ----------------------------------------------------------

func diffRoutingLists(base, desired []model.RoutingList) []Change {
	var out []Change
	basePos, baseByID := map[string]int{}, map[string]model.RoutingList{}
	for i, r := range base {
		basePos[r.ID] = i
		baseByID[r.ID] = r
	}
	// Relative order over the lists present in BOTH states — the only order change a user can
	// meaningfully review or undo. Absolute indices shift whenever anything is added/removed.
	relBase, relDesired := relativeOrder(base, desired), relativeOrder(desired, base)
	seen := map[string]bool{}
	for _, d := range desired {
		seen[d.ID] = true
		b, ok := baseByID[d.ID]
		if !ok {
			out = append(out, Change{
				ID: d.ID, ObjectType: "routing_list", ObjectName: nameOr(d.Name, d.ID), Action: ActionAdded,
				Subsystem: SubRouting, Source: "user", Impact: "new destinations start being routed by this rule",
				RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
			})
			continue
		}
		mk := func(field, before, after string) Change {
			return Change{
				ID: d.ID, ObjectType: "routing_list", ObjectName: nameOr(d.Name, d.ID), Action: ActionModified,
				Field: field, Before: before, After: after, Subsystem: SubRouting, Source: "user",
				Impact: "changes where matching traffic is sent", RequiresApply: true,
				RequiresServiceRestart: true, Rollbackable: true,
			}
		}
		if b.Name != d.Name {
			out = append(out, mk("Name", b.Name, d.Name))
		}
		if b.Outbound != d.Outbound {
			c := mk("Outbound", b.Outbound, d.Outbound)
			c.MayInterrupt = true
			out = append(out, c)
		}
		if b.Enabled != d.Enabled {
			c := mk("Enabled", boolWord(b.Enabled), boolWord(d.Enabled))
			c.MayInterrupt = true
			out = append(out, c)
		}
		if b.Source != d.Source {
			before, after := sameWordEdited(reviewURL(b.Source), reviewURL(d.Source))
			out = append(out, mk("Source URL", before, after))
		}
		// How the downloaded rule-set is PARSED. Reading a binary .srs as text (or the reverse) yields
		// a list that matches nothing, so this decides whether the feed above works at all.
		if b.Format != d.Format {
			out = append(out, mk("Feed format", sourceOrNone(b.Format), sourceOrNone(d.Format)))
		}
		if len(b.Manual) != len(d.Manual) || strings.Join(b.Manual, ",") != strings.Join(d.Manual, ",") {
			out = append(out, mk("Entries", countWord(len(b.Manual), "entry", "entries"), countWord(len(d.Manual), "entry", "entries")))
		}
		// The downloaded feed. Nothing compared it, and it is the ONE thing the background refresher
		// stages: it fetches and writes the cache, and the update waits here, unless the list applies its
		// updates automatically, which then happens only through the guarded, checked swap of
		// server/feedauto.go (so remote prefixes never enter the datapath unreviewed by accident). Without this row the operator would be told
		// "you have unapplied changes, review them" and shown an empty review (pending true with
		// count 0) after a feed grows by a few prefixes.
		//
		// Source is "external", not "user": nobody edited this. It is the feed moving underneath a list
		// the operator set up once, which is exactly why it deserves a review line of its own.
		if !sameStrings(b.CIDRCache, d.CIDRCache) {
			c := mk("IP feed", countWord(len(b.CIDRCache), "prefix", "prefixes"), countWord(len(d.CIDRCache), "prefix", "prefixes"))
			c.Source = "external"
			c.Impact = "the set of destinations this list matches changes"
			out = append(out, c)
		}
		// The downloaded NAME feed, the twin of the prefix feed above and staged the same way. Nothing
		// compared it either, so a names refresh that genuinely changed what the list matches arrived
		// as "you have unapplied changes" over an empty review — the same failure the row above was
		// added to fix, surviving in the other feed type because only one of the pair was covered.
		if !sameStrings(b.DomainCache, d.DomainCache) {
			c := mk("Name feed", countWord(len(b.DomainCache), "name", "names"), countWord(len(d.DomainCache), "name", "names"))
			c.Source = "external"
			c.Impact = "the set of destinations this list matches changes"
			out = append(out, c)
		}
		// Where each feed is fetched FROM is the operator's own edit, and it decides what the next
		// refresh will put in the caches above. Changing it silently is how a list quietly starts
		// matching a different internet.
		if b.CIDRSource != d.CIDRSource {
			before, after := sameWordEdited(sourceOrNone(reviewURL(b.CIDRSource)), sourceOrNone(reviewURL(d.CIDRSource)))
			out = append(out, mk("IP feed source", before, after))
		}
		if b.DomainSource != d.DomainSource {
			before, after := sameWordEdited(sourceOrNone(reviewURL(b.DomainSource)), sourceOrNone(reviewURL(d.DomainSource)))
			out = append(out, mk("Name feed source", before, after))
		}
		// Which connection DOWNLOADS the list. On a router whose ISP blocks the feed this is the
		// difference between a list that refreshes and one that silently stops, so it is a routing
		// decision in its own right rather than a preference.
		if b.DownloadVia != d.DownloadVia {
			out = append(out, mk("Download via", outboundOrDefault(b.DownloadVia), outboundOrDefault(d.DownloadVia)))
		}
		// How often the feed re-fetches. It does not change today's datapath, which is why it carries
		// no restart, but it changes how current the list stays — and an unreviewable edit is exactly
		// what leaves an operator staring at a banner with an empty review.
		if b.RefreshHours != d.RefreshHours {
			c := mk("Auto-update", refreshWord(b.RefreshHours), refreshWord(d.RefreshHours))
			c.Impact = "changes how often this list re-fetches"
			// A list with a rule-set URL of its own is fetched by the core, and this is the interval
			// written into the core's configuration (generator: update_interval), so Apply restarts it.
			c.RequiresServiceRestart = strings.TrimSpace(d.Source) != ""
			out = append(out, c)
		}
		// WHO the list applies to. Narrowing a list to one device group leaves every other device
		// routed differently than before, which is a routing change by any reading.
		if b.ScopeMode != d.ScopeMode || !sameStrings(b.ScopeGroups, d.ScopeGroups) {
			c := mk("Applies to", scopeWord(b.ScopeMode, b.ScopeGroups), scopeWord(d.ScopeMode, d.ScopeGroups))
			c.MayInterrupt = true
			out = append(out, c)
		}
		if b.TLSFragment != d.TLSFragment {
			c := mk("TLS fragmentation", nameOr(b.TLSFragment, "off"), nameOr(d.TLSFragment, "off"))
			c.Impact = "changes how this list's direct TLS connections start"
			out = append(out, c)
		}
		if b.OwnDNS != d.OwnDNS {
			c := mk("Look up names through the list's exit", boolWord(b.OwnDNS), boolWord(d.OwnDNS))
			c.Impact = "changes where the list's names are looked up"
			out = append(out, c)
		}
		if b.FakeIP != d.FakeIP {
			c := mk("FakeIP", boolWord(b.FakeIP), boolWord(d.FakeIP))
			c.Impact = "the list's names get addresses of their own; open connections to them keep their old route"
			c.MayInterrupt = true
			out = append(out, c)
		}
		// The tunnels a list may leave by, and the runtime choice among them ("fastest"). A pin or an
		// exclusion is a staged setting like any other, so it shows here before Apply runs it.
		if !sameStrings(b.Candidates, d.Candidates) {
			c := mk("Tunnels", candidatesWord(b.Candidates), candidatesWord(d.Candidates))
			c.MayInterrupt = true
			out = append(out, c)
		}
		// A policy that is off and one that was never there read alike and differ in the saved form: the row
		// stays, for a pending change with nothing to show is worse.
		if fb, fd := FastestWord(b.Fastest), FastestWord(d.Fastest); fb != fd || (b.Fastest == nil) != (d.Fastest == nil) {
			c := mk("Fastest tunnel", fb, fd)
			c.Impact = "changes which of the list's tunnels carries it, and when it switches"
			c.MayInterrupt = true
			out = append(out, c)
		}
		// Order matters for routing evaluation — report a move explicitly with both positions.
		// Compared on RELATIVE order (position among the lists present in BOTH states), not absolute
		// index: inserting or deleting any earlier list shifts every following absolute index, which
		// would fabricate a "reordered" row for rules the user never touched.
		if op, ok := relBase[d.ID]; ok && op != relDesired[d.ID] {
			// The row stays for every move (the saved order did change, and a pending state with an
			// empty review is worse), but it says what the move does. A block list is matched before
			// every other list wherever it stands (generator routingFrom emits the rejects first; the
			// kernel plane ranks a block last-written, pbr orderZonesForEmit), so a move that only
			// passes a block list, or moves one, changes no generated rule.
			impact := "rules are evaluated in order, so this changes which rule wins for overlapping destinations"
			if !movedPastRoutedList(d.ID, desired, relBase, relDesired) {
				impact = "a block list is matched before every other list wherever it stands, so this move changes the order shown and not which list wins"
			}
			out = append(out, Change{
				ID: d.ID, ObjectType: "routing_list", ObjectName: nameOr(d.Name, d.ID), Action: ActionReordered,
				Field: "Position", Before: "#" + strconv.Itoa(op+1), After: "#" + strconv.Itoa(relDesired[d.ID]+1),
				Subsystem: SubRouting, Source: "user",
				Impact:        impact,
				RequiresApply: true, RequiresServiceRestart: true, Rollbackable: true,
			})
		}
	}
	for _, b := range base {
		if !seen[b.ID] {
			out = append(out, Change{
				ID: b.ID, ObjectType: "routing_list", ObjectName: nameOr(b.Name, b.ID), Action: ActionRemoved,
				Subsystem: SubRouting, Source: "user", Impact: "these destinations fall back to the default route",
				RequiresApply: true, RequiresServiceRestart: true, MayInterrupt: true, Rollbackable: true,
			})
		}
	}
	return out
}

// ---- settings --------------------------------------------------------------------------------

// settingSpec is one reviewable daemon setting. Every config field the desired revision hashes
// (server DesiredInputsV1) needs a row here: a field that changes the revision without a row made the
// review say "pending" over a list that did not name the change, and the header count disagree with
// it. diffSettings, settingsEqual, restoreSettings and the field undo all read this one table, so a
// row can never be shown without an Undo that reverts it (the native resolver row had none).
type settingSpec struct {
	label     string
	sub       Subsystem
	impact    string
	interrupt bool
	restart   bool // the generated core configuration changes, so the core restarts
	secret    bool
	value     func(config.Config) string                      // comparable value
	render    func(b, d config.Config) (before, after string) // optional; default: value with word()
	word      func(string) string                             // optional display of value
	revert    func(out *config.Config, b config.Config)
	// dnsPort marks the DNS port, which only reaches the configuration while the plane answers
	// clients (the revision's servedDNSPort), so its row is shown only when both sides serve.
	dnsPort bool
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func intWord(zero string) func(string) string {
	return func(v string) string {
		if v == "0" || v == "" {
			return zero
		}
		return v
	}
}

func orWord(fallback string) func(string) string {
	return func(v string) string { return nameOr(v, fallback) }
}

var settingSpecs = []settingSpec{
	// The mode that takes effect, not the field: with no mode chosen the legacy gateway switch picks
	// it (EffectiveRoutingMode), and that is what the revision hashes. Read from the field alone,
	// switching the gateway on moved the router from mixed to tun, capturing all traffic, with a
	// pending revision and not one row to review or undo.
	{label: "Routing mode", sub: SubFirewallPBR, impact: "changes how ALL traffic is captured and routed", interrupt: true, restart: true,
		value:  EffectiveRoutingMode,
		render: func(b, d config.Config) (string, string) { return routingModeWord(b), routingModeWord(d) },
		revert: func(o *config.Config, b config.Config) { o.RoutingMode, o.Gateway = b.RoutingMode, b.Gateway }},
	{label: "Flow offload", sub: SubOffload, impact: "changes whether flows are accelerated in software/hardware", restart: true,
		value: func(c config.Config) string { return c.Offload }, word: orWord("off"),
		revert: func(o *config.Config, b config.Config) { o.Offload = b.Offload }},
	{label: "Offload devices", sub: SubOffload, impact: "changes which network interfaces flow offload attaches to", restart: true,
		value: func(c config.Config) string { return strings.Join(c.OffloadDevices, ", ") }, word: orWord("automatic"),
		revert: func(o *config.Config, b config.Config) { o.OffloadDevices = append([]string(nil), b.OffloadDevices...) }},
	{label: "Rule-set download route", sub: SubRouting, impact: "changes which path routing-list downloads use (direct downloads fail where the provider blocks the sources)", restart: true,
		value: func(c config.Config) string { return c.RuleSetDetour }, word: orWord("direct"),
		revert: func(o *config.Config, b config.Config) { o.RuleSetDetour = b.RuleSetDetour }},
	{label: "Block QUIC through tunnels", sub: SubRouting, impact: "changes whether QUIC (UDP 443) sent through a tunnel is rejected so apps fall back to TCP", restart: true,
		value:  func(c config.Config) string { return onOff(c.BlockQUIC) },
		revert: func(o *config.Config, b config.Config) { o.BlockQUIC = b.BlockQUIC }},
	{label: "Native DNS resolver", sub: SubGeneral, impact: "changes whether WayHop's own forwarder or the core answers the DNS plane (the core may start or stop)", interrupt: true, restart: true,
		value: func(c config.Config) string { return onOff(c.NativeResolverOn()) },
		revert: func(o *config.Config, b config.Config) {
			if b.NativeResolver == nil {
				o.NativeResolver = nil
				return
			}
			v := *b.NativeResolver
			o.NativeResolver = &v
		}},
	// May interrupt: the override can rewrite any part of the core, routing and inbounds included.
	{label: "Core override", sub: SubGeneral, impact: "changes the sing-box config WayHop generates, after it is generated", interrupt: true, restart: true,
		value: func(c config.Config) string { return c.CoreOverride },
		render: func(b, d config.Config) (string, string) {
			before, after := overrideWord(b.CoreOverride), overrideWord(d.CoreOverride)
			if before == after {
				after += " (edited)"
			}
			return before, after
		},
		revert: func(o *config.Config, b config.Config) { o.CoreOverride = b.CoreOverride }},
	{label: "Gateway MTU", sub: SubFirewallPBR, impact: "changes the packet size of the capture interface", interrupt: true, restart: true,
		value: func(c config.Config) string { return strconv.Itoa(c.GatewayMTU) }, word: intWord("default"),
		revert: func(o *config.Config, b config.Config) { o.GatewayMTU = b.GatewayMTU }},
	{label: "Gateway address", sub: SubFirewallPBR, impact: "changes the address of the capture interface", interrupt: true, restart: true,
		value: func(c config.Config) string { return c.GatewayAddr }, word: orWord("default"),
		revert: func(o *config.Config, b config.Config) { o.GatewayAddr = b.GatewayAddr }},
	{label: "Who runs WireGuard and AmneziaWG", sub: SubFirewallPBR, impact: "changes the router firewall zone WayHop's own interfaces join", interrupt: true, restart: true,
		value: func(c config.Config) string { return c.NativeFirewallZone }, word: orWord("WayHop"),
		revert: func(o *config.Config, b config.Config) { o.NativeFirewallZone = b.NativeFirewallZone }},
	{label: "Proxy port", sub: SubGeneral, impact: "changes the port devices use for the local proxy", restart: true,
		value: func(c config.Config) string { return strconv.Itoa(c.Ports.Mixed) }, word: intWord("off"),
		revert: func(o *config.Config, b config.Config) { o.Ports.Mixed = b.Ports.Mixed }},
	{label: "DNS port", sub: SubDNS, impact: "changes the port devices send DNS lookups to", interrupt: true, restart: true, dnsPort: true,
		value: func(c config.Config) string { return strconv.Itoa(c.Ports.DNS) }, word: intWord("off"),
		revert: func(o *config.Config, b config.Config) { o.Ports.DNS = b.Ports.DNS }},
	{label: "Core API port", sub: SubGeneral, impact: "changes the private port the panel reads the core's state from", restart: true,
		value: func(c config.Config) string { return strconv.Itoa(c.Ports.Clash) }, word: intWord("off"),
		revert: func(o *config.Config, b config.Config) { o.Ports.Clash = b.Ports.Clash }},
	{label: "Core API secret", sub: SubGeneral, impact: "changes the secret the panel reads the core's state with", restart: true, secret: true,
		value:  func(c config.Config) string { return c.Clash.Secret },
		revert: func(o *config.Config, b config.Config) { o.Clash.Secret = b.Clash.Secret }},
	{label: "sing-box binary", sub: SubGeneral, impact: "changes which sing-box program runs", interrupt: true, restart: true,
		value: func(c config.Config) string { return c.SingBox.Bin }, word: orWord("default"),
		revert: func(o *config.Config, b config.Config) { o.SingBox.Bin = b.SingBox.Bin }},
	{label: "sing-box config file", sub: SubGeneral, impact: "changes where the generated configuration is written", restart: true,
		value: func(c config.Config) string { return c.SingBox.Config }, word: orWord("default"),
		revert: func(o *config.Config, b config.Config) { o.SingBox.Config = b.SingBox.Config }},
	{label: "Data folder", sub: SubGeneral, impact: "changes where WayHop keeps its applied state and downloads", restart: true,
		value: func(c config.Config) string { return c.DataDir }, word: orWord("default"),
		revert: func(o *config.Config, b config.Config) { o.DataDir = b.DataDir }},
	// The fail-safe settings change no running service: they shape the next Test's window.
	{label: "Fail-safe check target", sub: SubGeneral, impact: "changes the address a Safe Test checks connectivity with",
		value: func(c config.Config) string { return c.FailSafe.Target }, word: orWord("1.1.1.1"),
		revert: func(o *config.Config, b config.Config) { o.FailSafe.Target = b.FailSafe.Target }},
	{label: "Fail-safe reboot", sub: SubGeneral, impact: "changes whether a failed Safe Test may reboot the router as a last resort",
		value:  func(c config.Config) string { return onOff(c.FailSafe.AutoReboot) },
		revert: func(o *config.Config, b config.Config) { o.FailSafe.AutoReboot = b.FailSafe.AutoReboot }},
}

func settingSpecFor(label string) *settingSpec {
	for i := range settingSpecs {
		if settingSpecs[i].label == label {
			return &settingSpecs[i]
		}
	}
	return nil
}

// diffSettings reports the reviewable settings. serveB/serveD say whether each side's DNS plane
// answers clients, which is when the DNS port is part of the configuration.
func diffSettings(b, d config.Config, serveB, serveD bool) []Change {
	var out []Change
	for i := range settingSpecs {
		sp := &settingSpecs[i]
		if sp.dnsPort && !(serveB && serveD) {
			continue
		}
		bv, dv := sp.value(b), sp.value(d)
		if bv == dv {
			continue
		}
		before, after := bv, dv
		switch {
		case sp.secret:
			before, after = secretTransition(bv, dv)
		case sp.render != nil:
			before, after = sp.render(b, d)
		case sp.word != nil:
			before, after = sp.word(bv), sp.word(dv)
		}
		c := Change{
			ID: "settings", ObjectType: "setting", ObjectName: sp.label, Action: ActionModified,
			Field: sp.label, Before: before, After: after, Subsystem: sp.sub, Source: "user",
			Impact: sp.impact, RequiresApply: true, RequiresServiceRestart: sp.restart,
			MayInterrupt: sp.interrupt, Rollbackable: true, Secret: sp.secret,
		}
		if sp.label == "Routing mode" {
			c.Warnings = append(c.Warnings, "switching routing mode rebuilds the datapath; verify connectivity inside the fail-safe window")
		}
		out = append(out, c)
	}
	return out
}

// overrideWord names a core override by the top-level keys it touches, never by its text: a
// prepended outbound carries a server's credentials.
func overrideWord(text string) string {
	if strings.TrimSpace(text) == "" {
		return "none"
	}
	o, err := generator.ParseCoreOverride(text)
	if err != nil || len(o.Keys()) == 0 {
		return "set"
	}
	return "touches " + strings.Join(o.Keys(), ", ")
}

// ---- small helpers ---------------------------------------------------------------------------

// relativeOrder ranks ss by position, counting ONLY the ids that also exist in other. Two states then
// compare on the same shared subset, so adding or deleting a list cannot fabricate a reorder for the
// untouched lists around it.
// sameStrings compares two feeds without building a joined copy of either: a routing list carries
// tens of thousands of prefixes, and this runs every time the review panel is opened.
// EffectiveRoutingMode is the routing mode a configuration runs in: the one chosen, or, with none
// chosen, tun when the legacy gateway switch is on and mixed otherwise. The same rule as the server's
// desiredRoutingMode, which the revision hashes (a server test holds the two together).
func EffectiveRoutingMode(c config.Config) string {
	if c.RoutingMode != "" {
		return c.RoutingMode
	}
	if c.Gateway {
		return "tun"
	}
	return "mixed"
}

func routingModeWord(c config.Config) string {
	if c.RoutingMode != "" {
		return c.RoutingMode
	}
	return "default (" + EffectiveRoutingMode(c) + ")"
}

// reviewURL renders a URL for a review row without what may be a credential in it: the userinfo is
// left out and every query value is replaced. A feed or probe URL is accepted with both
// (model.Validate takes any http(s) URL), and a provider's token in "?token=" or "user:pass@" was
// printed in full, the old one and the new one. Text that is not a URL with a host comes back as is.
func reviewURL(raw string) string {
	s := strings.TrimSpace(raw)
	scheme, rest, isURL := strings.Cut(s, "://")
	if !isURL {
		return s
	}
	u, err := url.Parse(s)
	// An address the parser refuses, or reads no userinfo from although an "@" stands in it, is
	// stored all the same (the feed check looks at the prefix) and is where a password with "#" or
	// "/" in it ends up: "https://user:pa#ss@host/". Nothing of it can be told apart, so none is shown.
	if err != nil || u.Host == "" || (u.User == nil && strings.Contains(rest, "@")) {
		return scheme + "://… (address not shown: it does not read as a URL)"
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		return s
	}
	out := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" {
		keys := make([]string, 0, 4)
		seen := map[string]bool{}
		for _, part := range strings.Split(u.RawQuery, "&") {
			k, _, _ := strings.Cut(part, "=")
			if k != "" && !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
		for i, k := range keys {
			if i == 0 {
				out += "?"
			} else {
				out += "&"
			}
			out += k + "=…"
		}
	}
	if u.Fragment != "" {
		out += "#…"
	}
	return out
}

// pluginOptsWord renders a plugin's option string ("mode=websocket;path=/x;host=h") with the values
// that are credentials replaced: the path of a WebSocket plugin is the same secret the Transport row
// hides, and a shadow-tls plugin carries its password here.
func pluginOptsWord(opts string) string {
	parts := strings.Split(opts, ";")
	for i, part := range parts {
		k, _, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "path", "password", "pass", "psk", "key", "token", "secret", "auth", "uuid":
			parts[i] = k + "=…"
		}
	}
	return strings.Join(parts, ";")
}

// sameWordEdited keeps a row readable when what changed is the part its words leave out: both sides
// then read the same, and the new one says it was edited.
func sameWordEdited(before, after string) (string, string) {
	if before == after {
		after += " (edited)"
	}
	return before, after
}

// sourceOrNone names a feed URL for a review row. An empty source is "none" rather than a blank
// cell, so removing a feed reads as a decision instead of a rendering gap.
func sourceOrNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}

// outboundOrDefault names the connection a download goes through. Empty means the ordinary path,
// which the panel calls Direct — printing "" would leave the operator guessing which it was.
func outboundOrDefault(s string) string {
	if strings.TrimSpace(s) == "" {
		return "direct"
	}
	return s
}

// refreshWord renders an auto-update interval in the units the panel offers it in. 0 is the daemon's
// default rather than "never", and saying "0 hours" would read as "constantly".
func refreshWord(h int) string {
	switch {
	case h <= 0:
		return "default"
	case h%24 == 0 && h > 24:
		return fmt.Sprintf("every %d days", h/24)
	case h == 24:
		return "daily"
	case h == 1:
		return "every hour"
	default:
		return fmt.Sprintf("every %d hours", h)
	}
}

// scopeWord renders which devices a list applies to. The group COUNT is carried because the mode
// alone ("only") does not say whether the last group was just removed, which would silently widen
// or narrow the list.
func scopeWord(mode string, groups []string) string {
	switch mode {
	case "only":
		return fmt.Sprintf("only %s", countWord(len(groups), "device group", "device groups"))
	case "except":
		return fmt.Sprintf("all except %s", countWord(len(groups), "device group", "device groups"))
	default:
		return "all devices"
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// movedPastRoutedList reports whether list id, itself not a block list, changed sides with another
// list that is not a block list either: the only reorder that changes which list wins. relBase and
// relDesired are relativeOrder's ranks. Judged by the outbound as saved; an outbound edited in the
// same sitting has a row of its own.
func movedPastRoutedList(id string, desired []model.RoutingList, relBase, relDesired map[string]int) bool {
	blocks := func(r model.RoutingList) bool { return strings.EqualFold(r.Outbound, model.OutboundBlock) }
	for _, r := range desired {
		if r.ID == id && blocks(r) {
			return false
		}
	}
	for _, r := range desired {
		ob, ok := relBase[r.ID]
		if !ok || r.ID == id || blocks(r) {
			continue
		}
		if (ob < relBase[id]) != (relDesired[r.ID] < relDesired[id]) {
			return true
		}
	}
	return false
}

// sharedRanks is relativeOrder for any collection, by id: the position of each id among those that
// are also in other.
func sharedRanks(ids, other []string) map[string]int {
	inOther := make(map[string]bool, len(other))
	for _, id := range other {
		inOther[id] = true
	}
	out, rank := make(map[string]int, len(ids)), 0
	for _, id := range ids {
		if !inOther[id] {
			continue
		}
		out[id] = rank
		rank++
	}
	return out
}

func relativeOrder(ss, other []model.RoutingList) map[string]int {
	inOther := make(map[string]bool, len(other))
	for _, r := range other {
		inOther[r.ID] = true
	}
	out, rank := make(map[string]int, len(ss)), 0
	for _, r := range ss {
		if !inOther[r.ID] {
			continue
		}
		out[r.ID] = rank
		rank++
	}
	return out
}

func nameOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func boolWord(b bool) string {
	if b {
		return "On"
	}
	return "Off"
}

func itoaOmitZero(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

func countWord(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// valueWord renders a non-secret param value for display, keeping it short and never nil-ish.
//
// STRUCTURED values are never rendered. A param can nest secrets that a top-level key check cannot
// see — the WireGuard "peers" param is a list of peer objects each carrying pre_shared_key, and
// fmt.Sprint on it would dump those keys verbatim into the diff (and into the undo response). Any
// non-scalar therefore reports only that it changed. Scalars (string/number/bool) are safe and
// remain fully visible, which is what makes a diff useful.
func valueWord(v any) string {
	if v == nil {
		return ""
	}
	if !isScalar(v) {
		return structuredValue
	}
	s := fmt.Sprint(v)
	if s == "<nil>" {
		return ""
	}
	return s
}

// addressesWord is the one list of a tunnel's settings shown as it is: its own addresses, which tell two
// files of a provider apart. Anything but a short list of texts stays a structuredValue.
func addressesWord(v any) string {
	var parts []string
	switch l := v.(type) {
	case []string:
		parts = l
	case []any:
		for _, e := range l {
			s, ok := e.(string)
			if !ok {
				return structuredValue
			}
			parts = append(parts, s)
		}
	default:
		return valueWord(v)
	}
	s := strings.Join(parts, ", ")
	if len(s) > 200 {
		return structuredValue
	}
	return s
}

// structuredValue is shown instead of a nested/complex param's contents (see valueWord).
const structuredValue = "(structured value)"

// isScalar reports whether v is a simple value safe to render verbatim in a diff.
func isScalar(v any) bool {
	switch v.(type) {
	case string, bool,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32, uint64,
		float32, float64, json.Number:
		return true
	}
	return false
}

// fieldLabel turns a params key into a human label ("peer_public_key" -> "Peer public key").
func fieldLabel(k string) string {
	s := strings.ReplaceAll(strings.TrimSpace(k), "_", " ")
	if s == "" {
		return k
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
