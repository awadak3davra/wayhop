package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"hash/fnv"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/changeset"
	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/store"
	"wayhop/internal/tgbot"
)

// tgconfig.go lets the owner's chat change the configuration (tgbot.Configurator). Every change goes
// through the handler or the save function the panel itself uses, so the chat gets the same checks, the
// same revisions and the same refusals, and has no way in that the panel does not have. What the panel
// asks a signed-in person for (its password, HTTPS, the bot's token and server, the API tokens) has no
// operation here at all.

// chatConfig is what the chats' changes keep in memory.
type chatConfig struct {
	mu      sync.Mutex
	imports map[string]chatImport // by ticket
	looks   []time.Time           // when the last hour's site checks ran
	journal []tgbot.JournalEntry  // oldest first
	read    bool                  // journal was read from its file
	torn    bool                  // and the file ends in a line a power cut broke
	latest  map[string]latestSeen // newest release of an engine that is not installed
}

// Access implements tgbot.Configurator.
func (b tgBackend) Access() tgbot.Access {
	t := b.s.Telegram()
	return tgbot.Access{Basic: t.Control == config.TelegramBasic, PIN: t.PINHash != "", Untrusted: !trustedAPIBase(t.APIBase)}
}

// trustedAPIBase says whether nobody on the way can read or forge what the Bot API server says: HTTPS, or
// plain HTTP to an address of this network. A name over plain HTTP could be answered by anybody.
func trustedAPIBase(base string) bool {
	if base = strings.TrimSpace(base); base == "" {
		return true
	}
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Scheme, "https") {
		return true
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

// CheckPIN implements tgbot.Configurator. The bot counts the misses.
func (b tgBackend) CheckPIN(_ context.Context, pin string) bool {
	hash := b.s.Telegram().PINHash
	return hash != "" && verifyPasswordRecord(pin, hash)
}

// mayChange is the daemon's own check of who asks, made again for every change: only an owner, in their
// own private chat, and only where the panel allows it.
func (b tgBackend) mayChange(who tgbot.Actor) error {
	if b.Access().Basic || b.s.store == nil {
		return tgbot.ErrDenied
	}
	return b.mayMaintain(who)
}

// mayMaintain is the same for the maintenance actions, which the panel's "basic" leaves to the owners.
func (b tgBackend) mayMaintain(who tgbot.Actor) error {
	if who.Chat <= 0 || who.User != who.Chat || b.Access().Untrusted {
		return tgbot.ErrDenied
	}
	for _, c := range b.s.Telegram().Chats {
		if c.ID == who.Chat && c.Role == config.TelegramOwner {
			return nil
		}
	}
	return tgbot.ErrDenied
}

// panelAnswer records what one of the panel's own handlers answers.
type panelAnswer struct {
	code   int
	header http.Header
	body   bytes.Buffer
}

func (a *panelAnswer) Header() http.Header { return a.header }
func (a *panelAnswer) WriteHeader(code int) {
	if a.code == 0 {
		a.code = code
	}
}
func (a *panelAnswer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(p)
}

// panelCall is a request to one of the panel's handlers.
type panelCall struct {
	id    string // the path's {id}
	rev   string // If-Match
	query url.Values
	body  any
}

// panel runs one of the panel's handlers for the chat and decodes a success into out.
func (b tgBackend) panel(ctx context.Context, h http.HandlerFunc, call panelCall, out any) error {
	raw, err := json.Marshal(call.body)
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "/?"+call.query.Encode(), bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.SetPathValue("id", call.id)
	if call.rev != "" {
		r.Header.Set("If-Match", `"`+call.rev+`"`)
	}
	a := &panelAnswer{header: http.Header{}}
	h(a, r)
	if err := chatRefusal(a.code, a.body.Bytes()); err != nil || out == nil {
		return err
	}
	return json.Unmarshal(a.body.Bytes(), out)
}

// chatRefusal is a handler's refusal as the bot tells it, nil for a success.
func chatRefusal(code int, body []byte) error {
	if code >= 200 && code < 300 {
		return nil
	}
	var said struct{ Error, Remedy string }
	_ = json.Unmarshal(body, &said)
	switch {
	case code == http.StatusPreconditionFailed || strings.HasPrefix(said.Error, "STALE_CONFIG"):
		return tgbot.ErrStale
	case code == http.StatusNotFound:
		return tgbot.ErrGone
	case said.Error == "":
		return errors.New("the router refused the request")
	}
	return &tgbot.DaemonError{Message: chatWords(said.Error), Remedy: chatWords(said.Remedy)}
}

// saveRefusal is chatRefusal for the save functions that answer with a value.
func saveRefusal(code int, out any) error {
	if code == http.StatusOK {
		return nil
	}
	raw, _ := json.Marshal(out)
	return chatRefusal(code, raw)
}

var chatSecrets = []struct {
	at   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(\w[\w+.-]*://)[^/@\s]+@`), "$1…@"},
	{regexp.MustCompile(`(?i)([?&](?:pass(?:word)?|pwd|psk|secret|token|auth|key|sid|pbk|servicename|obfs(?:-?password)?)=)[^&\s#]+`), "$1…"},
	{regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`), "…"},
	{regexp.MustCompile(`[A-Za-z0-9+/=_-]{24,}`), "…"},
}

// chatWords is a sentence of the daemon without anything that could be a credential: a chat's history is
// kept by Telegram, and an error can quote the line of a file it could not read.
func chatWords(s string) string {
	s = redactSubscriptionError(s)
	for _, x := range chatSecrets {
		s = x.at.ReplaceAllString(s, x.with)
	}
	return s
}

func chatWordsAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, chatWords(s))
		}
	}
	return out
}

// objectRev is a revision for what the store keeps none of.
func objectRev(v any) string {
	raw, _ := json.Marshal(v)
	h := fnv.New64a()
	_, _ = h.Write(raw)
	return strconv.FormatUint(h.Sum64(), 36)
}

// routeTo names an outbound; "" is the ordinary way out.
func routeTo(p *model.Profile, id string) tgbot.RouteTo {
	if g := p.GroupByID(id); g != nil {
		return tgbot.RouteTo{ID: g.ID, Name: nameOrID(g.Name, g.ID), Kill: g.KillSwitch}
	}
	if e := p.EndpointByID(id); e != nil {
		return tgbot.RouteTo{ID: e.ID, Name: exitName(e)}
	}
	if id == "" || id == model.OutboundDirect || id == model.OutboundBlock {
		return tgbot.RouteTo{ID: cmp.Or(id, model.OutboundDirect)}
	}
	return tgbot.RouteTo{ID: id, Name: id}
}

// defaultRule is the rule that says where everything else goes, nil when nothing says it.
func defaultRule(p *model.Profile) *model.Rule {
	for i := range p.Rules {
		if p.Rules[i].Default && !p.Rules[i].Disabled {
			return &p.Rules[i]
		}
	}
	return nil
}

func defaultOutbound(p *model.Profile) string {
	if r := defaultRule(p); r != nil && r.Outbound != "" {
		return r.Outbound
	}
	return model.OutboundDirect
}

// groupMode is the panel's word for a group's type, and back.
func groupMode(t model.GroupType) string {
	switch t {
	case model.GroupFallback:
		return tgbot.ModeOrder
	case model.GroupSelector:
		return tgbot.ModeManual
	}
	return tgbot.ModeFastest
}

func groupTypeOf(mode string) (model.GroupType, error) {
	switch mode {
	case tgbot.ModeFastest:
		return model.GroupURLTest, nil
	case tgbot.ModeOrder:
		return model.GroupFallback, nil
	case tgbot.ModeManual:
		return model.GroupSelector, nil
	}
	return "", errors.New("unknown group type")
}

// Config implements tgbot.Configurator.
func (b tgBackend) Config(ctx context.Context) tgbot.ConfigView {
	s := b.s
	if s.store == nil {
		return tgbot.ConfigView{}
	}
	p := s.store.Profile()
	ch := b.changes()
	v := tgbot.ConfigView{Known: true, Pending: ch.Pending, Applied: ch.Known && !ch.Never,
		Core: s.singbox != nil && s.singbox.Available()}
	used := map[string][]string{}
	uses := func(id, name string) {
		if id != "" && !slices.Contains(used[id], name) {
			used[id] = append(used[id], name)
		}
	}
	for i := range p.Groups {
		for _, m := range p.Groups[i].Members {
			uses(m, nameOrID(p.Groups[i].Name, p.Groups[i].ID))
		}
	}
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		for _, id := range append([]string{rl.Outbound}, rl.Candidates...) {
			uses(id, nameOrID(rl.Name, rl.ID))
		}
		v.Lists = append(v.Lists, tgbot.ListItem{ID: rl.ID, Name: nameOrID(rl.Name, rl.ID), Enabled: rl.Enabled, Via: routeTo(&p, rl.Outbound),
			Own: rl.Manual, OwnTotal: len(rl.Manual), Feed: rl.Source != "" || rl.CIDRSource != "" || rl.DomainSource != "",
			Loaded: len(rl.CIDRCache) + len(rl.DomainCache), Devices: rl.ScopeMode != "" && rl.ScopeMode != "all", Rev: model.RoutingListRev(*rl)})
	}
	for i := range p.Endpoints {
		e := &p.Endpoints[i]
		it := tgbot.ConnItem{ID: e.ID, Name: exitName(e), Kind: string(e.Protocol), Server: endpointHostPort(e), Enabled: e.Enabled,
			FromSub: e.Origin != "", NeedsCore: e.Engine == model.EngineSingBox, UsedBy: used[e.ID], Rev: model.EndpointRev(*e)}
		if !e.Enabled {
			it.Problem = chatWords(b.enableProblem(ctx, *e))
		}
		v.Conns = append(v.Conns, it)
	}
	for i := range p.Groups {
		g := &p.Groups[i]
		it := tgbot.GroupItem{ID: g.ID, Name: nameOrID(g.Name, g.ID), Mode: groupMode(g.Type), Kill: g.KillSwitch, UsedBy: used[g.ID], Rev: model.GroupRev(*g)}
		for _, m := range g.Members {
			it.Members = append(it.Members, routeTo(&p, m))
		}
		v.Groups = append(v.Groups, it)
	}
	v.Default, v.DefRev = routeTo(&p, defaultOutbound(&p)), objectRev(defaultRule(&p))
	v.DNS = dnsItem(&p)
	return v
}

func endpointHostPort(e *model.Endpoint) string {
	host := e.ServerAddress()
	if host == "" || e.Port == 0 {
		return host
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(e.Port)
}

// enableProblem is why e could not be switched on here, "" when it can.
func (b tgBackend) enableProblem(ctx context.Context, e model.Endpoint) string {
	e.Enabled = true
	if _, msg := b.s.gateEndpoint(ctx, e); msg != "" {
		return msg
	}
	if msg := model.EndpointParamProblem(&e); msg != "" {
		return msg
	}
	return model.RealityKeyProblem(&e)
}

// dnsItem is the DNS page in a few words: the resolver that answers what no rule names.
func dnsItem(p *model.Profile) tgbot.DNSItem {
	it := tgbot.DNSItem{Rev: objectRev(p.DNS)}
	for _, x := range dnsPresets {
		if x.Server != "" {
			it.Offers = append(it.Offers, tgbot.DNSOffer{ID: dnsOfferID(x), Name: x.Name, Note: x.Note})
		}
	}
	if p.DNS == nil {
		return it
	}
	it.On, it.LeakProof = p.DNS.Enabled, p.DNS.LeakProof
	for _, srv := range p.DNS.Servers {
		if srv.Tag != p.DNS.Final {
			continue
		}
		it.Provider = cmp.Or(srv.Server, srv.Type)
		for _, x := range dnsPresets {
			if x.Type == srv.Type && x.Server == srv.Server {
				it.Provider = x.Name
			}
		}
		if srv.Detour != "" {
			it.Via = routeTo(p, srv.Detour).Name
		}
	}
	return it
}

func dnsOfferID(x dnsPreset) string { return x.Type + ":" + x.Server }

// chatPopular is the panel's order of the lists most people take (RL_POPULAR in page-routing.js).
var chatPopular = []string{"svc-youtube", "svc-telegram", "cidr-telegram", "svc-meta", "cidr-meta", "svc-discord",
	"cidr-discord", "svc-discord-voice", "svc-twitter", "cidr-twitter", "svc-tiktok", "svc-ai", "svc-telegram-calls",
	"svc-google-meet", "cidr-google-meet", "svc-roblox", "cidr-roblox", "svc-netflix", "svc-spotify", "ru-bundle", "cidr-antifilter"}

// Catalog implements tgbot.Configurator.
func (b tgBackend) Catalog(context.Context) []tgbot.Preset {
	var p model.Profile
	if b.s.store != nil {
		p = b.s.store.Profile()
	}
	var out []tgbot.Preset
	for _, x := range routingPresetsFor(b.s.detectedPlatform()) {
		out = append(out, tgbot.Preset{ID: x.ID, Name: x.Name, Category: x.Category, Note: x.Description, Suggest: x.Suggest,
			NeedsCore: x.RequiresCore, Added: presetAdded(&p, x), Popular: slices.Index(chatPopular, x.ID) + 1})
	}
	return out
}

// presetAdded says whether a list already takes its entries from x's source.
func presetAdded(p *model.Profile, x model.RoutingPreset) bool {
	for i := range p.RoutingLists {
		rl := &p.RoutingLists[i]
		if x.Source != "" && rl.Source == x.Source || x.CIDRSource != "" && rl.CIDRSource == x.CIDRSource ||
			x.DomainSource != "" && rl.DomainSource == x.DomainSource {
			return true
		}
	}
	return false
}

// freeName is name, numbered when something is called that already.
func freeName(name string, taken func(string) bool) string {
	name = strings.TrimSpace(name)
	out := name
	for n := 2; taken(strings.ToLower(out)); n++ {
		out = name + " " + strconv.Itoa(n)
	}
	return out
}

func listNameTaken(p *model.Profile) func(string) bool {
	return func(name string) bool {
		return slices.ContainsFunc(p.RoutingLists, func(l model.RoutingList) bool { return strings.ToLower(strings.TrimSpace(l.Name)) == name })
	}
}

func groupNameTaken(p *model.Profile) func(string) bool {
	return func(name string) bool {
		return slices.ContainsFunc(p.Groups, func(g model.Group) bool { return strings.ToLower(strings.TrimSpace(g.Name)) == name })
	}
}

// freeID is an id no object of the profile has: saving under a taken one would replace that object.
func freeID(p *model.Profile, base string) string {
	taken := func(id string) bool {
		return p.EndpointByID(id) != nil || p.GroupByID(id) != nil || p.RoutingListByID(id) != nil ||
			slices.ContainsFunc(p.Rules, func(r model.Rule) bool { return r.ID == id }) ||
			slices.ContainsFunc(p.DeviceGroups, func(g model.DeviceGroup) bool { return g.ID == id })
	}
	id := base
	for n := 2; taken(id); n++ {
		id = base + "-" + strconv.Itoa(n)
	}
	return id
}

// checkVia refuses a destination that is none, or a connection that is off.
func checkVia(p *model.Profile, id string) error {
	if id == model.OutboundDirect || id == model.OutboundBlock || p.GroupByID(id) != nil {
		return nil
	}
	e := p.EndpointByID(id)
	if e == nil {
		return tgbot.ErrGone
	}
	if !e.Enabled {
		return &tgbot.DaemonError{Message: "this connection is switched off: switch it on first"}
	}
	return nil
}

// Change implements tgbot.Configurator.
func (b tgBackend) Change(ctx context.Context, who tgbot.Actor, c tgbot.Change) (tgbot.Changed, error) {
	if err := b.mayChange(who); err != nil {
		return tgbot.Changed{}, err
	}
	p := b.s.store.Profile()
	if !c.Strong && b.weakens(&p, c) {
		return tgbot.Changed{}, tgbot.ErrWeakens
	}
	switch op := string(c.Op); {
	case c.Op == tgbot.OpAdopt:
		return b.adoptTunnel(ctx, &p, c)
	case strings.HasPrefix(op, "conn."):
		return b.changeConn(ctx, &p, c)
	case strings.HasPrefix(op, "list."):
		return b.changeList(ctx, &p, c)
	case strings.HasPrefix(op, "group."):
		return b.changeGroup(ctx, &p, c)
	case strings.HasPrefix(op, "dns."):
		return b.changeDNS(ctx, c)
	case c.Op == tgbot.OpDefault:
		return b.changeDefault(c)
	case c.Op == tgbot.OpSite:
		return b.changeSite(who, c)
	case c.Op == tgbot.OpUndo, c.Op == tgbot.OpUndoAll:
		return b.undo(ctx, c)
	}
	return tgbot.Changed{}, tgbot.ErrDenied
}

// maxChatName bounds a name typed in the chat.
const maxChatName = 64

// inUse names what keeps id from being deleted or switched off, nil when nothing does.
func inUse(p *model.Profile, id string, by []store.EndpointDependent) error {
	if len(by) == 0 {
		return nil
	}
	e := &tgbot.InUseError{Name: routeTo(p, id).Name}
	def := defaultRule(p)
	for _, x := range by {
		switch {
		case x.Kind == "rule" && def != nil && def.ID == x.ID:
			e.Rest = true
		case x.Kind == "dns_detour":
			e.DNS = true
		case !slices.Contains(e.By, nameOrID(x.Name, x.ID)):
			e.By = append(e.By, nameOrID(x.Name, x.ID))
		}
	}
	return e
}

func (b tgBackend) changeConn(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	have := p.EndpointByID(c.ID)
	if have == nil {
		return tgbot.Changed{}, tgbot.ErrGone
	}
	rev := model.EndpointRev(*have)
	if c.Rev != "" && c.Rev != rev {
		return tgbot.Changed{}, tgbot.ErrStale
	}
	e, done := *have, tgbot.Changed{ID: have.ID, Name: exitName(have)}
	switch c.Op {
	case tgbot.OpConnDelete:
		if err := inUse(p, c.ID, b.s.store.EndpointDependents(c.ID)); err != nil {
			return tgbot.Changed{}, err
		}
		return done, b.panel(ctx, b.s.handleDeleteEndpoint, panelCall{id: c.ID}, nil)
	case tgbot.OpConnOn, tgbot.OpConnOff:
		if c.Op == tgbot.OpConnOff {
			if err := inUse(p, c.ID, b.s.store.EndpointDisableBlockers(c.ID)); err != nil {
				return tgbot.Changed{}, err
			}
		}
		if e.Enabled = c.Op == tgbot.OpConnOn; !e.Enabled {
			ctx = context.WithValue(ctx, dropHoldsKey{}, true) // switched off by hand, as handlePatchEndpoint
		}
	case tgbot.OpConnRename:
		name := strings.TrimSpace(c.Value)
		if name == "" || len([]rune(name)) > maxChatName || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return tgbot.Changed{}, &tgbot.DaemonError{Message: "a name is 1 to 64 characters on one line"}
		}
		e.Name, done.Name = name, name
	default:
		return tgbot.Changed{}, tgbot.ErrDenied
	}
	code, out := b.s.saveEndpoint(ctx, e, url.Values{}, store.At(rev))
	return done, saveRefusal(code, out)
}

func (b tgBackend) adoptTunnel(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	var e model.Endpoint
	if err := b.panel(ctx, b.s.handleVPNAdopt, panelCall{body: map[string]string{"iface": c.ID}}, &e); err != nil {
		return tgbot.Changed{}, err
	}
	return tgbot.Changed{ID: e.ID, Name: exitName(&e)}, nil
}

func (b tgBackend) saveList(ctx context.Context, rl model.RoutingList, rev string) (tgbot.Changed, error) {
	var out struct {
		Unmatchable []string `json:"unmatchable_entries"`
	}
	err := b.panel(ctx, b.s.handleUpsertRoutingList, panelCall{rev: rev, body: rl}, &out)
	return tgbot.Changed{ID: rl.ID, Name: nameOrID(rl.Name, rl.ID)}, err
}

func (b tgBackend) changeList(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	switch c.Op {
	case tgbot.OpListNew:
		return b.newList(ctx, p, c)
	case tgbot.OpListPreset:
		return b.addPreset(ctx, p, c)
	}
	have := p.RoutingListByID(c.ID)
	if have == nil {
		return tgbot.Changed{}, tgbot.ErrGone
	}
	rev := model.RoutingListRev(*have)
	if c.Rev != "" && c.Rev != rev {
		return tgbot.Changed{}, tgbot.ErrStale
	}
	rl, done := *have, tgbot.Changed{ID: have.ID, Name: nameOrID(have.Name, have.ID)}
	switch c.Op {
	case tgbot.OpListDelete:
		return done, b.panel(ctx, b.s.handleDeleteRoutingList, panelCall{id: c.ID}, nil)
	case tgbot.OpListFetch:
		notes, err := b.fetchList(ctx, c.ID)
		done.Notes = notes
		return done, err
	case tgbot.OpListOn, tgbot.OpListOff:
		rl.Enabled = c.Op == tgbot.OpListOn
	case tgbot.OpListVia:
		if err := checkVia(p, c.Value); err != nil {
			return tgbot.Changed{}, err
		}
		// One destination was chosen, so the list no longer picks among several.
		rl.Outbound, rl.Candidates, rl.Fastest = c.Value, nil, nil
	case tgbot.OpListAdd:
		rl.Manual = slices.Clone(have.Manual)
		for _, s := range c.Values {
			if s = strings.TrimSpace(s); s != "" && !slices.Contains(rl.Manual, s) {
				rl.Manual = append(rl.Manual, s)
				done.Count++
			}
		}
		if done.Count == 0 {
			return done, nil
		}
	case tgbot.OpListDrop:
		i := slices.Index(have.Manual, c.Value)
		if i < 0 {
			return tgbot.Changed{}, tgbot.ErrGone
		}
		rl.Manual = slices.Delete(slices.Clone(have.Manual), i, i+1)
	default:
		return tgbot.Changed{}, tgbot.ErrDenied
	}
	if _, err := b.saveList(ctx, rl, rev); err != nil {
		return tgbot.Changed{}, err
	}
	return done, nil
}

func (b tgBackend) newList(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	if err := checkVia(p, c.Value); err != nil {
		return tgbot.Changed{}, err
	}
	if len(c.Values) == 0 || strings.TrimSpace(c.Name) == "" {
		return tgbot.Changed{}, &tgbot.DaemonError{Message: "a list needs a name and at least one site"}
	}
	name := freeName(c.Name, listNameTaken(p))
	done, err := b.saveList(ctx, model.RoutingList{ID: freeID(p, listID(name)), Name: name, Manual: c.Values, Outbound: c.Value, Enabled: true}, "")
	done.Count = len(c.Values)
	return done, err
}

func listID(name string) string { return strings.TrimSuffix("list-"+slug(name), "-") }

// addPreset adds a ready-made list as the panel's catalogue does, and loads it. A source that does not
// answer now is loaded by the list's own schedule: the list stays, and that is said.
func (b tgBackend) addPreset(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	presets := routingPresetsFor(b.s.detectedPlatform())
	i := slices.IndexFunc(presets, func(x model.RoutingPreset) bool { return x.ID == c.ID })
	if i < 0 {
		return tgbot.Changed{}, tgbot.ErrGone
	}
	x := presets[i]
	if presetAdded(p, x) {
		return tgbot.Changed{}, &tgbot.DaemonError{Message: "this list is already added"}
	}
	if x.RequiresCore && (b.s.singbox == nil || !b.s.singbox.Available()) {
		return tgbot.Changed{}, &tgbot.DaemonError{Message: "this list needs sing-box, which is not installed: add it on the Components page first"}
	}
	if err := checkVia(p, c.Value); err != nil {
		return tgbot.Changed{}, err
	}
	rl := model.RoutingList{ID: freeID(p, x.ID), Name: freeName(cmp.Or(c.Name, x.Name), listNameTaken(p)), Source: x.Source, CIDRSource: x.CIDRSource,
		DomainSource: x.DomainSource, Outbound: c.Value, RefreshHours: x.RefreshHours, Enabled: true}
	if x.Source != "" {
		rl.Format = x.Format
	}
	done, err := b.saveList(ctx, rl, "")
	if err != nil || rl.CIDRSource == "" && rl.DomainSource == "" {
		return done, err
	}
	if done.Notes, err = b.fetchList(ctx, rl.ID); err != nil {
		done.Notes = append(done.Notes, "The list is saved; its source did not answer and is asked again later.")
	}
	if now := b.s.store.Profile(); now.RoutingListByID(rl.ID) != nil {
		got := now.RoutingListByID(rl.ID)
		done.Count = len(got.CIDRCache) + len(got.DomainCache)
	}
	return done, nil
}

// fetchList loads a list's source now. An error means that nothing came.
func (b tgBackend) fetchList(ctx context.Context, id string) (notes []string, err error) {
	var out struct{ Errors []string }
	if err := b.panel(ctx, b.s.handleRoutingRefresh, panelCall{body: map[string]string{"id": id}}, &out); err != nil {
		return nil, err
	}
	if len(out.Errors) > 0 {
		return nil, &tgbot.DaemonError{Message: chatWords(out.Errors[0])}
	}
	return nil, nil
}

func (b tgBackend) saveGroup(ctx context.Context, g model.Group, rev string) (tgbot.Changed, error) {
	err := b.panel(ctx, b.s.handleUpsertGroup, panelCall{rev: rev, body: g}, nil)
	return tgbot.Changed{ID: g.ID, Name: nameOrID(g.Name, g.ID)}, err
}

func (b tgBackend) changeGroup(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	if c.Op == tgbot.OpGroupNew {
		return b.newGroup(ctx, p, c)
	}
	have := p.GroupByID(c.ID)
	if have == nil {
		return tgbot.Changed{}, tgbot.ErrGone
	}
	rev := model.GroupRev(*have)
	if c.Rev != "" && c.Rev != rev {
		return tgbot.Changed{}, tgbot.ErrStale
	}
	g := *have
	switch c.Op {
	case tgbot.OpGroupDel:
		if err := inUse(p, c.ID, b.s.store.GroupDeleteBlockers(c.ID)); err != nil {
			return tgbot.Changed{}, err
		}
		done := tgbot.Changed{ID: have.ID, Name: nameOrID(have.Name, have.ID)}
		return done, b.panel(ctx, b.s.handleDeleteGroup, panelCall{id: c.ID}, nil)
	case tgbot.OpGroupAdd:
		if p.EndpointByID(c.Value) == nil { // connections only: "direct" in a group is a way out past the tunnels
			return tgbot.Changed{}, tgbot.ErrGone
		}
		if !slices.Contains(g.Members, c.Value) {
			g.Members = append(slices.Clone(g.Members), c.Value)
		}
	case tgbot.OpGroupDrop:
		i := slices.Index(g.Members, c.Value)
		if i < 0 {
			return tgbot.Changed{}, tgbot.ErrGone
		}
		if len(g.Members) == 1 {
			return tgbot.Changed{}, &tgbot.DaemonError{Message: "Pick at least one member"}
		}
		g.Members = slices.Delete(slices.Clone(g.Members), i, i+1)
	case tgbot.OpGroupMode:
		t, err := groupTypeOf(c.Value)
		if err != nil {
			return tgbot.Changed{}, err
		}
		if g.Type = t; t != model.GroupURLTest {
			g.ElectionMode = "" // what the fastest group measures by
		}
		if t != model.GroupFallback && g.Test != nil && g.Test.FailbackMin != 0 {
			test := *g.Test
			test.FailbackMin = 0
			g.Test = &test
		}
	case tgbot.OpGroupKill:
		g.KillSwitch = c.Value == "on"
	default:
		return tgbot.Changed{}, tgbot.ErrDenied
	}
	return b.saveGroup(ctx, g, rev)
}

// newGroupTest is how a new group checks its members, as the panel's own dialog starts one.
func newGroupTest() *model.Health {
	return &model.Health{URL: "http://cp.cloudflare.com/generate_204", Interval: 60, Tolerance: 50}
}

func (b tgBackend) newGroup(ctx context.Context, p *model.Profile, c tgbot.Change) (tgbot.Changed, error) {
	t, err := groupTypeOf(c.Value)
	if err != nil {
		return tgbot.Changed{}, err
	}
	if len(c.Values) == 0 || strings.TrimSpace(c.Name) == "" {
		return tgbot.Changed{}, &tgbot.DaemonError{Message: "Pick at least one member"}
	}
	for _, id := range c.Values {
		if e := p.EndpointByID(id); e == nil || !e.Enabled {
			return tgbot.Changed{}, tgbot.ErrStale
		}
	}
	name := freeName(c.Name, groupNameTaken(p))
	return b.saveGroup(ctx, model.Group{ID: freeID(p, strings.TrimSuffix("grp-"+slug(name), "-")), Name: name, Type: t, Members: c.Values,
		Test: newGroupTest(), InterruptOnSwitch: t != model.GroupSelector}, "")
}

// changeDefault sends everything no list names through another way.
func (b tgBackend) changeDefault(c tgbot.Change) (tgbot.Changed, error) {
	var refused error
	var done tgbot.Changed
	err := b.s.store.Reconcile(func(p *model.Profile) bool {
		cur := defaultRule(p)
		if c.Rev != "" && objectRev(cur) != c.Rev {
			refused = tgbot.ErrStale
			return false
		}
		if refused = checkVia(p, c.Value); refused != nil {
			return false
		}
		if !c.Strong && b.weakens(p, c) { // the profile may be another one since Change looked
			refused = tgbot.ErrWeakens
			return false
		}
		done = tgbot.Changed{ID: c.Value, Name: routeTo(p, c.Value).Name}
		if cur != nil {
			if cur.Outbound == c.Value {
				return false
			}
			rules := slices.Clone(p.Rules)
			for i := range rules {
				if rules[i].ID == cur.ID {
					rules[i].Outbound = c.Value
				}
			}
			p.Rules = rules
			return true
		}
		if c.Value == model.OutboundDirect {
			return false // what no rule says already
		}
		p.Rules = append(slices.Clone(p.Rules), model.Rule{ID: freeID(p, "default"), Default: true, Outbound: c.Value})
		return true
	})
	return done, cmp.Or(refused, err)
}

func (b tgBackend) changeDNS(ctx context.Context, c tgbot.Change) (tgbot.Changed, error) {
	p, gen := b.s.store.Snapshot()
	if c.Rev != "" && c.Rev != objectRev(p.DNS) {
		return tgbot.Changed{}, tgbot.ErrStale
	}
	var next model.DNSSettings
	if p.DNS != nil {
		next = *p.DNS
		next.Servers = slices.Clone(p.DNS.Servers)
	}
	var done tgbot.Changed
	switch c.Op {
	case tgbot.OpDNSOff:
		if p.DNS == nil || !p.DNS.Enabled {
			return done, nil
		}
		next.Enabled = false
	case tgbot.OpDNSLeak:
		if p.DNS == nil {
			return done, tgbot.ErrGone
		}
		next.LeakProof = c.Value == "on"
	case tgbot.OpDNSUse:
		i := slices.IndexFunc(dnsPresets, func(x dnsPreset) bool { return x.Server != "" && dnsOfferID(x) == c.Value })
		if i < 0 {
			return done, tgbot.ErrGone
		}
		done.Name = dnsPresets[i].Name
		next = withDNSProvider(&p, next, dnsPresets[i])
	default:
		return done, tgbot.ErrDenied
	}
	return done, b.panel(ctx, b.s.handleSetDNS, panelCall{rev: strconv.FormatUint(gen, 10), body: next}, nil)
}

// withDNSProvider is cur answering by x: the resolver every unnamed query goes to is x's, by the way it
// went before, and the rules, the other resolvers and the leak protection stay. With no DNS set up it is
// the panel's own secure default, with x in it.
func withDNSProvider(p *model.Profile, cur model.DNSSettings, x dnsPreset) model.DNSSettings {
	put := func(srv *model.DNSServer) {
		srv.Type, srv.Server, srv.ServerPort, srv.Path, srv.SNI, srv.DomainResolver, srv.Enabled = x.Type, x.Server, x.ServerPort, x.Path, "", "", true
	}
	if len(cur.Servers) == 0 {
		next := *secureDNSTemplate(p)
		for i := range next.Servers {
			srv := &next.Servers[i]
			switch {
			case srv.Tag == next.Final:
				put(srv)
			case srv.Server == x.Server: // the spare is another provider, or it spares nothing
				srv.Server = "1.1.1.1"
			}
		}
		return next
	}
	cur.Enabled = true
	for i := range cur.Servers {
		srv := &cur.Servers[i]
		if srv.Tag == cur.Final && srv.Type != "local" && srv.Type != "fakeip" && srv.Endpoint == "" {
			put(srv)
			return cur
		}
	}
	srv := model.DNSServer{Tag: "dns_secure", Detour: dnsDetour(p)}
	put(&srv)
	if i := slices.IndexFunc(cur.Servers, func(s model.DNSServer) bool { return s.Tag == srv.Tag }); i >= 0 {
		cur.Servers[i] = srv
	} else {
		cur.Servers = append(cur.Servers, srv)
	}
	cur.Final = srv.Tag
	return cur
}

func siteKey(site string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(site)), "www.")
}

// changeSite sends one site another way: through the owner's own list for that way, which is made when
// there is none and stands before every list that would take the site first.
func (b tgBackend) changeSite(who tgbot.Actor, c tgbot.Change) (tgbot.Changed, error) {
	site := siteKey(c.ID)
	if !validRouteHintKey(site) {
		return tgbot.Changed{}, tgbot.ErrBadTarget
	}
	var refused error
	var done tgbot.Changed
	err := b.s.store.Reconcile(func(p *model.Profile) bool {
		if refused = checkVia(p, c.Value); refused != nil {
			return false
		}
		if !c.Strong && b.weakens(p, c) {
			refused = tgbot.ErrWeakens
			return false
		}
		to := routeTo(p, c.Value)
		var list string
		if list, refused = routeSite(p, site, c.Value, tgbot.SiteListName(who.Lang, to)); refused != nil {
			return false
		}
		done = tgbot.Changed{ID: list, Name: site}
		return true
	})
	return done, cmp.Or(refused, err)
}

// routeSite puts site into a list that goes to, and returns that list's id. name is the name of a new one.
func routeSite(p *model.Profile, site, to, name string) (string, error) {
	cands, _ := traceCandidates(site, nil, p, nil)
	if len(cands) > 0 && cands[0].Kind == "rule" && cands[0].Outbound != to {
		return "", &tgbot.DaemonError{Message: "a rule on the Routing page sends this site elsewhere, and rules come before lists: change it there"}
	}
	lists := slices.Clone(p.RoutingLists)
	at := -1
	for i := range lists {
		l := &lists[i]
		if l.Outbound == to {
			if at < 0 && ownList(*l) {
				at = i
			}
			continue
		}
		if j := slices.Index(l.Manual, site); j >= 0 && l.ScopeMode == "" { // it moves from the list it was put in by hand
			l.Manual = slices.Delete(slices.Clone(l.Manual), j, j+1)
		}
	}
	mine := model.RoutingList{Outbound: to, Enabled: true}
	if at >= 0 {
		mine = lists[at]
		lists = slices.Delete(lists, at, at+1)
	} else {
		mine.Name = freeName(name, listNameTaken(p))
		mine.ID = freeID(p, listID(mine.Name))
		at = len(lists)
	}
	if !slices.Contains(mine.Manual, site) {
		mine.Manual = append(slices.Clone(mine.Manual), site)
	}
	// The first list that names a site has it. A list filled from a source may hold any site.
	for i := range lists[:at] {
		l := lists[i]
		takes := l.Source != "" || l.CIDRSource != "" || l.DomainSource != ""
		if domains, _ := splitInline(l.Manual); !takes {
			takes = matchDomainIP(site, nil, domains, domains, nil) != ""
		}
		if l.Enabled && l.Outbound != to && takes {
			at = i
			break
		}
	}
	p.RoutingLists = slices.Insert(lists, at, mine)
	return mine.ID, nil
}

// ownList says whether l is a plain list of the owner's own entries, for every device.
func ownList(l model.RoutingList) bool {
	return l.Enabled && l.Source == "" && l.CIDRSource == "" && l.DomainSource == "" && (l.ScopeMode == "" || l.ScopeMode == "all") &&
		len(l.Candidates) == 0 && l.Fastest == nil && l.TLSFragment == "" && !l.OwnDNS && !l.FakeIP
}

// chatKinds are the change review's object types as the bot names them.
var chatKinds = map[string]string{"endpoint": "endpoint", "group": "group", "routing_list": "list", "rule": "rule", "device_group": "setting", "dns": "setting", "setting": "setting"}

// PendingChanges implements tgbot.Configurator.
func (b tgBackend) PendingChanges(context.Context) ([]tgbot.PendingChange, error) {
	if b.s.store == nil {
		return nil, tgbot.ErrUnavailable
	}
	desired, err := b.s.captureDesiredSnapshot()
	if err != nil {
		return nil, tgbot.ErrBusy
	}
	base := b.s.appliedBaseline()
	plan := b.s.planChanges(desired, base)
	if !plan.BaselineAvailable || base == nil {
		return nil, nil
	}
	rows := pendingRows(plan.Changes)
	for i := range rows {
		rows[i].Rev = undoRev(base.Rev, desired.DesiredRev)
	}
	return rows, nil
}

// pendingRows gathers the review's rows by object: a row per field reads as a wall of text in a chat.
// The id carries the kind and, for a setting, the field: together they name one Undo.
func pendingRows(changes []changeset.Change) []tgbot.PendingChange {
	var out []tgbot.PendingChange
	at := map[string]int{}
	for _, ch := range changes {
		kind := chatKinds[ch.ObjectType]
		if kind == "" || ch.Source == "external" { // the update's own row, and what a source brought by itself
			continue
		}
		id := ch.ObjectType + "|" + ch.ID
		if ch.ObjectType == "setting" {
			id += "|" + ch.Field
		}
		i, seen := at[id]
		if !seen {
			i = len(out)
			at[id] = i
			row := tgbot.PendingChange{ID: id, Kind: kind, Name: ch.ObjectName, What: "changed", CanUndo: true}
			switch ch.Action {
			case changeset.ActionAdded:
				row.What = "added"
			case changeset.ActionRemoved:
				row.What = "removed"
			}
			out = append(out, row)
		}
		row := &out[i]
		if ch.UndoBlocked != "" {
			row.CanUndo = false
		}
		if ch.Field == "" || row.What != "changed" {
			continue
		}
		row.Before, row.After = "", ""
		if row.Fields = append(row.Fields, ch.Field); len(row.Fields) == 1 && !ch.Secret {
			row.Before, row.After = chatWords(ch.Before), chatWords(ch.After)
		}
	}
	return out
}

// undoRev names what the rows of the change list were made from: what runs, and what is saved.
func undoRev(applied, saved string) string { return applied + "/" + saved }

func (b tgBackend) undo(ctx context.Context, c tgbot.Change) (tgbot.Changed, error) {
	req, ok := undoRequest(c)
	if !ok {
		return tgbot.Changed{}, tgbot.ErrGone
	}
	// Applied since, another row may stand under the same name; saved since, "Undo everything" would take
	// along edits of the panel that this chat never showed.
	applied, saved, _ := strings.Cut(c.Rev, "/")
	if base := b.s.appliedBaseline(); applied != "" && base != nil && base.Rev != applied {
		return tgbot.Changed{}, tgbot.ErrStale
	}
	if saved != "" {
		now, err := b.s.captureDesiredSnapshot()
		if err != nil {
			return tgbot.Changed{}, tgbot.ErrBusy
		}
		if now.DesiredRev != saved {
			return tgbot.Changed{}, tgbot.ErrStale
		}
	}
	body := struct {
		changeset.UndoRequest
		BaselineRev string `json:"baseline_rev,omitempty"`
	}{req, applied}
	return tgbot.Changed{Name: c.Name}, b.panel(ctx, b.s.handleChangeSetUndo, panelCall{body: body}, nil)
}

// undoRequest is the panel's request for an undo. An id is what pendingRows made it.
func undoRequest(c tgbot.Change) (changeset.UndoRequest, bool) {
	if c.Op == tgbot.OpUndoAll {
		return changeset.UndoRequest{Scope: changeset.ScopeAll}, true
	}
	part := strings.SplitN(c.ID, "|", 3)
	if len(part) < 2 {
		return changeset.UndoRequest{}, false
	}
	req := changeset.UndoRequest{Scope: changeset.ScopeObject, ObjectType: part[0], ID: part[1]}
	if len(part) == 3 {
		req.Scope, req.Field = changeset.ScopeField, part[2]
	}
	return req, true
}
