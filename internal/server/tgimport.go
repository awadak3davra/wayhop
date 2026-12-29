package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"wayhop/internal/importer"
	"wayhop/internal/model"
	"wayhop/internal/plugin"
	"wayhop/internal/store"
	"wayhop/internal/tgbot"
)

// tgimport.go adds connections from a chat. What a file or a subscription holds stays in memory under a
// ticket until the owner answers, and is then saved by the functions behind the panel's own import. The
// preview names the connections and never carries a key.

// chatImport is what one chat's file or subscription held.
type chatImport struct {
	chat  int64
	eps   []model.Endpoint
	link  string // a subscription's; a credential, so it never leaves this struct
	got   fetchedSubscription
	until time.Time
}

// maxChatImports bounds the tickets kept at once. One per chat, so it is reached by chats alone.
const maxChatImports = 4

// maxChatItems bounds the connections a preview lists.
const maxChatItems = 60

func (s *Server) keepChatImport(in chatImport) (string, error) {
	raw := make([]byte, 9)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	ticket := hex.EncodeToString(raw)
	in.until = time.Now().Add(tgbot.ImportTTL)
	s.tgConf.mu.Lock()
	defer s.tgConf.mu.Unlock()
	if s.tgConf.imports == nil {
		s.tgConf.imports = map[string]chatImport{}
	}
	s.dropOldImportsLocked(func(x chatImport) bool { return x.chat == in.chat })
	if len(s.tgConf.imports) >= maxChatImports {
		return "", tgbot.ErrBusy
	}
	s.tgConf.imports[ticket] = in
	// The keys leave the memory when the time is up, whether or not anybody asks again.
	time.AfterFunc(tgbot.ImportTTL+time.Second, func() {
		s.tgConf.mu.Lock()
		defer s.tgConf.mu.Unlock()
		s.dropOldImportsLocked(nil)
	})
	return ticket, nil
}

// dropOldImportsLocked forgets the tickets whose time is up, and those also names. Caller holds tgConf.mu.
func (s *Server) dropOldImportsLocked(also func(chatImport) bool) {
	now := time.Now()
	for id, x := range s.tgConf.imports {
		if now.After(x.until) || also != nil && also(x) {
			delete(s.tgConf.imports, id)
		}
	}
}

// chatImportOf is the ticket's import, for the chat that sent it and nobody else.
func (s *Server) chatImportOf(ticket string, chat int64) (chatImport, error) {
	s.tgConf.mu.Lock()
	defer s.tgConf.mu.Unlock()
	s.dropOldImportsLocked(nil)
	x, ok := s.tgConf.imports[ticket]
	if !ok || x.chat != chat {
		return chatImport{}, tgbot.ErrTicket
	}
	return x, nil
}

// DropImport implements tgbot.Configurator.
func (b tgBackend) DropImport(ticket string) {
	b.s.tgConf.mu.Lock()
	defer b.s.tgConf.mu.Unlock()
	delete(b.s.tgConf.imports, ticket)
}

// newSubscription is the "sub" of an import that is stored as another subscription.
var newSubscription = "new"

// ReadImport implements tgbot.Configurator.
func (b tgBackend) ReadImport(ctx context.Context, who tgbot.Actor, src tgbot.ImportSource) (tgbot.ImportPreview, error) {
	if err := b.mayChange(who); err != nil {
		return tgbot.ImportPreview{}, err
	}
	in, skipped, notes, err := b.readChatImport(ctx, src)
	if err != nil {
		return tgbot.ImportPreview{}, err
	}
	in.chat = who.Chat
	if note := holdXHTTP(in.eps, b.s.coreVersion(b.s.config())); note != "" {
		notes = append(notes, note)
	}
	ticket, err := b.s.keepChatImport(in)
	if err != nil {
		return tgbot.ImportPreview{}, err
	}
	p := b.s.store.Profile()
	pre := tgbot.ImportPreview{Ticket: ticket, Total: len(in.eps), Skipped: chatWordsAll(skipped), Notes: chatWordsAll(notes),
		Sub: cleanSubName(in.got.name)}
	stored := make(map[string]string, len(p.Endpoints))
	for i := range p.Endpoints {
		stored[importer.ContentKey(p.Endpoints[i])] = exitName(&p.Endpoints[i])
	}
	for i := range in.eps {
		if i == maxChatItems {
			break
		}
		e := &in.eps[i]
		it := tgbot.ImportItem{Name: exitName(e), Kind: string(e.Protocol), Server: endpointHostPort(e), Have: stored[importer.ContentKey(*e)]}
		if it.Have == "" {
			it.Problem = chatWords(b.enableProblem(ctx, *e))
		}
		if e.Protocol == model.ProtoAmneziaWG {
			for _, f := range plugin.AWGCheck(e.Params) {
				if f.Level == "error" {
					it.Warn = append(it.Warn, chatWords(f.Text))
				}
			}
		}
		pre.Items = append(pre.Items, it)
	}
	if len(in.eps) == 1 && in.link == "" && pre.Items[0].Have == "" {
		pre.SameHost, pre.SameName = b.sameServer(&p, in.eps[0])
	}
	return pre, nil
}

// sameServer is the one stored connection to e's server that new keys can be put into. Several to one
// server are several accounts, and there is no telling which the file replaces.
func (b tgBackend) sameServer(p *model.Profile, e model.Endpoint) (id, name string) {
	cfg := b.s.config()
	for i := range p.Endpoints {
		o := &p.Endpoints[i]
		if e.Server == "" || !strings.EqualFold(o.Server, e.Server) || o.Protocol != e.Protocol || subscriptionOwns(cfg, *o) != "" {
			continue
		}
		if id != "" {
			return "", ""
		}
		id, name = o.ID, exitName(o)
	}
	return id, name
}

// loneLink is the one link src consists of, "" when it is anything else. A message may have words around
// it; a file may not: an address in its comments is not what it is for.
func loneLink(src tgbot.ImportSource) string {
	if src.URL != "" || len(src.Data) >= 8<<10 {
		return ""
	}
	words := strings.Fields(string(src.Data))
	if len(words) == 1 {
		return words[0]
	}
	link := ""
	for _, w := range words {
		if !strings.Contains(w, "://") {
			continue
		}
		if link != "" || src.Name != "" {
			return ""
		}
		link = w
	}
	return link
}

// readChatImport reads what src holds, as the panel's preview of the same thing would.
func (b tgBackend) readChatImport(ctx context.Context, src tgbot.ImportSource) (in chatImport, skipped, notes []string, err error) {
	if link := loneLink(src); link != "" {
		// The button of a provider's page made for an app: what it opens there is inside the link.
		inner, err := importer.AppLink(link)
		if err != nil {
			return in, nil, nil, &tgbot.DaemonError{Message: chatWords(err.Error())}
		}
		if low := strings.ToLower(inner); strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") {
			src.URL = inner
		} else if inner != link {
			src.Data = []byte(inner)
		}
	}
	if src.URL != "" {
		got, _, err := b.s.fetchSubscription(ctx, src.URL, &newSubscription, nil, "", "")
		if err != nil {
			return in, nil, nil, &tgbot.DaemonError{Message: chatWords(err.Error())}
		}
		in.link, in.got = src.URL, got
		eps, errs, notes := got.eps, got.errs, got.notes
		in.got.text, in.got.eps = "", nil // read; a megabyte of keys does not wait for the answer twice
		f := subFilter{}
		cfg := b.s.config()
		if sub := cfg.SubByID(subImportStoredID(&cfg, &newSubscription, src.URL)); sub != nil && sub.URL == src.URL {
			if f, err = compileSubFilter(*sub); err != nil {
				f = subFilter{}
			}
		}
		split := splitSubscription(got.text, eps, errs, f)
		origin := subscriptionOrigin(src.URL)
		for i := range split.keep {
			split.keep[i].Origin = origin
		}
		in.eps, skipped = split.keep, split.errs
		if len(in.eps) == 0 {
			return in, nil, nil, &tgbot.DaemonError{Message: chatWords(cmp.Or(firstOf(skipped), "the subscription has no connections"))}
		}
		return in, skipped, notes, nil
	}
	if len(src.Data) > importFileMax {
		return in, nil, nil, &tgbot.DaemonError{Message: errImportFileTooLarge.Error()}
	}
	text := string(src.Data)
	eps, errs, notes, err := importer.ParseFile(text)
	if err != nil {
		return in, nil, nil, &tgbot.DaemonError{Message: chatWords(err.Error())}
	}
	if len(eps) > 1 {
		split := splitSubscription(text, eps, errs, subFilter{})
		eps, errs = split.keep, split.errs
	}
	if len(eps) == 0 {
		return in, nil, nil, &tgbot.DaemonError{Message: chatWords(cmp.Or(firstOf(errs), "the file has no connections"))}
	}
	importer.NameAfterFile(eps, src.Name)
	in.eps = eps
	return in, errs, notes, nil
}

func firstOf(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// SaveImport implements tgbot.Configurator.
func (b tgBackend) SaveImport(ctx context.Context, who tgbot.Actor, ticket, group string) (tgbot.ImportResult, error) {
	if err := b.mayChange(who); err != nil {
		return tgbot.ImportResult{}, err
	}
	in, err := b.s.chatImportOf(ticket, who.Chat)
	if err != nil {
		return tgbot.ImportResult{}, err
	}
	subID := ""
	if in.link != "" { // stored first, as the panel does: its servers carry the origin of a subscription there is
		if subID, _, err = b.s.rememberSubscription(in.link, &newSubscription, in.got); err != nil {
			return tgbot.ImportResult{}, &tgbot.DaemonError{Message: chatWords(err.Error())}
		}
	}
	res, err := b.saveConnections(ctx, in.eps, group)
	if err != nil {
		return tgbot.ImportResult{}, err
	}
	b.DropImport(ticket)
	if subID != "" && res.Group != "" { // the provider's later servers join the group too
		if err := b.panel(ctx, b.s.handleSubTarget, panelCall{body: map[string]string{"sub": subID, "group": res.Group}}, nil); err != nil {
			res.Notes = append(res.Notes, chatWords(err.Error()))
		}
	}
	return res, nil
}

// saveConnections is the panel's bulk import, with a new "fastest" group of what it saved when group
// names one.
func (b tgBackend) saveConnections(ctx context.Context, eps []model.Endpoint, group string) (tgbot.ImportResult, error) {
	var code int
	var out any
	for attempt := 0; attempt < 3; attempt++ { // merged again from what another save left, as handleBulkEndpoints
		p, gen := b.s.store.Snapshot()
		var g *model.Group
		if group = strings.TrimSpace(group); group != "" {
			g = &model.Group{Name: freeName(group, groupNameTaken(&p)), Type: model.GroupURLTest, InterruptOnSwitch: true, Test: newGroupTest()}
		}
		if code, out = b.s.bulkImport(ctx, p, slices.Clone(eps), g, gen); code != http.StatusPreconditionFailed {
			break
		}
	}
	if err := saveRefusal(code, out); err != nil {
		return tgbot.ImportResult{}, err
	}
	m, _ := out.(map[string]any)
	num := func(k string) int { n, _ := m[k].(int); return n }
	words := func(k string) []string { l, _ := m[k].([]string); return l }
	res := tgbot.ImportResult{Added: num("added"), Updated: num("updated"), Same: num("unchanged") + num("duplicates"),
		Off: chatWordsAll(words("stored_disabled")), Notes: chatWordsAll(append(slices.Clone(words("notes")), words("errors")...))}
	p := b.s.store.Profile()
	for _, id := range words("ids") {
		if e := p.EndpointByID(id); e != nil && !slices.Contains(res.IDs, id) {
			res.IDs, res.Names = append(res.IDs, id), append(res.Names, exitName(e))
		}
	}
	res.Group, _ = m["group"].(string)
	if g := p.GroupByID(res.Group); g != nil {
		res.GroupName = nameOrID(g.Name, g.ID)
	}
	return res, nil
}

// replacement is what putting a ticket's one connection into conn makes of it, by the panel's own "Update
// from a file".
func (b tgBackend) replacement(ctx context.Context, who tgbot.Actor, ticket, conn string) (p model.Profile, have, next, file model.Endpoint, problem string, err error) {
	if err = b.mayChange(who); err != nil {
		return
	}
	in, err := b.s.chatImportOf(ticket, who.Chat)
	if err != nil {
		return
	}
	p = b.s.store.Profile()
	cur := p.EndpointByID(conn)
	if cur == nil {
		err = tgbot.ErrGone
		return
	}
	have = *cur
	if msg := subscriptionOwns(b.s.config(), have); msg != "" {
		err = &tgbot.DaemonError{Message: msg}
		return
	}
	if len(in.eps) != 1 {
		err = &tgbot.DaemonError{Message: "the file has several connections, and one can only be updated from one"}
		return
	}
	file = in.eps[0]
	if next, err = importer.UpdateFrom(have, file); err != nil {
		err = &tgbot.DaemonError{Message: chatWords(err.Error())}
		return
	}
	_, problem = b.s.updateProblem(ctx, &p, have, next)
	return
}

// PreviewReplace implements tgbot.Configurator.
func (b tgBackend) PreviewReplace(ctx context.Context, who tgbot.Actor, ticket, conn string) (tgbot.ReplacePreview, error) {
	p, have, next, file, problem, err := b.replacement(ctx, who, ticket, conn)
	if err != nil {
		return tgbot.ReplacePreview{}, err
	}
	u := previewUpdate(b.s.config(), &p, have, next, file, problem)
	return tgbot.ReplacePreview{Name: exitName(&have), Was: endpointHostPort(&have), Now: endpointHostPort(&next), NewKeys: u.NewKeys,
		Changed: u.Changed, Kept: u.Kept, Unchanged: u.Unchanged, Problem: chatWords(u.Problem), Rev: u.Rev}, nil
}

// SaveReplace implements tgbot.Configurator.
func (b tgBackend) SaveReplace(ctx context.Context, who tgbot.Actor, ticket, conn, rev string) error {
	_, have, next, _, problem, err := b.replacement(ctx, who, ticket, conn)
	switch {
	case err != nil:
		return err
	case rev == "" || rev != model.EndpointRev(have):
		return tgbot.ErrStale
	case problem != "":
		return &tgbot.DaemonError{Message: chatWords(problem)}
	}
	code, out := b.s.saveEndpoint(ctx, next, url.Values{}, store.At(rev))
	if err := saveRefusal(code, out); err != nil {
		return err
	}
	b.DropImport(ticket)
	return nil
}
