package tgbot

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"wayhop/internal/config"
)

// Changing the configuration from the chat: pages are opened, buttons pressed, questions answered.

const (
	changeWait    = 15 * time.Second
	slowWait      = 100 * time.Second // a change that downloads a list
	componentWait = 6 * time.Minute
	maxSites      = 200 // sites taken from one message
	maxListName   = 48  // runes of a name typed in the chat
)

// Kinds of act.
const (
	doChange  = "change"  // make act.change
	doSure    = "sure"    // ask first: act.arg is the question's text
	doAsk     = "ask"     // ask for a text: act.arg is what for
	doSave    = "save"    // save the import act.arg
	doReplace = "replace" // put the import act.arg into connection act.change.ID
	doSwap    = "swap"    // show what doReplace would change
	doDrop    = "drop"    // forget the import act.arg
	doSub     = "sub"     // read act.arg as a subscription, and delete message act.n
	doSite    = "site"    // look into the site act.arg
	doComp    = "comp"    // ask about installing the component act.arg
	doCompGo  = "compgo"  // install it
)

// slowChange says whether a change waits for the network.
func slowChange(op Op) bool { return op == OpListPreset || op == OpListFetch }

// strongChange says whether a change asks for the PIN even when it was typed a moment ago: what
// cannot be taken back by one press, and what takes protection away.
func strongChange(c Change) bool {
	switch c.Op {
	case OpConnDelete, OpListDelete, OpGroupDel, OpDNSOff, OpUndoAll:
		return true
	}
	return c.Strong
}

// configCallback runs the settings buttons. It reports whether data was one of them.
func (b *Bot) configCallback(ctx context.Context, v view, q *CallbackQuery, rec config.TelegramChat) bool {
	data := q.Data
	if !strings.HasPrefix(data, cbPage) && !strings.HasPrefix(data, cbAct) && !strings.HasPrefix(data, cbKey) {
		return false
	}
	who := actorOf(q)
	if strings.HasPrefix(data, cbKey) && rec.Role == roleOwner {
		b.onKey(ctx, v, q, rec) // also asked for by the maintenance actions, which a "basic" chat keeps
		return true
	}
	if why := b.refusal(rec, who.User); why != "" {
		if rec.Role != roleOwner {
			b.acts.dropChat(who.Chat) // it lost the right to change things: so did every button it was given
		}
		b.answer(ctx, q, v.t(why), true)
		return true
	}
	if addr, ok := strings.CutPrefix(data, cbPage); ok {
		b.asks.drop(who.Chat) // leaving a question by its Cancel, or by any other page, ends it
		b.answer(ctx, q, "", false)
		if addr == "comps" { // reads the engines' releases: off the handler slots
			b.show(ctx, q.Message, v.t("cf.working"), nil)
			b.detach(func() { b.showPage(ctx, v, who, q.Message, addr, "") })
			return true
		}
		b.showPage(ctx, v, who, q.Message, addr, "")
		return true
	}
	b.onAct(ctx, v, q, who)
	return true
}

func (b *Bot) onAct(ctx context.Context, v view, q *CallbackQuery, who Actor) {
	m := q.Message
	a, res := b.acts.take(strings.TrimPrefix(q.Data, cbAct), who.Chat, who.User, m.MessageID, b.now())
	switch res {
	case actSpent:
		b.answer(ctx, q, v.t("mt.again"), false)
		return
	case actStale:
		b.answer(ctx, q, v.t("mt.expired"), true)
		b.showPage(ctx, v, who, m, "menu", "")
		return
	}
	b.answer(ctx, q, "", false)
	switch a.kind {
	case doChange:
		b.change(ctx, v, who, m, a.change, a.back)
	case doSure:
		b.sure(ctx, v, who, m, v.t(a.arg, esc(a.change.Name)), act{kind: doChange, change: a.change, back: a.back})
	case doAsk:
		b.askFor(ctx, v, who, m, a)
	case doSave:
		b.withPIN(ctx, v, who, m, false, func(ctx context.Context, m *Message) { b.saveImport(ctx, v, who, m, a) })
	case doSwap:
		b.previewReplace(ctx, v, who, m, a.arg, a.change.ID, "")
	case doReplace:
		b.withPIN(ctx, v, who, m, true, func(ctx context.Context, m *Message) { b.saveReplace(ctx, v, who, m, a) })
	case doDrop:
		b.be.DropImport(a.arg)
		b.showPage(ctx, v, who, m, "menu", "<i>"+v.t("im.dropped")+"</i>")
	case doSub:
		gone := b.forget(ctx, who.Chat, a.n)
		b.detach(func() {
			done, err := b.oneRead(ctx)
			if err != nil {
				b.show(ctx, m, "⚠️ "+v.t("im.nofetch")+"\n"+v.forgotten(gone), v.configBack())
				return
			}
			defer done()
			b.readImport(ctx, v, who, m, ImportSource{URL: a.arg}, gone, a.change.ID)
		})
	case doSite:
		b.route(ctx, v, who.Chat, a.arg, m)
	case doComp:
		b.sure(ctx, v, who, m, v.t("cp.ask", esc(a.change.Name), esc(a.change.Value)), act{kind: doCompGo, arg: a.arg, change: a.change, back: a.back})
	case doCompGo:
		b.withPIN(ctx, v, who, m, true, func(ctx context.Context, m *Message) {
			b.detachAction(func() { b.installComponent(ctx, v, who, m, a) })
		})
	}
}

// sure turns the message into a question whose yes does a.
func (b *Bot) sure(ctx context.Context, v view, who Actor, m *Message, text string, a act) {
	c := b.acts.open(who.Chat, who.User, b.now(), actAskTTL, true)
	yes := c.btn(v.t("b.yes"), a)
	yes.Style = "danger"
	back := cmp.Or(a.back, "menu")
	c.bind(b.show(ctx, m, text, &Keyboard{Rows: [][]InlineButton{{yes, btn(v.t("b.cancel"), cbPage+back)}}}))
}

// change makes one saved change, after the PIN when one is set, and shows back.
func (b *Bot) change(ctx context.Context, v view, who Actor, m *Message, c Change, back string) {
	b.withPIN(ctx, v, who, m, strongChange(c), func(ctx context.Context, m *Message) {
		if slowChange(c.Op) {
			b.show(ctx, m, v.t("cf.working"), nil)
			b.detach(func() { b.makeChange(ctx, v, who, m, c, back) })
			return
		}
		b.makeChange(ctx, v, who, m, c, back)
	})
}

func (b *Bot) makeChange(ctx context.Context, v view, who Actor, m *Message, c Change, back string) {
	wait := changeWait
	if slowChange(c.Op) {
		wait = slowWait
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
	who.Lang = v.lang
	done, err := b.be.Change(cctx, who, c)
	cancel()
	if errors.Is(err, ErrWeakens) && !c.Strong {
		strong := c
		strong.Strong = true
		b.sure(ctx, v, who, m, v.t(weakText(c), esc(cmp.Or(c.Name, v.t("weak.all")))), act{kind: doChange, change: strong, back: back})
		return
	}
	what := cmp.Or(done.Name, c.Name)
	e := JournalEntry{Op: string(c.Op), What: what}
	b.journal(who, e.Op, what, err)
	if err != nil {
		b.showPage(ctx, v, who, m, back, "⚠️ "+b.configError(v, err))
		return
	}
	if c.Strong {
		b.Notify(weakenedAlert(who, e, b.now()))
	}
	note := "✅ " + capital(v.journalOp(e))
	if done.Count > 0 {
		note += " · " + itoa(done.Count)
	}
	for _, n := range firstN(done.Notes, 3) {
		note += "\n<i>" + esc(truncate(v.daemon(n), 300)) + "</i>"
	}
	if strings.HasPrefix(back, "own:") || strings.HasPrefix(back, "members:") {
		note = "✅" // several presses in a row there: the page itself shows what changed
	}
	b.showPage(ctx, v, who, m, back, note)
}

// capital starts a sentence with s.
func capital(s string) string {
	r, n := utf8.DecodeRuneInString(s)
	if n == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[n:]
}

// weakText is what a change that takes protection away is asked with.
func weakText(c Change) string {
	switch c.Op {
	case OpGroupKill, OpGroupDel:
		return "weak.kill"
	case OpDNSOff, OpDNSLeak, OpDNSUse:
		return "weak.dns"
	}
	return "weak.list"
}

// weakenedAlert tells the other owners that protection was taken away, and by whom.
func weakenedAlert(who Actor, e JournalEntry, now time.Time) Alert {
	a := simpleAlert(KindBot, SevCritical, now, func(lang string) string {
		return T(lang, "al.weak", esc(who.Name), view{lang: lang, now: now}.journalOp(e))
	})
	a.Owners, a.Except = true, who.Chat
	return a
}

// configError is a refused change in the chat's language.
func (b *Bot) configError(v view, err error) string {
	switch {
	case errors.Is(err, ErrDenied):
		return v.t("err.denied")
	case errors.Is(err, ErrStale):
		return v.t("cf.stale")
	case errors.Is(err, ErrGone):
		return v.t("cf.gone")
	case errors.Is(err, ErrTicket):
		return v.t("im.ticket")
	}
	// The router's own reason is the whole answer; what is left is a router that could not be asked.
	var de *DaemonError
	var used *InUseError
	if errors.As(err, &de) || errors.As(err, &used) {
		return esc(capital(truncate(errorText(v, err), 500)))
	}
	return v.t("err.backend", esc(truncate(errorText(v, err), 500)))
}

// askFor asks for a text, which the chat's next plain message answers.
func (b *Bot) askFor(ctx context.Context, v view, who Actor, m *Message, a act) {
	b.asks.ask(who.Chat, who.User, a, b.now().Add(askFor))
	b.show(ctx, m, v.t("ask."+a.arg, esc(a.change.Name)), &Keyboard{Rows: [][]InlineButton{{btn(v.t("b.cancel"), cbPage+cmp.Or(a.back, "menu"))}}})
}

// answered takes a plain message as the answer to askFor's question. False: nothing was asked.
func (b *Bot) answered(ctx context.Context, v view, who Actor, text string) bool {
	a, ok := b.asks.config(who.Chat, who.User, b.now())
	if !ok {
		return false
	}
	m, sent := b.post(ctx, who.Chat, v.t("cf.working"), nil)
	if !sent {
		return true
	}
	switch a.arg {
	case "rename":
		name := strings.TrimSpace(strings.Join(strings.Fields(text), " "))
		if name == "" || len([]rune(name)) > maxListName {
			b.showPage(ctx, v, who, m, a.back, "⚠️ "+v.t("ask.badname", maxListName))
			return true
		}
		a.change.Value = name
		b.change(ctx, v, who, m, a.change, a.back)
	case "sites", "newlist":
		good, bad := parseSites(text)
		if len(good) == 0 {
			b.showPage(ctx, v, who, m, a.back, "⚠️ "+v.t("ask.badsites"))
			return true
		}
		a.change.Values = good
		if a.arg == "newlist" {
			b.pickFor(ctx, v, who, m, v.t("via.sites", len(good)), a.back, a.change)
			return true
		}
		b.change(ctx, v, who, m, a.change, a.back)
		if len(bad) > 0 {
			b.reply(ctx, who.Chat, "⚠️ "+v.t("ask.skipped", esc(truncate(strings.Join(bad, ", "), 200))), nil)
		}
	default: // a file was asked for, and a text came that is none
		b.showPage(ctx, v, who, m, a.back, "⚠️ "+v.t("im.nofile"))
	}
	return true
}

// pickFor asks where the change c goes.
func (b *Bot) pickFor(ctx context.Context, v view, who Actor, m *Message, title, back string, c Change) {
	cctx, cancel := context.WithTimeout(ctx, backendWait)
	p := &page{view: v, c: b.acts.open(who.Chat, who.User, b.now(), actTTL, true), cfg: b.be.Config(cctx)}
	cancel()
	p.line(title)
	p.pick("-", back, true, func(to string) Change { x := c; x.Value = to; return x })
	text, kb := p.end()
	p.c.bind(b.show(ctx, m, text, kb))
}

// parseSites reads sites and addresses out of what a person typed or pasted: links, names, networks,
// split by anything. A word that is none of them is given back.
func parseSites(text string) (good, bad []string) {
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		s := strings.TrimPrefix(strings.TrimPrefix(w, "*."), ".")
		if p, err := netip.ParsePrefix(s); err == nil {
			s = p.Masked().String()
		} else if s = cleanTarget(s); !looksLikeHost(s) {
			bad = append(bad, w)
			continue
		}
		if !seen[s] {
			seen[s] = true
			good = append(good, s)
		}
		if len(good) == maxSites {
			break
		}
	}
	return good, bad
}

// installComponent is the confirmed update of one engine.
func (b *Bot) installComponent(ctx context.Context, v view, who Actor, m *Message, a act) {
	b.show(ctx, m, v.t("cp.run", esc(a.change.Name)), nil)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), componentWait) // see detachedAction
	err := b.be.InstallComponent(cctx, who, a.arg, a.change.Value)
	cancel()
	b.journal(who, "comp.install", a.change.Name+" "+a.change.Value, err)
	if err != nil {
		b.show(ctx, m, "⚠️ "+b.configError(v, err), v.configBack())
		return
	}
	b.showPage(ctx, v, who, m, "comps", "✅ "+v.t("cp.done", esc(a.change.Name), esc(a.change.Value)))
}

// configCommand runs the settings commands. It reports whether cmd was one of them.
func (b *Bot) configCommand(ctx context.Context, v view, rec config.TelegramChat, m *Message, cmd, arg string) bool {
	addr := map[string]string{
		"settings": "menu", "config": "menu", "setup": "setup", "add": "add", "lists": "lists:0",
		"connections": "conns:0", "groups": "groups:0", "changes": "changes:0", "log": "log:0",
	}[cmd]
	if addr == "" {
		return false
	}
	who := actorOfMessage(m)
	if why := b.refusal(rec, who.User); why != "" {
		b.reply(ctx, rec.ID, v.t(why), nil)
		return true
	}
	if cmd == "add" && strings.TrimSpace(arg) != "" { // "/add vless://...": the link is right there
		m.Text = arg
		b.intake(ctx, v, rec, m)
		return true
	}
	b.postPage(ctx, v, who, addr, "")
	return true
}

// postPage sends a settings page as a new message.
func (b *Bot) postPage(ctx context.Context, v view, who Actor, addr, note string) {
	text, kb, c, err := b.draw(ctx, v, who, addr, note)
	if err != nil {
		if text, kb, c, err = b.draw(ctx, v, who, "menu", note); err != nil {
			return
		}
	}
	if m, ok := b.post(ctx, who.Chat, text, kb); ok {
		c.bind(m.MessageID)
	}
}
