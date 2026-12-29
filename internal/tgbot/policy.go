package tgbot

import (
	"context"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
)

// Who may change the router from a chat, and when nobody may.

func actorOf(q *CallbackQuery) Actor {
	who := Actor{User: q.From.ID, Name: q.From.DisplayName()}
	if q.Message != nil {
		who.Chat = q.Message.Chat.ID
	}
	return who
}

func actorOfMessage(m *Message) Actor {
	who := Actor{Chat: m.Chat.ID}
	if m.From != nil {
		who.User, who.Name = m.From.ID, m.From.DisplayName()
	}
	return who
}

// refusal is why this person may not change the configuration from this chat, as a text's key, or "".
// Only an owner's own private chat may: in a group everybody could press the buttons, and there is no
// telling who read a file sent there.
func (b *Bot) refusal(rec config.TelegramChat, user int64) string {
	acc := b.be.Access()
	switch {
	case rec.Role != roleOwner:
		return "err.denied"
	case rec.ID <= 0 || user != rec.ID:
		return "cfg.private"
	case acc.Untrusted:
		return "cfg.server"
	case acc.Basic:
		return "cfg.off"
	}
	return ""
}

// strongMaint are the maintenance actions that ask for the PIN: they change what the router runs, or
// send its keys out. Keep and Roll back never ask: they are pressed when minutes count, and neither
// changes anything the owner has not already started.
func strongMaint(action string) (needsPIN, always bool) {
	switch action {
	case actApply, actRestart, actRoutingOn:
		return true, false
	case actRoutingOff, actInstall, actBackup:
		return true, true
	}
	return false, false
}

// The bot's token is the only thing between its chats and anybody else: whoever has it can read the
// files an owner sends. Telegram gives each update to one reader and refuses the other (409), so a
// second reader shows. A refusal or two is this router's own last poll still open after a restart;
// one that goes on is another program.
const (
	sharedRefusals = 3
	sharedFor      = 2 * time.Minute
	sharedForget   = time.Hour
)

type tokenWatch struct {
	mu          sync.Mutex
	first, last time.Time
	n           int
	told        bool
}

// refused notes a 409 and reports whether this is the one that proves a second reader.
func (w *tokenWatch) refused(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Sub(w.last) > sharedForget {
		w.first, w.n, w.told = now, 0, false
	}
	w.last = now
	w.n++
	if w.told || w.n < sharedRefusals || w.last.Sub(w.first) < sharedFor {
		return false
	}
	w.told = true
	return true
}

// shared reports that another program reads this bot's messages.
func (w *tokenWatch) shared(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.told && now.Sub(w.last) <= sharedForget
}

// noteConflict records a refused poll and warns the owners once it proves a second reader.
func (b *Bot) noteConflict() {
	now := b.now()
	if !b.tokens.refused(now) {
		return
	}
	b.logf("telegram: another program is reading this bot's messages; files and links are refused until it stops")
	a := simpleAlert(KindBot, SevCritical, now, func(lang string) string { return T(lang, "tok.shared") })
	a.Owners = true
	b.Notify(a)
}

// journal records what a chat did, for the owners and for the panel, and in the daemon's log.
func (b *Bot) journal(who Actor, op, what string, err error) {
	e := JournalEntry{At: b.now(), Chat: who.Chat, Who: who.Name, Op: op, What: truncate(what, 80)}
	if err != nil {
		e.Err = truncate(err.Error(), 200)
	}
	b.be.Record(e)
	if e.Err != "" {
		b.logf("telegram: %s (chat %d): %s %q: %s", who.Name, who.Chat, op, e.What, e.Err)
		return
	}
	b.logf("telegram: %s (chat %d): %s %q", who.Name, who.Chat, op, e.What)
}

// post sends a new message and returns it, so that what follows can be shown in its place.
func (b *Bot) post(ctx context.Context, chat int64, text string, kb *Keyboard) (*Message, bool) {
	var sent Message
	err := b.interactive(ctx, func(c context.Context) error {
		var err error
		sent, err = b.api.SendMessage(c, chat, text, SendOptions{Keyboard: kb, NoPreview: true})
		return err
	})
	if err != nil {
		b.logf("telegram: send to %d: %v", chat, err)
		return nil, false
	}
	b.delivered(chat)
	sent.Chat.ID = chat
	return &sent, true
}

// Journal renders the journal of what the chats did.
func (v view) Journal(entries []JournalEntry, page int) (string, *Keyboard) {
	var b strings.Builder
	b.WriteString(v.t("jr.title") + "\n")
	if len(entries) == 0 {
		b.WriteString("\n" + v.t("jr.empty"))
	}
	pages := max(1, (len(entries)+pageSize-1)/pageSize)
	page = min(max(page, 0), pages-1)
	for _, e := range entries[page*pageSize : min(len(entries), (page+1)*pageSize)] {
		mark := ""
		if e.Err != "" {
			mark = "⚠️ "
		}
		b.WriteString("\n<code>" + v.clock(e.At) + "</code> " + mark + esc(e.Who) + ": " + v.journalOp(e))
		if e.Err != "" && e.Op != "import.read" && e.Op != "pin.wrong" {
			b.WriteString(" <i>(" + v.t("jr.failed") + ")</i>")
		}
	}
	rows := [][]InlineButton{}
	if nav := v.pageNav("log:", page, pages); nav != nil {
		rows = append(rows, nav)
	}
	rows = append(rows, []InlineButton{btn(v.t("b.back"), cbPage+"menu")})
	return b.String(), &Keyboard{Rows: rows}
}

func (v view) journalOp(e JournalEntry) string {
	key := "jr." + e.Op
	if _, ok := msgs[key]; !ok {
		return esc(e.Op + " " + e.What)
	}
	if e.What == "" {
		return v.t(key)
	}
	return v.t(key) + " «" + esc(e.What) + "»"
}

// pageNav is the row of page buttons, nil for a single page.
func (v view) pageNav(prefix string, page, pages int) []InlineButton {
	if pages < 2 {
		return nil
	}
	var nav []InlineButton
	if page > 0 {
		nav = append(nav, btn("⬅️", cbPage+prefix+itoa(page-1)))
	}
	nav = append(nav, btn(v.t("ev.page", page+1, pages), cbNoop))
	if page < pages-1 {
		nav = append(nav, btn("➡️", cbPage+prefix+itoa(page+1)))
	}
	return nav
}
