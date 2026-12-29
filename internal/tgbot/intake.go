package tgbot

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"wayhop/internal/config"
	"wayhop/internal/qr"
)

// A connection comes into the chat as a file, a link, a subscription or a picture of a QR code. It is
// read in memory and nowhere else, the message that carried it is deleted, and what is shown of it has
// no keys. Nothing is saved until the person says so.

const (
	maxFile   = 256 << 10 // a connection file is a few KB, with certificates some tens
	maxPhoto  = 4 << 20
	fileWait  = 30 * time.Second
	codeWait  = 40 * time.Second // to find a code in a picture: an old router has no floating-point unit
	readWait  = 45 * time.Second
	previewOf = 8 // connections of a file listed by name
)

// carries says whether a message has something the bot could read a connection from.
func (m *Message) carries() bool { return m.Document != nil || len(m.Photo) > 0 }

// linkRE finds a share link: anything with a scheme of its own at the start of a word, or behind a quote,
// a bracket or a colon. Which ones are understood is the importer's to say; the message is taken from the
// chat either way, as it is a key.
var linkRE = regexp.MustCompile("(?i)(?:^|[\\s\"'`«»“”„(\\[{<>:;,|])([a-z][a-z0-9+.-]{1,30})://\\S")

// holdsConfig says whether a text is a connection: links, or a WireGuard file pasted as it is.
func holdsConfig(text string) bool {
	for _, m := range linkRE.FindAllStringSubmatch(text, 20) {
		switch strings.ToLower(m[1]) {
		case "http", "https", "tg", "ftp":
		default:
			return true
		}
	}
	return strings.Contains(text, "[Interface]") && strings.Contains(text, "PrivateKey")
}

// loneURL is the web address a message consists of, nil when it is anything else.
func loneURL(text string) *url.URL {
	text = strings.TrimSpace(text)
	if strings.ContainsAny(text, " \t\r\n") || !strings.HasPrefix(strings.ToLower(text), "http") {
		return nil
	}
	u, err := url.Parse(text)
	if err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil
	}
	return u
}

// subscriptionIn is the one web address in a message that has other words too, when it looks like a
// provider's: a long secret stands in it. nil when there is none, or several addresses.
func subscriptionIn(text string) *url.URL {
	if strings.Count(text, "://") != 1 {
		return nil
	}
	for _, w := range strings.Fields(text) {
		if at := strings.Index(strings.ToLower(w), "http"); at >= 0 && strings.Contains(w, "://") {
			if u := loneURL(strings.TrimRight(w[at:], ".,;:!?)]}>»”\"'`")); u != nil && secretRE.MatchString(u.Path+"?"+u.RawQuery) {
				return u
			}
		}
	}
	return nil
}

// secretRE is a token as providers put it into an address: long, with a digit in it.
var secretRE = regexp.MustCompile(`[A-Za-z_-]*[0-9][A-Za-z0-9_-]{15,}|[A-Za-z0-9_-]{15,}[0-9][A-Za-z0-9_-]*`)

// intake takes a message with a connection in it. It reports whether the message was one.
func (b *Bot) intake(ctx context.Context, v view, rec config.TelegramChat, m *Message) bool {
	text := strings.TrimSpace(m.Text)
	u := loneURL(text)
	maybeSub := u != nil && (u.RawQuery != "" || strings.Trim(u.Path, "/") != "") // "https://example.com/" is a site
	if u == nil && !m.carries() {
		if u = subscriptionIn(text); u != nil {
			text, maybeSub = u.String(), true
		}
	}
	if !m.carries() && !holdsConfig(text) && !maybeSub {
		return false
	}
	if m.Chat.Type != "private" {
		return m.carries() // files in a group are not for the bot
	}
	who := actorOfMessage(m)
	if why := b.refusal(rec, who.User); why != "" {
		if maybeSub && !m.carries() {
			return false // to somebody who cannot add connections a link is a site
		}
		b.reply(ctx, m.Chat.ID, v.t(why)+"\n"+v.t("im.unread"), nil)
		return true
	}
	if b.tokens.shared(b.now()) {
		b.reply(ctx, m.Chat.ID, v.t("tok.nofiles")+"\n"+v.forgotten(b.forget(ctx, m.Chat.ID, m.MessageID)), nil)
		return true
	}
	target := "" // the connection this file is to replace
	if a, ok := b.asks.config(who.Chat, who.User, b.now()); ok && a.arg == "replace" {
		target = a.change.ID
	}
	if maybeSub && !m.carries() && !holdsConfig(text) {
		// A web address can be a subscription or a site somebody asks about: only the person knows.
		c := b.acts.open(who.Chat, who.User, b.now(), actTTL, true)
		kb := &Keyboard{Rows: [][]InlineButton{
			{c.btn(v.t("b.issub"), act{kind: doSub, arg: text, n: m.MessageID, change: Change{ID: target}}), c.btn(v.t("b.issite"), act{kind: doSite, arg: u.Hostname()})}}}
		if sent, ok := b.post(ctx, who.Chat, v.t("im.which", esc(u.Hostname()))+"\n"+v.t("im.which.key"), kb); ok {
			c.bind(sent.MessageID)
		}
		return true
	}
	note, sent := b.post(ctx, who.Chat, v.t("im.reading"), nil)
	if !sent {
		// Nobody can be shown what is in it, but the keys need not wait in the chat.
		b.logf("telegram: a connection in %d was not read: the chat could not be answered", who.Chat)
		b.forget(ctx, m.Chat.ID, m.MessageID)
		return true
	}
	b.detach(func() {
		done, err := b.oneRead(ctx)
		var src ImportSource
		if err == nil {
			defer done()
			src, err = b.fetch(ctx, m)
		}
		gone := b.forget(ctx, m.Chat.ID, m.MessageID)
		if err != nil {
			b.show(ctx, note, "⚠️ "+v.t(fetchProblem(err))+"\n"+v.forgotten(gone), v.configBack())
			return
		}
		b.readImport(ctx, v, who, note, src, gone, target)
	})
	return true
}

// maxReads bounds the files that wait to be read.
const maxReads = 10

// oneRead waits for the turn to read a file: a picture takes tens of megabytes while it is decoded, and an
// album of them at once would not fit in a small router.
func (b *Bot) oneRead(ctx context.Context) (done func(), err error) {
	if b.reads.Add(1) > maxReads {
		b.reads.Add(-1)
		return nil, errors.New("too many files at once")
	}
	b.reading.Lock()
	done = func() { b.reading.Unlock(); b.reads.Add(-1) }
	if err := ctx.Err(); err != nil {
		done()
		return nil, err
	}
	return done, nil
}

// Reasons a file is not read.
var (
	errTooBig  = errors.New("too big")
	errNotText = errors.New("not a text file")
	errNoQR    = errors.New("no QR code found")
)

func fetchProblem(err error) string {
	switch {
	case errors.Is(err, errTooBig):
		return "im.toobig"
	case errors.Is(err, errNotText):
		return "im.nottext"
	case errors.Is(err, errNoQR):
		return "im.noqr"
	}
	return "im.nofetch"
}

// fetch gets what the message carries, as text. The size is checked before the download, during it,
// and, for a picture, in pixels before it is decoded.
func (b *Bot) fetch(ctx context.Context, m *Message) (ImportSource, error) {
	if !m.carries() {
		return ImportSource{Data: []byte(m.Text)}, nil
	}
	id, size, name := "", int64(0), ""
	picture := m.Document == nil
	limit := int64(maxFile)
	if picture {
		// Telegram sends several sizes, smallest first: the largest one within the limit.
		for _, p := range m.Photo {
			if p.FileSize <= maxPhoto && int64(p.Width)*int64(p.Height) <= qr.MaxPhotoPixels {
				id, size = p.FileID, p.FileSize
			}
		}
		if id == "" {
			return ImportSource{}, errTooBig
		}
	} else {
		id, size, name = m.Document.FileID, m.Document.FileSize, path.Base(strings.ReplaceAll(m.Document.FileName, `\`, "/"))
		picture = strings.HasPrefix(m.Document.MimeType, "image/")
	}
	if picture {
		limit = maxPhoto
	}
	if size > limit {
		return ImportSource{}, errTooBig
	}
	cctx, cancel := context.WithTimeout(ctx, fileWait)
	defer cancel()
	f, err := b.api.GetFile(cctx, id)
	if err != nil {
		b.logf("telegram: %v", err)
		return ImportSource{}, err
	}
	data, err := b.api.Download(cctx, f.FilePath, limit)
	if err != nil {
		b.logf("telegram: %v", err)
		return ImportSource{}, err
	}
	if picture {
		rctx, stop := context.WithTimeout(ctx, codeWait)
		text, err := qr.Decode(rctx, data)
		stop()
		clear(data)
		if err != nil {
			return ImportSource{}, errNoQR
		}
		return ImportSource{Data: []byte(text)}, nil
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		clear(data)
		return ImportSource{}, errNotText
	}
	return ImportSource{Name: truncate(name, 80), Data: data}, nil
}

// forget deletes a message that held a key, and reports whether it is gone. A stop of the bot meanwhile
// (its settings saved in the panel) does not leave the key there: the update will not come again.
func (b *Bot) forget(ctx context.Context, chat, msg int64) bool {
	if msg == 0 {
		return false
	}
	ctx = context.WithoutCancel(ctx)
	err := b.interactive(ctx, func(c context.Context) error { return b.api.DeleteMessage(c, chat, msg) })
	if err != nil {
		b.logf("telegram: deleting a message with a connection in %d: %v", chat, err)
	}
	return err == nil
}

// readImport reads a source and shows what is in it.
func (b *Bot) readImport(ctx context.Context, v view, who Actor, m *Message, src ImportSource, gone bool, target string) {
	if src.URL != "" {
		b.show(ctx, m, v.t("im.reading"), nil)
	}
	cctx, cancel := context.WithTimeout(ctx, readWait)
	p, err := b.be.ReadImport(cctx, who, src)
	cancel()
	clear(src.Data)
	if err != nil {
		b.journal(who, "import.read", "", err)
		b.show(ctx, m, "⚠️ "+b.readError(v, err)+"\n"+v.forgotten(gone), v.configBack())
		return
	}
	if target != "" && p.Total == 1 {
		b.previewReplace(ctx, v, who, m, p.Ticket, target, v.forgotten(gone))
		return
	}
	c := b.acts.open(who.Chat, who.User, b.now(), ImportTTL, true)
	text, kb := v.importPreview(p, c, gone)
	c.bind(b.show(ctx, m, text, kb))
}

// readError says why a file was not read. The router's reason names one line of it, which alone would
// not tell somebody who sent the wrong file that it is the wrong file.
func (b *Bot) readError(v view, err error) string {
	var de *DaemonError
	if errors.As(err, &de) {
		return v.t("im.failed") + "\n<i>" + b.configError(v, err) + "</i>"
	}
	return b.configError(v, err)
}

// importPreview shows what a file holds: names, kinds and servers, never a key.
func (v view) importPreview(p ImportPreview, c *card, gone bool) (string, *Keyboard) {
	pg := &page{view: v, c: c}
	title := v.t("im.title", p.Total)
	if p.Sub != "" {
		title = v.t("im.title.sub", esc(p.Sub), p.Total)
	}
	pg.line("📥 <b>" + title + "</b>")
	known := 0
	for i, it := range p.Items {
		if it.Have != "" {
			known++
		}
		if i >= previewOf {
			continue
		}
		s := "• <b>" + esc(truncate(it.Name, 40)) + "</b> · " + esc(connectionKind(it.Kind))
		if it.Server != "" {
			s += " · <code>" + esc(it.Server) + "</code>"
		}
		pg.line(s)
		if it.Have != "" {
			pg.line("   " + v.t("im.have", esc(it.Have)))
		}
		if it.Problem != "" {
			pg.line("   ⚠️ " + esc(truncate(v.daemon(it.Problem), 240)))
		}
		for _, w := range firstN(it.Warn, 2) {
			pg.line("   ⚠️ " + esc(truncate(v.daemon(w), 240)))
		}
	}
	if p.Total > previewOf {
		pg.line(v.t("digest.more", p.Total-previewOf))
	}
	for _, n := range firstN(p.Notes, 3) {
		pg.line("<i>" + esc(truncate(v.daemon(n), 300)) + "</i>")
	}
	if len(p.Skipped) > 0 {
		pg.line("⚠️ " + v.t("im.skipped", len(p.Skipped), esc(truncate(v.daemon(p.Skipped[0]), 160))))
	}
	pg.line("")
	pg.line(v.forgotten(gone))
	if known < p.Total {
		pg.line("<i>" + v.t("im.trust") + "</i>")
		add := c.btn(v.t("b.save"), act{kind: doSave, arg: p.Ticket})
		add.Style = "success"
		pg.row(add)
		if p.Total > 1 {
			pg.row(c.btn(v.t("b.save.group"), act{kind: doSave, arg: p.Ticket, change: Change{Name: groupName(v, p)}}))
		}
		if p.SameHost != "" {
			pg.row(c.btn(v.t("b.swap", truncate(p.SameName, maxNameR)), act{kind: doSwap, arg: p.Ticket, change: Change{ID: p.SameHost}}))
		}
	}
	pg.row(c.btn(v.t("b.cancel"), act{kind: doDrop, arg: p.Ticket}))
	return pg.end()
}

// forgotten says whether the message with the keys is gone.
func (v view) forgotten(gone bool) string {
	if gone {
		return "🗑 " + v.t("im.deleted")
	}
	return "⚠️ " + v.t("im.notdeleted")
}

func groupName(v view, p ImportPreview) string {
	if p.Sub != "" {
		return truncate(p.Sub, maxListName)
	}
	return v.t("gr.newname")
}

// saveImport is the confirmed save.
func (b *Bot) saveImport(ctx context.Context, v view, who Actor, m *Message, a act) {
	b.show(ctx, m, v.t("cf.working"), nil)
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readWait)
	r, err := b.be.SaveImport(cctx, who, a.arg, a.change.Name)
	cancel()
	names := strings.Join(firstN(r.Names, 3), ", ")
	b.journal(who, "import", names, err)
	if err != nil {
		b.showPage(ctx, v, who, m, "add", "⚠️ "+b.configError(v, err))
		return
	}
	note := "✅ " + v.t("im.saved", r.Added, esc(names))
	if len(r.Names) > 3 {
		note += v.t("st.feeds.more", len(r.Names)-3)
	}
	if r.Updated > 0 {
		note += "\n" + v.t("im.updated", r.Updated)
	}
	if r.Same > 0 {
		note += "\n" + v.t("im.same", r.Same)
	}
	if r.GroupName != "" {
		note += "\n" + v.t("im.group", esc(r.GroupName))
	}
	for _, s := range firstN(r.Off, 3) {
		note += "\n⚠️ " + esc(truncate(v.daemon(s), 240))
	}
	for _, s := range firstN(r.Notes, 3) {
		note += "\n<i>" + esc(truncate(v.daemon(s), 300)) + "</i>"
	}
	b.showPage(ctx, v, who, m, "setup:sites", note)
}

// previewReplace shows what putting a file into an existing connection changes.
// previewReplace shows what new keys for a stored connection change. note says what became of the message they came in.
func (b *Bot) previewReplace(ctx context.Context, v view, who Actor, m *Message, ticket, conn, note string) {
	cctx, cancel := context.WithTimeout(ctx, backendWait)
	r, err := b.be.PreviewReplace(cctx, who, ticket, conn)
	cancel()
	if err != nil {
		b.showPage(ctx, v, who, m, "conns:0", "⚠️ "+b.configError(v, err))
		return
	}
	p := &page{view: v, c: b.acts.open(who.Chat, who.User, b.now(), ImportTTL, true)}
	p.line("🔁 <b>" + esc(r.Name) + "</b>")
	switch {
	case r.Problem != "":
		p.line("⚠️ " + esc(truncate(v.daemon(r.Problem), 400)))
	case r.Unchanged:
		p.line(v.t("im.unchanged"))
	default:
		if r.Was != r.Now {
			p.line("<code>" + esc(r.Was) + "</code> → <code>" + esc(r.Now) + "</code>")
		}
		if r.NewKeys {
			p.line("🔑 " + v.t("im.newkeys"))
		}
		var fs []string
		for _, f := range firstN(r.Changed, 6) {
			fs = append(fs, esc(v.daemon(f)))
		}
		if len(fs) > 0 {
			p.line("✏️ " + strings.Join(fs, ", "))
		}
		for _, k := range r.Kept {
			p.line("⚠️ " + v.t("im.kept."+k))
		}
		p.line("<i>" + v.t("im.replace.keeps") + "</i>")
		p.row(p.c.btn(v.t("b.replace.go"), act{kind: doReplace, arg: ticket, change: Change{ID: conn, Name: r.Name, Rev: r.Rev}}))
	}
	if note != "" {
		p.line("")
		p.line(note)
	}
	p.row(p.c.btn(v.t("b.cancel"), act{kind: doDrop, arg: ticket}))
	text, kb := p.end()
	p.c.bind(b.show(ctx, m, text, kb))
}

func (b *Bot) saveReplace(ctx context.Context, v view, who Actor, m *Message, a act) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readWait)
	err := b.be.SaveReplace(cctx, who, a.arg, a.change.ID, a.change.Rev)
	cancel()
	b.journal(who, "conn.replace", a.change.Name, err)
	note := "✅ " + capital(v.journalOp(JournalEntry{Op: "conn.replace", What: a.change.Name}))
	if err != nil {
		note = "⚠️ " + b.configError(v, err)
	}
	b.showPage(ctx, v, who, m, "conn:"+v.ref(a.change.ID), note)
}

// A message the bot sent that must not stay: a backup holds every key of the router. When to delete
// it is stored with the settings, so a restart in between does not leave it there.

const backupStays = 15 * time.Minute

// expire has a message deleted at a set time. The error says it will stay.
func (b *Bot) expire(chat, msg int64, at time.Time) error {
	err := b.st.UpdateTelegram(func(t *config.Telegram) error {
		t.Expire = append(t.Expire, config.TelegramExpiry{Chat: chat, Message: msg, At: at.Unix()})
		if n := len(t.Expire) - config.MaxTelegramExpiry; n > 0 {
			t.Expire = t.Expire[n:]
		}
		return nil
	})
	if err != nil {
		b.logf("telegram: a message in %d will not be deleted by itself: %v", chat, err)
	}
	return err
}

// expireOnce deletes what is due. One that Telegram refuses to delete is named to the chat, once.
func (b *Bot) expireOnce(ctx context.Context) {
	now := b.now().Unix()
	var gone []config.TelegramExpiry
	for _, e := range b.st.Telegram().Expire {
		if e.At > now {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, sendWait)
		err := b.api.DeleteMessage(cctx, e.Chat, e.Message)
		cancel()
		var ae *APIError
		if err != nil && (!errors.As(err, &ae) || ae.Code != http.StatusBadRequest && ae.Code != http.StatusForbidden) {
			continue // the network or flood control: at the next pass
		}
		if err != nil && !strings.Contains(ae.Description, "message to delete not found") {
			if rec, ok := b.chatRecord(e.Chat); ok {
				b.reply(ctx, e.Chat, "⚠️ "+T(b.langOf(rec, nil), "mt.backup.stays"), nil)
			}
		}
		gone = append(gone, e)
	}
	if len(gone) == 0 {
		return
	}
	err := b.st.UpdateTelegram(func(t *config.Telegram) error {
		kept := t.Expire[:0]
		for _, e := range t.Expire {
			done := false
			for _, g := range gone {
				done = done || e == g
			}
			if !done {
				kept = append(kept, e)
			}
		}
		t.Expire = kept
		return nil
	})
	if err != nil {
		b.logf("telegram: %v", err)
	}
}
