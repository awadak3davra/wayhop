package tgbot

import (
	"context"
	"errors"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
)

const (
	outboxCap      = 200 // alerts waiting for delivery; the oldest non-critical ones go first
	heldCap        = 50  // alerts held per chat during quiet hours or a mute
	summaryLines   = 15  // lines in the summary that follows quiet hours
	incidentsCap   = 64  // open incidents remembered per chat
	sendGap        = 60 * time.Millisecond
	deliverTick    = 15 * time.Second
	maxDeliverWait = time.Minute
	// lateAfter: an alert that reaches a chat later than this after it happened says when that was.
	// The queue waits out the outage that cut Telegram off, and its news must not read as news of
	// now.
	lateAfter = time.Minute
)

// queued is an alert on its way, with the chats that already have it: a retry after an outage
// must not deliver it twice.
type queued struct {
	a    Alert
	done map[int64]bool
	// floods counts, per chat, the rounds in which Telegram's flood control refused this alert.
	floods map[int64]int
}

// floodRounds is how many rounds an alert is offered to a chat that Telegram's flood control keeps
// refusing: the first, and one more after the wait Telegram asked for. Then the alert is given up
// for that chat, because it stays at the head of the queue until every chat has it, and every
// later alert waits behind it.
const floodRounds = 2

// outbox holds alerts until they are delivered, what each chat has open, and who is muted.
type outbox struct {
	mu    sync.Mutex
	q     []*queued
	wake  chan struct{}
	open  map[int64]map[string]int64 // chat -> incident -> message id of its opening alert
	muted map[int64]time.Time
	held  map[int64][]Alert
	// flooded is until when Telegram's flood control refuses each chat (its retry_after): what can
	// wait is held for such a chat instead of sent.
	flooded map[int64]time.Time
	// unreach holds the chats that refuse the bot's messages (see reach.go).
	unreach map[int64]bool
}

func newOutbox() *outbox {
	return &outbox{wake: make(chan struct{}, 1), open: map[int64]map[string]int64{},
		muted: map[int64]time.Time{}, held: map[int64][]Alert{}, unreach: map[int64]bool{}, flooded: map[int64]time.Time{}}
}

func (o *outbox) push(a Alert) {
	o.mu.Lock()
	if len(o.q) >= outboxCap {
		drop := 0
		for i, q := range o.q {
			if q.a.Sev < SevCritical {
				drop = i
				break
			}
		}
		o.q = append(o.q[:drop], o.q[drop+1:]...)
	}
	o.q = append(o.q, &queued{a: a, done: map[int64]bool{}})
	o.mu.Unlock()
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *outbox) peek() *queued {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.q) == 0 {
		return nil
	}
	return o.q[0]
}

func (o *outbox) pop(q *queued) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.q) > 0 && o.q[0] == q {
		o.q = o.q[1:]
	}
}

// follower is the alert queued behind q that ends everything q opens, when the two are an outage
// and its end: both still waiting (the outage cut Telegram off, as an uplink outage does), they are
// told as one quiet message. A loud ending (a rollback) is news of its own and is not merged, nor
// one that ends only part of what q opened.
func (o *outbox) follower(q *queued) *queued {
	open := q.a
	switch {
	case open.Resolves || open.Edit || len(open.incidents()) == 0:
		return nil
	case open.Kind != KindUplink && open.Kind != KindCore && open.Kind != KindExits:
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	behind := false
	for _, r := range o.q {
		if r == q {
			behind = true
			continue
		}
		end := r.a
		if !behind || !end.Resolves || end.Edit || end.Sev != SevInfo || end.Kind != open.Kind {
			continue
		}
		covered := true
		for _, inc := range open.incidents() {
			covered = covered && slices.Contains(end.incidents(), inc)
		}
		if covered {
			return r
		}
	}
	return nil
}

// outage is an opening alert and its end in one message: the end's news and how long it lasted
// ("out 03:00–03:20"), silent. It is delivered at once when the opening alert would have been, and
// held with the rest during quiet hours when it would have waited too.
func (b *Bot) outage(open, end Alert) Alert {
	now := b.now()
	text := func(lang string) string {
		v := view{lang: lang, now: now}
		return firstLine(end.Line(lang)) + "\n" + T(lang, "al.out", v.clock(open.At), v.clock(end.At))
	}
	return Alert{Kind: end.Kind, Sev: SevInfo, At: end.At, Incidents: end.incidents(), Resolves: true,
		Owners: open.Owners && end.Owners, prompt: open.Sev >= SevCritical, timed: true,
		Render: func(lang, _ string) (string, *Keyboard) { return text(lang), alertKeyboard(lang, SevInfo) },
		Line:   func(lang string) string { return firstLine(end.Line(lang)) },
	}
}

func (o *outbox) openMsg(chat int64, incident string) (int64, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	id, ok := o.open[chat][incident]
	return id, ok
}

func (o *outbox) setOpen(chat int64, incident string, msg int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	m := o.open[chat]
	if m == nil {
		m = map[string]int64{}
		o.open[chat] = m
	}
	if _, has := m[incident]; !has && len(m) >= incidentsCap {
		// The oldest incident goes (message ids grow in a chat), never the test Apply's: its message
		// carries the Keep / Roll back buttons and the countdown edits it. A random one went before,
		// which could be exactly that.
		victim, first := "", int64(0)
		for k, id := range m {
			if k != "apply" && (victim == "" || id < first) {
				victim, first = k, id
			}
		}
		delete(m, victim)
	}
	m[incident] = msg
}

func (o *outbox) closeOpen(chat int64, incident string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.open[chat], incident)
}

func (o *outbox) mute(chat int64, until time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if until.IsZero() {
		delete(o.muted, chat)
	} else {
		o.muted[chat] = until
	}
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *outbox) mutedUntil(chat int64, now time.Time) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	if u, ok := o.muted[chat]; ok && now.Before(u) {
		return u
	}
	return time.Time{}
}

// flood records that Telegram refuses chat until until.
func (o *outbox) flood(chat int64, until time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.flooded == nil {
		o.flooded = map[int64]time.Time{}
	}
	o.flooded[chat] = until
}

// floodedUntil is until when chat is in flood control, or the zero time when it is not.
func (o *outbox) floodedUntil(chat int64, now time.Time) time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	u, ok := o.flooded[chat]
	if !ok {
		return time.Time{}
	}
	if !now.Before(u) {
		delete(o.flooded, chat)
		return time.Time{}
	}
	return u
}

func (o *outbox) hold(chat int64, a Alert) {
	o.mu.Lock()
	defer o.mu.Unlock()
	h := append(o.held[chat], a)
	if len(h) > heldCap {
		h = h[len(h)-heldCap:]
	}
	o.held[chat] = h
}

func (o *outbox) takeHeld(chat int64) []Alert {
	o.mu.Lock()
	defer o.mu.Unlock()
	h := o.held[chat]
	delete(o.held, chat)
	return h
}

func (o *outbox) heldChats() []int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []int64
	for c, h := range o.held {
		if len(h) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// clockMinutes parses "HH:MM" into minutes after midnight.
func clockMinutes(s string) (int, bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, false
	}
	h, err1 := strconv.Atoi(s[:2])
	m, err2 := strconv.Atoi(s[3:])
	if err1 != nil || err2 != nil || h > 23 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// inQuietHours reports whether now falls in [from, to), a window that may wrap midnight.
func inQuietHours(t config.Telegram, now time.Time) bool {
	from, ok1 := clockMinutes(t.QuietFrom)
	to, ok2 := clockMinutes(t.QuietTo)
	if !ok1 || !ok2 || from == to {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	if from < to {
		return m >= from && m < to
	}
	return m >= from || m < to
}

func alertOff(t config.Telegram, kind string) bool {
	for _, k := range t.AlertsOff {
		if k == kind {
			return true
		}
	}
	return false
}

// Notify queues an alert for every paired chat that wants its kind.
func (b *Bot) Notify(a Alert) {
	if a.At.IsZero() {
		a.At = b.now()
	}
	b.out.push(a)
}

// deliverLoop sends queued alerts, holds back what can wait, and summarises what was held. A send
// that fails for a network reason keeps the alert queued: the outage that cut Telegram off is
// usually the news, and it must arrive when the link returns.
func (b *Bot) deliverLoop(ctx context.Context) {
	tick := time.NewTicker(deliverTick)
	defer tick.Stop()
	wait := time.Duration(0)
	// fails counts the deliveries in a row that failed, for the backoff: 5s, 10s, 20s ... up to
	// maxDeliverWait, so a dead path is not hammered and a live one is not waited on for long.
	fails := 0
	for {
		if wait > 0 {
			if !sleep(ctx, wait) {
				return
			}
		}
		b.guard("held-alert summary", func() { b.flushHeld(ctx) })
		wait = 0
		for q := b.out.peek(); q != nil; q = b.out.peek() {
			var err error
			b.guard("alert delivery", func() { err = b.deliver(ctx, q) })
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				fails++
				wait = retryAfter(err)
				if wait == 0 {
					wait = 5 * time.Second << min(fails-1, 4)
				}
				if wait > maxDeliverWait {
					wait = maxDeliverWait
				}
				break
			}
			fails = 0
			b.out.pop(q)
		}
		if wait > 0 {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-b.out.wake:
		case <-tick.C:
		}
	}
}

// guard runs one step of the delivery loop with a panic contained, as the command handlers, the
// watcher and the digest are: a bug that makes one alert fail to render must cost that alert (the
// error stays nil, so the loop drops it and goes on), never the router's daemon.
func (b *Bot) guard(what string, f func()) {
	defer func() {
		if r := recover(); r != nil {
			b.logf("telegram: %s panic: %v\n%s", what, r, debug.Stack())
		}
	}()
	f()
}

// retryable is an error worth queueing for: the network (an answer that is not the Bot API's
// included), or Telegram asking to slow down. A refusal (bad request, blocked by the user) is not
// going to change on retry.
func retryable(err error) bool {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.RetryAfter > 0 || ae.Code >= 500
	}
	return err != nil
}

// deliver sends one alert to every chat that should have it and does not yet.
func (b *Bot) deliver(ctx context.Context, q *queued) error {
	t := b.st.Telegram()
	now := b.now()
	// An outage whose end is queued behind it is told with its end, to the chats that have neither.
	end := b.out.follower(q)
	// held is the first chat's flood-control refusal: that chat is tried once more in a later round
	// (floodRounds), and this round goes on to the others. Returned at once it ended the round, and
	// one paired group kept in flood control by a member sending commands stopped the alerts of
	// every chat listed after it, the operator's Keep or Roll back prompt among them.
	var held error
	for _, rec := range t.Chats {
		a := q.a
		if q.done[rec.ID] || !wants(t, rec, a.Kind) || (a.Owners && rec.Role != roleOwner) {
			continue
		}
		merged := end != nil && !end.done[rec.ID] && wants(t, rec, end.a.Kind) && (!end.a.Owners || rec.Role == roleOwner)
		if merged {
			a = b.outage(q.a, end.a)
		}
		lang := b.langOf(rec, nil)
		err := b.deliverTo(ctx, t, rec, lang, a, now)
		if to := migratedTo(err); to != 0 && b.migrate(rec.ID, to) {
			rec.ID = to // the announcement was missed; Telegram's refusal named the new id
			err = b.deliverTo(ctx, t, rec, lang, a, now)
		}
		if err != nil {
			if retryable(err) {
				if retryAfter(err) <= 0 {
					return err // the network or Telegram itself: no other chat would fare better
				}
				if q.floods == nil {
					q.floods = map[int64]int{}
				}
				if q.floods[rec.ID]++; q.floods[rec.ID] < floodRounds {
					if held == nil {
						held = err
					}
					continue
				}
				// Given up as an alert, not forgotten: it joins the chat's summary, and an incident
				// it closes is closed for this chat. Left open, the incident's message stayed the
				// one the next test Apply edited, so that window's countdown and its Keep and Roll
				// back went to a message of the window before.
				b.logf("telegram: chat %d is still in Telegram's flood control; an alert goes into its summary instead", rec.ID)
				b.out.hold(rec.ID, a)
				if a.Resolves {
					for _, inc := range a.incidents() {
						b.out.closeOpen(rec.ID, inc)
					}
				}
			} else {
				b.refused(rec, err)
			}
		}
		q.done[rec.ID] = true
		if merged {
			end.done[rec.ID] = true
		}
		if !sleep(ctx, sendGap) {
			return ctx.Err()
		}
	}
	return held
}

func (b *Bot) deliverTo(ctx context.Context, t config.Telegram, rec config.TelegramChat, lang string, a Alert, now time.Time) error {
	cctx, cancel := context.WithTimeout(ctx, sendWait)
	defer cancel()
	openID, hasOpen := int64(0), false
	for _, inc := range a.incidents() {
		if id, ok := b.out.openMsg(rec.ID, inc); ok {
			openID, hasOpen = id, true
			break
		}
	}
	closeAll := func() {
		for _, inc := range a.incidents() {
			b.out.closeOpen(rec.ID, inc)
		}
	}
	if a.Edit {
		if !hasOpen {
			return nil // this chat never got the opening message (held, or paired later)
		}
		text, kb := a.Render(lang, rec.Role)
		if rec.Role == roleAlerts {
			kb = nil
		}
		err := b.api.EditMessage(cctx, rec.ID, openID, text, kb)
		// The incident stays open while the edit can still land: a retryable failure keeps the alert
		// queued, and the retry needs the message to edit. Closing it anyway made the retry find nothing
		// and drop the outcome, so the phone kept "rolls back by itself" with Keep / Roll back.
		if a.Resolves && (err == nil || !retryable(err)) {
			closeAll()
		}
		return err
	}
	// What can wait is held through quiet hours and mutes, except an end whose outage reached this
	// chat: it follows the way the outage went. An outage loud enough to come through at night was
	// followed by silence until the morning's summary, its all-clear held as mere information.
	canWait := !a.Scheduled && !a.prompt && (a.Sev == SevInfo || a.Sev == SevWarning) && !(a.Resolves && hasOpen)
	// A chat in Telegram's flood control is held for the same way: the alert joins the summary the
	// chat gets when the refusal ends, and the queue does not wait for it.
	if canWait && (inQuietHours(t, now) || !b.out.mutedUntil(rec.ID, now).IsZero() || !b.out.floodedUntil(rec.ID, now).IsZero()) {
		b.out.hold(rec.ID, a)
		if a.Resolves {
			closeAll()
		}
		return nil
	}
	text, kb := a.Render(lang, rec.Role)
	if rec.Role == roleAlerts {
		kb = nil // an alerts-only chat has no buttons to press
	}
	if !a.timed && !a.At.IsZero() && now.Sub(a.At) > lateAfter {
		text += "\n" + T(lang, "al.at", b.view(lang).clock(a.At))
	}
	opts := SendOptions{Keyboard: kb, Silent: a.Sev == SevInfo || a.Scheduled, NoPreview: true}
	// News about one incident replies to its opening message. A burst of new failures is its own
	// news, even when one of the exits had an older message; a burst of recoveries replies.
	if hasOpen && (a.Resolves || len(a.Incidents) == 0) {
		opts.ReplyTo = openID
	}
	// A flood-control refusal is not waited out here. What can wait is held for the chat's summary,
	// so nothing is lost and no later alert waits behind it; what cannot (a prompt, a critical alert)
	// goes back to deliver, which goes on to the other chats and offers it once more (floodRounds).
	m, err := b.api.SendMessage(cctx, rec.ID, text, opts)
	if d := retryAfter(err); d > 0 {
		b.out.flood(rec.ID, now.Add(d))
		if canWait {
			b.out.hold(rec.ID, a)
			if a.Resolves {
				closeAll()
			}
			return nil
		}
	}
	if err != nil {
		return err
	}
	b.delivered(rec.ID)
	if a.Resolves {
		closeAll()
		if hasOpen && a.Closed != nil {
			// Best effort: the outcome has arrived; a failed edit only leaves old buttons, which
			// answer with the present state when pressed.
			_ = b.api.EditMessage(cctx, rec.ID, openID, a.Closed(lang), nil)
		}
		return nil
	}
	// This message opens every incident it tells of that has no opening message yet; one already
	// open keeps its own.
	for _, inc := range a.incidents() {
		if _, ok := b.out.openMsg(rec.ID, inc); !ok {
			b.out.setOpen(rec.ID, inc, m.MessageID)
		}
	}
	return nil
}

// flushHeld sends each chat one summary of what was held once its quiet hours or mute end.
func (b *Bot) flushHeld(ctx context.Context) {
	t := b.st.Telegram()
	now := b.now()
	if inQuietHours(t, now) {
		return
	}
	for _, chat := range b.out.heldChats() {
		if !b.out.mutedUntil(chat, now).IsZero() || !b.out.floodedUntil(chat, now).IsZero() {
			continue
		}
		rec, ok := b.chatRecord(chat)
		held := b.out.takeHeld(chat)
		if !ok || len(held) == 0 {
			continue
		}
		lang := b.langOf(rec, nil)
		v := b.view(lang)
		var s strings.Builder
		s.WriteString(T(lang, "al.held", len(held)))
		loud := false
		for i, a := range held {
			if i == summaryLines {
				s.WriteString("\n" + T(lang, "al.held.more", len(held)-summaryLines))
				break
			}
			s.WriteString("\n<code>" + v.clock(a.At) + "</code> " + a.Line(lang))
			loud = loud || a.Sev >= SevWarning
		}
		opts := SendOptions{Silent: !loud, NoPreview: true}
		if rec.Role != roleAlerts { // an alerts-only chat has no buttons to press, as in deliverTo
			opts.Keyboard = &Keyboard{Rows: [][]InlineButton{{btn(T(lang, "b.status"), cbStatus)}}}
		}
		cctx, cancel := context.WithTimeout(ctx, sendWait)
		_, err := b.api.SendMessage(cctx, chat, s.String(), opts)
		if to := migratedTo(err); to != 0 && b.migrate(chat, to) {
			chat = to
			_, err = b.api.SendMessage(cctx, chat, s.String(), opts)
		}
		cancel()
		if err != nil && !retryable(err) {
			// A chat that refuses the summary will not take it on the next tick either: held again,
			// it was sent again every 15 seconds, for good.
			b.refused(rec, err)
			continue
		}
		if err != nil {
			b.logf("telegram: held-alert summary to %d: %v", chat, err)
			for _, a := range held {
				b.out.hold(chat, a)
			}
			if d := retryAfter(err); d > 0 {
				// This chat's flood control, not the network: the other chats' summaries still go out.
				b.out.flood(chat, now.Add(d))
				continue
			}
			return
		}
		b.delivered(chat)
	}
}
