package tgbot

import (
	"context"
	"strings"
	"sync"
	"time"

	"wayhop/internal/config"
)

// The PIN stands between an unlocked phone, or a stolen Telegram account, and the router. It is set in
// the panel and kept there as a hash. It is typed on buttons under a message, never as a message, so
// the chat's history does not hold it. It is asked again for what cannot be taken back.

const (
	cbKey = "k:" // + name + ":" + key

	pinAskTTL  = 2 * time.Minute
	pinOpenFor = 10 * time.Minute // changes that can be taken back do not ask again for this long
	pinMaxLen  = 12
	pinTries   = 5 // wrong ones in an hour, then the chat changes nothing for the rest of it
	pinWindow  = time.Hour
)

type pinAsk struct {
	chat, user, msg int64
	digits          []byte
	until           time.Time
	done            bool
	then            func(ctx context.Context, m *Message)
}

type pins struct {
	mu   sync.Mutex
	asks map[string]*pinAsk
	open map[int64]time.Time
	bad  map[int64][]time.Time
}

func (p *pins) ask(chat, user int64, now time.Time, then func(context.Context, *Message)) string {
	name := randomName()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.asks == nil {
		p.asks = map[string]*pinAsk{}
	}
	for n, a := range p.asks {
		if a.chat == chat || now.After(a.until) {
			delete(p.asks, n) // one keypad a chat
		}
	}
	p.asks[name] = &pinAsk{chat: chat, user: user, until: now.Add(pinAskTTL), then: then}
	return name
}

func (p *pins) bind(name string, msg int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a := p.asks[name]; a != nil {
		a.msg = msg
	}
}

// key records a press of the keypad. It runs in the poll loop, before the update is handed to a
// worker: workers run side by side, and digits typed quickly would arrive in any order.
func (p *pins) key(q *CallbackQuery, now time.Time) {
	if q == nil || q.Message == nil || !strings.HasPrefix(q.Data, cbKey) {
		return
	}
	name, key, _ := strings.Cut(strings.TrimPrefix(q.Data, cbKey), ":")
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.asks[name]
	if a == nil || !a.is(q, now) || a.done || len(key) != 1 {
		return
	}
	switch c := key[0]; {
	case c >= '0' && c <= '9' && len(a.digits) < pinMaxLen:
		a.digits = append(a.digits, c)
	case c == 'b' && len(a.digits) > 0:
		a.digits = a.digits[:len(a.digits)-1]
	case c == 'o' && len(a.digits) > 0:
		a.done = true
	}
}

func (a *pinAsk) is(q *CallbackQuery, now time.Time) bool {
	return a.chat == q.Message.Chat.ID && a.user == q.From.ID && (a.msg == 0 || a.msg == q.Message.MessageID) && !now.After(a.until)
}

// typed is how many digits the keypad holds; ok is false when it is not this person's, or is over.
func (p *pins) typed(name string, q *CallbackQuery, now time.Time) (n int, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.asks[name]
	if a == nil || !a.is(q, now) {
		return 0, false
	}
	return len(a.digits), true
}

// close ends a keypad and returns what was typed.
func (p *pins) close(name string, q *CallbackQuery, now time.Time) (*pinAsk, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a := p.asks[name]
	if a == nil || !a.is(q, now) {
		return nil, false
	}
	delete(p.asks, name)
	return a, true
}

func (p *pins) locked(chat int64, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.recentLocked(chat, now)) >= pinTries
}

func (p *pins) recentLocked(chat int64, now time.Time) []time.Time {
	var out []time.Time
	for _, t := range p.bad[chat] {
		if now.Sub(t) < pinWindow {
			out = append(out, t)
		}
	}
	return out
}

// try counts a try before it is checked, so that several keypads sent at once are several tries. It says
// how many are left if this one is wrong; ok is false when there is none to make.
func (p *pins) try(chat int64, now time.Time) (left int, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	recent := p.recentLocked(chat, now)
	if len(recent) >= pinTries {
		return 0, false
	}
	if p.bad == nil {
		p.bad = map[int64][]time.Time{}
	}
	p.bad[chat] = append(recent, now)
	return pinTries - len(p.bad[chat]), true
}

// wrong ends the time in which the PIN is not asked again.
func (p *pins) wrong(chat int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.open, chat)
}

func (p *pins) right(chat int64, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.open == nil {
		p.open = map[int64]time.Time{}
	}
	p.open[chat] = now.Add(pinOpenFor)
	delete(p.bad, chat)
}

func (p *pins) isOpen(chat int64, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return now.Before(p.open[chat])
}

// withPIN runs then once the person has shown the PIN: at once when none is set, or when it was typed
// a moment ago and the change is not a strong one. m is the message the keypad and the result go to.
func (b *Bot) withPIN(ctx context.Context, v view, who Actor, m *Message, strong bool, then func(context.Context, *Message)) {
	now := b.now()
	switch {
	case !b.be.Access().PIN:
		then(ctx, m)
		return
	case b.pins.locked(who.Chat, now):
		b.show(ctx, m, v.t("pin.locked"), v.configBack())
		return
	case !strong && b.pins.isOpen(who.Chat, now):
		then(ctx, m)
		return
	}
	name := b.pins.ask(who.Chat, who.User, now, then)
	b.pins.bind(name, b.show(ctx, m, v.t("pin.ask"), v.keypad(name)))
}

func (v view) keypad(name string) *Keyboard {
	k := func(text, key string) InlineButton { return btn(text, cbKey+name+":"+key) }
	return &Keyboard{Rows: [][]InlineButton{
		{k("1", "1"), k("2", "2"), k("3", "3")},
		{k("4", "4"), k("5", "5"), k("6", "6")},
		{k("7", "7"), k("8", "8"), k("9", "9")},
		{k("⌫", "b"), k("0", "0"), k("✅", "o")},
		{k(v.t("b.cancel"), "x")},
	}}
}

// onKey answers a press of the keypad; the digit itself is already recorded (pins.key).
func (b *Bot) onKey(ctx context.Context, v view, q *CallbackQuery, rec config.TelegramChat) {
	now := b.now()
	name, key, _ := strings.Cut(strings.TrimPrefix(q.Data, cbKey), ":")
	n, ok := b.pins.typed(name, q, now)
	if !ok {
		b.answer(ctx, q, v.t("mt.expired"), true)
		text, kb := v.ConfigMenu(b.be.Config(ctx), b.be.Access())
		b.show(ctx, q.Message, text, kb)
		return
	}
	switch {
	case key == "x":
		b.pins.close(name, q, now)
		b.answer(ctx, q, v.t("mt.cancelled"), false)
		text, kb := v.ConfigMenu(b.be.Config(ctx), b.be.Access())
		b.show(ctx, q.Message, text, kb)
		return
	case key != "o" || n == 0:
		b.answer(ctx, q, strings.Repeat("•", n), false)
		return
	}
	a, ok := b.pins.close(name, q, now)
	if !ok {
		b.answer(ctx, q, "", false) // a second tap on ✅
		return
	}
	b.answer(ctx, q, "⏳", false)
	who := actorOf(q)
	left, may := b.pins.try(rec.ID, b.now())
	right := false
	if may {
		cctx, cancel := context.WithTimeout(ctx, backendWait)
		right = b.be.CheckPIN(cctx, string(a.digits))
		cancel()
	}
	clear(a.digits)
	if !may {
		b.show(ctx, q.Message, v.t("pin.locked"), v.configBack())
		return
	}
	if !right {
		b.pins.wrong(rec.ID)
		b.journal(who, "pin.wrong", "", nil)
		if left == 0 {
			b.show(ctx, q.Message, v.t("pin.locked"), v.configBack())
			b.Notify(pinAlert(rec, b.now()))
			return
		}
		again := b.pins.ask(who.Chat, who.User, b.now(), a.then)
		b.pins.bind(again, b.show(ctx, q.Message, v.t("pin.wrong", left), v.keypad(again)))
		return
	}
	b.pins.right(rec.ID, b.now())
	a.then(ctx, q.Message)
}

// pinAlert tells the owners that somebody kept typing wrong PINs: the sign of a phone in other hands.
func pinAlert(rec config.TelegramChat, now time.Time) Alert {
	name := rec.Name
	a := simpleAlert(KindBot, SevCritical, now, func(lang string) string { return T(lang, "pin.alert", esc(name)) })
	a.Owners = true
	return a
}
