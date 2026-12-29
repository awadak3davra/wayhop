package tgbot

import (
	"crypto/rand"
	"encoding/base32"
	"strings"
	"sync"
	"time"
)

// A button that changes something does not say what it does: it carries a random name, and what it
// means is kept here, in the daemon's memory. So a press can be checked against everything the button
// was drawn for: the chat, the person, the message, the version of the object, and the time. A
// forwarded, repeated, forged or old button does nothing.

const (
	cbAct = "a:" // + name

	actTTL      = 15 * time.Minute // a button on a settings page
	actAskTTL   = 2 * time.Minute  // the yes to a question
	maxActs     = 2000
	actSpentTTL = 10 * time.Minute
)

// act is what a button means.
type act struct {
	kind   string
	change Change
	// back is the page shown afterwards.
	back string
	arg  string
	n    int64

	chat, user int64
	msg        int64 // the message the button is in; 0 until that message is sent
	until      time.Time
	spent      bool
	card       *card
}

// card collects the buttons of one message while it is drawn, so they can be tied to the message once
// its number is known, and so that a press of one ends the others that decide the same question.
type card struct {
	t          *acts
	chat, user int64
	ttl        time.Duration
	once       bool // pressing one button spends the whole card
	names      []string
	now        time.Time
}

type acts struct {
	mu sync.Mutex
	m  map[string]*act
}

// open starts a card for one person in one chat.
func (t *acts) open(chat, user int64, now time.Time, ttl time.Duration, once bool) *card {
	time.AfterFunc(ttl+time.Second, func() { t.prune(now.Add(ttl + time.Second)) })
	return &card{t: t, chat: chat, user: user, ttl: ttl, once: once, now: now}
}

func randomName() string {
	buf := make([]byte, 10)
	if _, err := rand.Read(buf); err != nil {
		panic("tgbot: crypto/rand failed: " + err.Error())
	}
	return strings.ToLower(base32.StdEncoding.EncodeToString(buf))
}

// btn is a button that does a.
func (c *card) btn(text string, a act) InlineButton {
	a.chat, a.user, a.card = c.chat, c.user, c
	a.until = c.now.Add(c.ttl)
	name := randomName()
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	if c.t.m == nil {
		c.t.m = map[string]*act{}
	}
	if len(c.t.m) >= maxActs {
		c.t.pruneLocked(c.now)
	}
	c.t.m[name] = &a
	c.names = append(c.names, name)
	return btn(text, cbAct+name)
}

// prune drops what has run out at now.
func (t *acts) prune(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for n, a := range t.m {
		if now.After(a.until) {
			delete(t.m, n)
		}
	}
}

// pruneLocked drops what has run out, and when that is not enough the older half.
func (t *acts) pruneLocked(now time.Time) {
	for n, a := range t.m {
		if now.After(a.until) {
			delete(t.m, n)
		}
	}
	if len(t.m) < maxActs {
		return
	}
	var sum time.Duration
	for _, a := range t.m {
		sum += a.until.Sub(now)
	}
	mean := now.Add(sum / time.Duration(len(t.m)))
	for n, a := range t.m {
		if !a.until.After(mean) {
			delete(t.m, n)
		}
	}
}

// bind ties the card's buttons to the message they were sent in.
func (c *card) bind(msg int64) {
	if c == nil || msg == 0 {
		return
	}
	c.t.mu.Lock()
	defer c.t.mu.Unlock()
	for _, n := range c.names {
		if a := c.t.m[n]; a != nil {
			a.msg = msg
		}
	}
	// The message now shows this card: the buttons it showed before are not there to be pressed.
	for n, a := range c.t.m {
		if a.chat == c.chat && a.msg == msg && a.card != c && !a.spent {
			delete(c.t.m, n)
		}
	}
}

// Outcomes of a press.
const (
	actOK    = iota
	actStale // unknown here, somebody else's, in another message, or out of time
	actSpent // already pressed
)

// take spends a button and says what it means.
func (t *acts) take(name string, chat, user, msg int64, now time.Time) (act, int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	a := t.m[name]
	if a == nil || a.chat != chat || a.user != user || (a.msg != 0 && a.msg != msg) {
		return act{}, actStale
	}
	if a.spent {
		return act{}, actSpent
	}
	if now.After(a.until) {
		delete(t.m, name)
		return *a, actStale
	}
	a.spent = true
	a.until = now.Add(actSpentTTL)
	defer func() { a.arg, a.change = "", Change{} }() // what it carried may be a subscription's address
	if a.card != nil && a.card.once {
		for _, n := range a.card.names {
			if o := t.m[n]; o != nil {
				o.spent, o.until = true, a.until
				if o != a {
					o.arg, o.change = "", Change{}
				}
			}
		}
	}
	return *a, actOK
}

// dropChat forgets every button drawn for a chat: it was disconnected, or lost its role.
func (t *acts) dropChat(chat int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for n, a := range t.m {
		if a.chat == chat {
			delete(t.m, n)
		}
	}
}
