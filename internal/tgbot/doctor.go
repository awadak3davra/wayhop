package tgbot

import (
	"context"
	"errors"
	"strings"
	"time"
)

// "Why does this site not open?" The daemon looks at the site twice, straight out through the
// provider and through a tunnel, and at where the rules send it. The two answers and the route name
// the reason, and most reasons have a button that removes them.

const (
	cbDoctor   = "dc:" // + ref of the site
	doctorWait = 40 * time.Second
)

// fixes a verdict can offer.
const (
	fixNone   = ""
	fixTunnel = "tunnel" // send the site through the tunnel that opened it
	fixDirect = "direct" // send it straight out
	fixOther  = "other"  // pick another way: the one it takes is down
	fixAdd    = "add"    // there is no tunnel to try
	fixDNS    = "dns"
)

// verdict names the reason a site does not open, as a text's key, and what helps.
func (r SiteReport) verdict() (key, fix string) {
	tunnel := throughTunnel(r.Now.ID)
	switch {
	case r.Now.ID == "block":
		return "dr.blocked", fixOther
	case tunnel && r.ExitDown:
		return "dr.exitdown", fixOther
	case r.Direct == ReachNoName && r.Tunnel == ReachNoName:
		return "dr.noname", fixNone
	case tunnel && r.Tunnel == ReachOK, !tunnel && r.Direct == ReachOK:
		return "dr.opens", fixNone
	case tunnel && r.Direct == ReachOK:
		return "dr.exitrefused", fixDirect
	case !tunnel && r.Tunnel == ReachOK && r.Direct == ReachNoName:
		return "dr.dns", fixTunnel
	case !tunnel && r.Tunnel == ReachOK:
		return "dr.provider", fixTunnel
	case !tunnel && r.NoTunnel:
		return "dr.notunnel", fixAdd
	case r.Direct == ReachUnknown && r.Tunnel == ReachUnknown:
		return "dr.unknown", fixNone
	}
	return "dr.down", fixNone
}

func (v view) reach(r Reach) string {
	switch r {
	case ReachOK:
		return "🟢 " + v.t("dr.r.ok")
	case ReachBlocked:
		return "🔴 " + v.t("dr.r.blocked")
	case ReachNoName:
		return "🔴 " + v.t("dr.r.noname")
	case ReachRefused:
		return "🟠 " + v.t("dr.r.refused")
	}
	return "⚪ " + v.t("dr.r.unknown")
}

// doctorPage renders a report. c is nil for a chat that may not change anything.
func (v view) doctorPage(site string, r SiteReport, c *card) (string, *Keyboard) {
	key, fix := r.verdict()
	p := &page{view: v, c: c}
	p.line("🩺 <b>" + esc(site) + "</b>")
	p.line(v.t(key, v.dest(r.Now), v.dest(r.Via)))
	p.line("")
	p.line(v.t("dr.direct") + ": " + v.reach(r.Direct))
	if !r.NoTunnel {
		p.line(v.dest(r.Via) + ": " + v.reach(r.Tunnel))
	}
	now := v.dest(r.Now)
	if r.List != "" {
		now += " («" + esc(r.List) + "»)"
	}
	p.line(v.t("dr.now", now))
	if r.Limited != "" {
		p.line("<i>" + esc(v.daemon(r.Limited)) + "</i>")
	}
	ref := v.ref(site)
	if c != nil {
		switch fix {
		case fixTunnel:
			yes := p.change(v.t("b.fix.tunnel", truncate(r.Via.Name, maxNameR)), Change{Op: OpSite, ID: site, Value: r.Via.ID, Name: site}, "changes:0")
			yes.Style = "success"
			p.row(yes)
			p.row(p.nav(v.t("b.fix.other"), "via:s:"+ref))
		case fixDirect:
			p.row(p.change(v.t("b.fix.direct"), Change{Op: OpSite, ID: site, Value: "direct", Name: site}, "changes:0"))
			p.row(p.nav(v.t("b.fix.other"), "via:s:"+ref))
		case fixOther:
			p.row(p.nav(v.t("b.fix.other"), "via:s:"+ref), btn(v.t("b.exits"), cbExits))
		case fixAdd:
			p.row(p.nav(v.t("b.addconn"), "add"))
		}
	}
	p.row(btn(v.t("b.again"), cbDoctor+ref), btn(v.t("b.where"), cbRouteAg+ref))
	return p.end()
}

// doctor looks into a site and shows why it does not open, in m or in a new message.
func (b *Bot) doctor(ctx context.Context, v view, who Actor, site string, m *Message) {
	site = cleanTarget(site)
	if !looksLikeHost(site) {
		b.asks.set(who.Chat, "fix", b.now().Add(askFor))
		b.reply(ctx, who.Chat, v.t("dr.ask"), nil)
		return
	}
	if m == nil {
		sent, ok := b.post(ctx, who.Chat, v.t("dr.run", esc(site)), nil)
		if !ok {
			return
		}
		m = sent
	} else {
		b.show(ctx, m, v.t("dr.run", esc(site)), nil)
	}
	b.detach(func() {
		if !b.doctorMu.TryLock() { // each look opens several connections: one at a time
			b.show(ctx, m, v.t("dg.busy"), &Keyboard{Rows: [][]InlineButton{{btn(v.t("b.again"), cbDoctor+v.ref(site))}}})
			return
		}
		defer b.doctorMu.Unlock()
		cctx, cancel := context.WithTimeout(ctx, doctorWait)
		r, err := b.be.Doctor(cctx, site)
		cancel()
		if err != nil {
			text := v.t("err.backend", esc(errorText(v, err)))
			if errors.Is(err, ErrBadTarget) {
				text = v.t("rt.bad")
			}
			b.show(ctx, m, text, &Keyboard{Rows: [][]InlineButton{{btn(v.t("b.again"), cbDoctor+v.ref(site)), btn(v.t("b.status"), cbStatus)}}})
			return
		}
		var c *card
		if v.config {
			c = b.acts.open(who.Chat, who.User, b.now(), actTTL, true)
		}
		text, kb := v.doctorPage(site, r, c)
		c.bind(b.show(ctx, m, text, kb))
	})
}

// firstHost is the first site named in a sentence, "" when there is none.
func firstHost(text string) string {
	for _, w := range strings.Fields(text) {
		w = strings.Trim(w, ".,;:!?()[]{}<>\"'«»“”")
		if looksLikeHost(w) && strings.ContainsAny(cleanTarget(w), ".") {
			return cleanTarget(w)
		}
	}
	return ""
}
