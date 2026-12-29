package tgbot

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Setting the router up from nothing, a step at a time. Nothing here is remembered: which step it is
// is read from the configuration itself, so the setup may be left and taken up a week later, after a
// restart, or after half of it was done in the panel.

// steps of the setup.
const (
	stepConn = iota
	stepSites
	stepDNS
	stepTest
	stepDone
)

type setupState struct{ conn, sites, dns, applied bool }

// setupOf reads how far the setup is. skipDNS: this chat said the router's own DNS is fine.
func setupOf(c ConfigView, skipDNS bool) setupState {
	s := setupState{dns: c.DNS.On || skipDNS, applied: c.Applied && !c.Pending}
	for _, x := range c.Conns {
		s.conn = s.conn || x.Enabled
	}
	s.sites = throughTunnel(c.Default.ID)
	for _, l := range c.Lists {
		s.sites = s.sites || l.Enabled && throughTunnel(l.Via.ID)
	}
	return s
}

// done: a connection, something that uses it, and a test that was kept. DNS is the person's choice.
func (s setupState) done() bool { return s.conn && s.sites && s.applied }

func (s setupState) step() int {
	switch {
	case !s.conn:
		return stepConn
	case !s.sites:
		return stepSites
	case s.applied:
		return stepDone
	case !s.dns:
		return stepDNS
	}
	return stepTest
}

// skips remembers which chats passed the DNS step by. Lost with a restart, which only asks again.
type skips struct {
	mu sync.Mutex
	m  map[int64]bool
}

func (s *skips) set(chat int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[int64]bool{}
	}
	s.m[chat] = true
}

func (s *skips) get(chat int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[chat]
}

// setupPage draws the step the setup is at, or the one arg asks for: "sites" stays on the choice of
// sites after the first one, "skip" passes DNS by.
func (b *Bot) setupPage(ctx context.Context, p *page, arg string) {
	if arg == "skip" {
		b.skipDNS.set(p.c.chat)
	}
	st := setupOf(p.cfg, b.skipDNS.get(p.c.chat))
	step := st.step()
	// A test that waits for its answer is not the end of the setup.
	fs := b.be.Pulse(ctx).FailSafe
	if step == stepDone && fs.Pending && !fs.RollbackOutstanding {
		p.line(p.t("su.title"))
		p.line("")
		p.line(p.t("su.testing", Countdown(time.Duration(fs.SecondsLeft)*time.Second)))
		p.row(applyButtons(p.lang, fs.Window)...)
		p.row(btn(p.t("b.status"), cbStatus))
		return
	}
	if arg == "sites" && st.conn {
		step = stepSites
	}
	if arg == "dns" && st.conn {
		step = stepDNS
	}
	p.line(p.t("su.title"))
	if step == stepDone {
		p.line("")
		p.line(p.t("su.done"))
		p.row(btn(p.t("b.site"), cbRoute), p.nav(p.t("b.catalog"), "cats"))
		p.row(p.nav(p.t("b.settings"), "menu"), btn(p.t("b.status"), cbStatus))
		return
	}
	for i, key := range []string{"su.conn", "su.sites", "su.dns", "su.test"} {
		mark := "▫️"
		switch {
		case i == step:
			mark = "▶️"
		case i < step:
			mark = "✅"
		}
		p.line(mark + " " + p.t(key))
	}
	p.line("")
	switch step {
	case stepConn:
		p.line(p.t("su.conn.how"))
		b.foundButtons(ctx, p, "setup")
	case stepSites:
		p.needsCore()
		p.line(p.t("su.sites.how"))
		var btns []InlineButton
		for _, x := range topPresets(p.usable(), 8) {
			if x.Added {
				btns = append(btns, p.nav("✅ "+truncate(p.daemon(x.Name), maxNameR), "list:"+p.ref(x.ID)))
				continue
			}
			btns = append(btns, p.presetButton(x, "setup:sites"))
		}
		p.pairs(btns)
		if to := p.cfg.tunnels(); len(to) == 1 && !throughTunnel(p.cfg.Default.ID) {
			p.row(p.change(p.t("b.everything"), Change{Op: OpDefault, Value: to[0].ID, Rev: p.cfg.DefRev}, "setup"))
		} else {
			p.row(p.nav(p.t("b.everything"), "via:d:-"))
		}
		p.row(p.newList("setup"), p.nav(p.t("b.catalog"), "cats"))
		if p.cfg.Core || !p.waitsForCore() { // or the button is there already
			p.locked()
		}
		if st.sites {
			p.row(p.nav(p.t("b.next"), "setup"))
		}
	case stepDNS:
		p.dns("setup")
		p.row(p.nav(p.t("b.skip"), "setup:skip"))
	case stepTest:
		p.line(p.t("su.test.how"))
		next := btn(p.t("b.testchanges"), cbAsk+actApply)
		next.Style = "success"
		p.row(next)
		p.row(p.nav(p.t("b.changes"), "changes:0"), p.nav(p.t("b.sites"), "setup:sites"))
	}
	p.row(p.nav(p.t("b.later"), "menu"))
}

// needsCore says when a connection waits for sing-box, with the way to it.
func (p *page) needsCore() {
	if p.waitsForCore() {
		i := slices.IndexFunc(p.cfg.Conns, func(c ConnItem) bool { return c.Enabled && c.NeedsCore })
		p.line("⚠️ " + p.t("cn.core", esc(p.cfg.Conns[i].Name)))
		p.row(p.nav(p.t("b.comps"), "comps"))
	}
}

func (p *page) waitsForCore() bool {
	return !p.cfg.Core && slices.ContainsFunc(p.cfg.Conns, func(c ConnItem) bool { return c.Enabled && c.NeedsCore })
}

// topPresets are the n most asked for.
func topPresets(all []Preset, n int) []Preset {
	var out []Preset
	for rank := 1; rank <= len(all) && len(out) < n; rank++ {
		for _, x := range all {
			if x.Popular == rank {
				out = append(out, x)
			}
		}
	}
	return out
}

// foundButtons offers the VPN connections the router already has.
func (b *Bot) foundButtons(ctx context.Context, p *page, back string) {
	found := b.be.FoundTunnels(ctx)
	if len(found) == 0 {
		return
	}
	p.line("")
	p.line(p.t("cn.found"))
	for _, f := range found[:min(6, len(found))] {
		p.row(p.change("🔗 "+truncate(f.Name, maxNameR)+" · "+connectionKind(f.Kind), Change{Op: OpAdopt, ID: f.ID, Kind: f.Kind, Name: f.Name}, back))
	}
}

// addPage says how to add a connection.
func (b *Bot) addPage(ctx context.Context, p *page) {
	p.line(p.t("im.how"))
	b.foundButtons(ctx, p, "conns:0")
	p.row(p.nav(p.t("b.back"), "menu"))
}
