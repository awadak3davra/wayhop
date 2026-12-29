package tgbot

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

// The settings pages: connections, lists of sites, groups, DNS, the changes not applied yet. Moving
// between pages is an ordinary button (cbPage and the page's address); a button that changes something
// is drawn through a card (acts.go).

const (
	cbPage   = "g:" // + page address
	perPage  = 8
	viaTotal = 20 // destinations offered in one picker
)

func itoa(n int) string { return strconv.Itoa(n) }

// page is a settings page being drawn.
type page struct {
	view
	c       *card
	cfg     ConfigView
	catalog []Preset
	b       strings.Builder
	rows    [][]InlineButton
}

func (p *page) line(s string)                    { p.b.WriteString(s + "\n") }
func (p *page) row(btns ...InlineButton)         { p.rows = append(p.rows, btns) }
func (p *page) nav(text, to string) InlineButton { return btn(text, cbPage+to) }

// change is a button that makes one saved change and shows back afterwards.
func (p *page) change(text string, c Change, back string) InlineButton {
	return p.c.btn(text, act{kind: doChange, change: c, back: back})
}

// pairs puts buttons two in a row. A label a phone would cut in half gets a row of its own.
func (p *page) pairs(btns []InlineButton) {
	const wide = 21
	var half []InlineButton
	for _, b := range btns {
		if len([]rune(b.Text)) > wide {
			if half != nil {
				p.rows, half = append(p.rows, half), nil
			}
			p.rows = append(p.rows, []InlineButton{b})
			continue
		}
		if half = append(half, b); len(half) == 2 {
			p.rows = append(p.rows, half)
			half = nil
		}
	}
	if half != nil {
		p.rows = append(p.rows, half)
	}
}

// configBack is the way back to the settings menu.
func (v view) configBack() *Keyboard {
	return &Keyboard{Rows: [][]InlineButton{{btn(v.t("b.settings"), cbPage+"menu"), btn(v.t("b.status"), cbStatus)}}}
}

// ConfigMenu is the settings menu.
func (v view) ConfigMenu(c ConfigView, acc Access) (string, *Keyboard) {
	p := &page{view: v, cfg: c}
	p.line(v.t("cf.title"))
	on := 0
	for _, x := range c.Conns {
		if x.Enabled {
			on++
		}
	}
	lists := 0
	for _, l := range c.Lists {
		if l.Enabled {
			lists++
		}
	}
	p.line("")
	p.line(v.t("cf.conns", on, len(c.Conns)))
	p.line(v.t("cf.lists", lists, len(c.Lists)))
	p.line(v.t("cf.default", v.dest(c.Default)))
	if c.DNS.On {
		p.line(v.t("cf.dns", esc(c.DNS.Provider)))
	} else {
		p.line(v.t("cf.dns.off"))
	}
	if !acc.PIN {
		p.line("")
		p.line("<i>" + v.t("cf.nopin") + "</i>")
	}
	if c.Pending {
		p.line("")
		p.line(v.t("cf.pending"))
		p.row(btn(v.t("b.testchanges"), cbAsk+actApply), p.nav(v.t("b.changes"), "changes:0"))
	}
	if !setupOf(c, false).done() {
		p.row(p.nav(v.t("b.setup"), "setup"))
	}
	p.row(p.nav(v.t("b.addconn"), "add"), p.nav(v.t("b.conns"), "conns:0"))
	p.row(p.nav(v.t("b.sites"), "lists:0"), p.nav(v.t("b.groups"), "groups:0"))
	p.row(p.nav(v.t("b.default"), "via:d:-"), p.nav(v.t("b.dns"), "dns"))
	p.row(p.nav(v.t("b.comps"), "comps"), p.nav(v.t("b.journal"), "log:0"))
	p.row(btn(v.t("b.maint"), cbMaint), btn(v.t("b.status"), cbStatus))
	return p.end()
}

func (p *page) end() (string, *Keyboard) {
	return strings.TrimRight(p.b.String(), "\n"), &Keyboard{Rows: p.rows}
}

// dest is a destination as people read it.
func (v view) dest(r RouteTo) string {
	switch r.ID {
	case "", "direct":
		return v.t("to.direct")
	case "block":
		return v.t("to.block")
	}
	s := "<b>" + esc(r.Name) + "</b>"
	if r.Kill {
		s += " 🛡"
	}
	return s
}

// destPlain is dest for a button.
func (v view) destPlain(r RouteTo) string {
	switch r.ID {
	case "", "direct":
		return v.t("to.direct")
	case "block":
		return v.t("to.block")
	}
	if r.Kill {
		return "🛡 " + truncate(r.Name, maxNameR)
	}
	return truncate(r.Name, maxNameR)
}

func onOff(on bool) string {
	if on {
		return "🟢"
	}
	return "⚪"
}

// usedBy names what uses an object, two by name.
func (v view) usedBy(names []string) string {
	if len(names) == 0 {
		return v.t("cf.unused")
	}
	out := make([]string, 0, 2)
	for _, n := range names[:min(2, len(names))] {
		out = append(out, "«"+esc(n)+"»")
	}
	s := strings.Join(out, ", ")
	if len(names) > 2 {
		s += v.t("st.feeds.more", len(names)-2)
	}
	return v.t("cf.usedby", s)
}

func cut[T any](all []T, n int) (part []T, page, pages int) {
	pages = max(1, (len(all)+perPage-1)/perPage)
	page = min(max(n, 0), pages-1)
	return all[page*perPage : min(len(all), (page+1)*perPage)], page, pages
}

func (p *page) conns(n int) {
	p.line(p.t("cn.title"))
	if len(p.cfg.Conns) == 0 {
		p.line("")
		p.line(p.t("cn.none"))
	}
	part, n, pages := cut(p.cfg.Conns, n)
	var btns []InlineButton
	for _, c := range part {
		btns = append(btns, p.nav(onOff(c.Enabled)+" "+truncate(c.Name, maxNameR), "conn:"+p.ref(c.ID)))
	}
	p.pairs(btns)
	if nav := p.pageNav("conns:", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	p.row(p.nav(p.t("b.addconn"), "add"), p.nav(p.t("b.back"), "menu"))
}

func (p *page) conn(id string) bool {
	c, ok := p.cfg.connByID(id)
	if !ok {
		return false
	}
	self := "conn:" + p.ref(id)
	p.line("🔌 <b>" + esc(c.Name) + "</b> · " + esc(connectionKind(c.Kind)))
	if c.Server != "" {
		p.line("<code>" + esc(c.Server) + "</code>")
	}
	p.line("")
	if c.Enabled {
		p.line("🟢 " + p.t("cn.on") + " · " + p.usedBy(c.UsedBy))
	} else {
		p.line("⚪ " + p.t("cn.off") + " · " + p.usedBy(c.UsedBy))
	}
	if c.Problem != "" {
		p.line("⚠️ " + esc(p.daemon(c.Problem)))
	}
	if c.FromSub {
		p.line("<i>" + p.t("cn.sub") + "</i>")
	}
	if c.Enabled {
		p.row(p.change(p.t("b.switchoff"), Change{Op: OpConnOff, ID: id, Name: c.Name, Rev: c.Rev}, self), btn(p.t("b.test"), cbTest+p.ref(id)))
	} else {
		p.row(p.change(p.t("b.switchon"), Change{Op: OpConnOn, ID: id, Name: c.Name, Rev: c.Rev}, self))
	}
	p.row(p.c.btn(p.t("b.rename"), act{kind: doAsk, arg: "rename", change: Change{Op: OpConnRename, ID: id, Rev: c.Rev}, back: self}))
	if !c.FromSub {
		p.rows[len(p.rows)-1] = append(p.rows[len(p.rows)-1],
			p.c.btn(p.t("b.replace"), act{kind: doAsk, arg: "replace", change: Change{ID: id, Name: c.Name}, back: self}))
	}
	p.row(p.c.btn(p.t("b.delete"), act{kind: doSure, arg: "cn.delete.ask", change: Change{Op: OpConnDelete, ID: id, Name: c.Name, Rev: c.Rev}, back: "conns:0"}),
		p.nav(p.t("b.back"), "conns:0"))
	return true
}

func (p *page) lists(n int) {
	p.line(p.t("ls.title"))
	if len(p.cfg.Lists) == 0 {
		p.line("")
		p.line(p.t("ls.none"))
	}
	part, n, pages := cut(p.cfg.Lists, n)
	var btns []InlineButton
	if len(part) > 0 {
		p.line("")
	}
	for _, l := range part {
		p.line(onOff(l.Enabled) + " " + esc(l.Name) + " → " + p.dest(l.Via))
		btns = append(btns, p.nav(onOff(l.Enabled)+" "+truncate(l.Name, maxNameR), "list:"+p.ref(l.ID)))
	}
	p.pairs(btns)
	if nav := p.pageNav("lists:", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	p.row(p.nav(p.t("b.catalog"), "cats"),
		p.newList("lists:0"))
	p.row(btn(p.t("b.site"), cbRoute), p.nav(p.t("b.back"), "menu"))
}

func (p *page) list(id string) bool {
	l, ok := p.cfg.listByID(id)
	if !ok {
		return false
	}
	self := "list:" + p.ref(id)
	p.line("🗂 <b>" + esc(l.Name) + "</b> → " + p.dest(l.Via))
	p.line("")
	if l.Enabled {
		p.line("🟢 " + p.t("ls.on"))
	} else {
		p.line("⚪ " + p.t("ls.off"))
	}
	if l.Feed {
		p.line(p.t("ls.feed", l.Loaded))
	}
	if l.OwnTotal > 0 {
		names := make([]string, 0, 6)
		for _, s := range l.Own[:min(6, len(l.Own))] {
			names = append(names, "<code>"+esc(s)+"</code>")
		}
		s := strings.Join(names, ", ")
		if l.OwnTotal > len(names) {
			s += p.t("st.feeds.more", l.OwnTotal-len(names))
		}
		p.line(p.t("ls.own", s))
	}
	if l.Devices {
		p.line("<i>" + p.t("ls.devices") + "</i>")
	}
	if l.Enabled {
		p.row(p.change(p.t("b.switchoff"), Change{Op: OpListOff, ID: id, Name: l.Name, Rev: l.Rev}, self), p.nav(p.t("b.via"), "via:l:"+p.ref(id)))
	} else {
		p.row(p.change(p.t("b.switchon"), Change{Op: OpListOn, ID: id, Name: l.Name, Rev: l.Rev}, self), p.nav(p.t("b.via"), "via:l:"+p.ref(id)))
	}
	add := []InlineButton{p.c.btn(p.t("b.addsites"), act{kind: doAsk, arg: "sites", change: Change{Op: OpListAdd, ID: id, Name: l.Name}, back: self})}
	if l.OwnTotal > 0 {
		add = append(add, p.nav(p.t("b.dropsites"), "own:"+p.ref(id)+":0"))
	}
	p.rows = append(p.rows, add)
	last := []InlineButton{}
	if l.Feed {
		last = append(last, p.change(p.t("b.fetch"), Change{Op: OpListFetch, ID: id, Name: l.Name}, self))
	}
	p.rows = append(p.rows, append(last, p.c.btn(p.t("b.delete"),
		act{kind: doSure, arg: "ls.delete.ask", change: Change{Op: OpListDelete, ID: id, Name: l.Name, Rev: l.Rev}, back: "lists:0"})))
	p.row(p.nav(p.t("b.back"), "lists:0"))
	return true
}

// own is a list's own entries, each a button that takes it out.
func (p *page) own(id string, n int) bool {
	l, ok := p.cfg.listByID(id)
	if !ok {
		return false
	}
	p.line("🗂 <b>" + esc(l.Name) + "</b>")
	p.line(p.t("ls.drop.hint"))
	part, n, pages := cut(l.Own, n)
	var btns []InlineButton
	for _, s := range part {
		btns = append(btns, p.change("✖ "+truncate(s, maxNameR), Change{Op: OpListDrop, ID: id, Value: s}, "own:"+p.ref(id)+":"+itoa(n)))
	}
	p.pairs(btns)
	if nav := p.pageNav("own:"+p.ref(id)+":", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	p.row(p.nav(p.t("b.back"), "list:"+p.ref(id)))
	return true
}

// via picks where a list, a site or everything else goes.
func (p *page) via(what, ref, id string) bool {
	var now, back string
	var make func(to string) Change
	switch what {
	case "l":
		l, ok := p.cfg.listByID(id)
		if !ok {
			return false
		}
		p.line(p.t("via.list", "«"+esc(l.Name)+"»"))
		now, back = l.Via.ID, "list:"+ref
		make = func(to string) Change { return Change{Op: OpListVia, ID: id, Value: to, Name: l.Name, Rev: l.Rev} }
	case "s":
		p.line(p.t("via.one", "<b>"+esc(id)+"</b>"))
		now, back = "-", "lists:0"
		make = func(to string) Change { return Change{Op: OpSite, ID: id, Value: to, Name: id} }
	case "p":
		pr, ok := presetByID(p.presets(), id)
		if !ok {
			return false
		}
		p.line(p.t("via.list", "«"+esc(p.daemon(pr.Name))+"»"))
		now, back = "-", "cats"
		make = func(to string) Change { return Change{Op: OpListPreset, ID: id, Value: to, Name: p.daemon(pr.Name)} }
	default:
		p.line(p.t("via.default"))
		now, back = p.cfg.Default.ID, "menu"
		if now == "" {
			now = "direct"
		}
		make = func(to string) Change { return Change{Op: OpDefault, Value: to, Rev: p.cfg.DefRev} }
	}
	p.pick(now, back, what != "d", make)
	return true
}

// pick offers the destinations. block: blocking is one of them, which for everything at once is not.
func (p *page) pick(now, back string, block bool, make func(to string) Change) {
	var btns []InlineButton
	for _, t := range firstRoutes(p.cfg.tunnels(), viaTotal) {
		mark := ""
		if t.ID == now {
			mark = "✓ "
		}
		btns = append(btns, p.change(mark+p.destPlain(t), make(t.ID), back))
	}
	p.pairs(btns)
	if len(btns) == 0 {
		p.line("<i>" + p.t("via.none") + "</i>")
		p.row(p.nav(p.t("b.addconn"), "add"))
	}
	fixed := []InlineButton{}
	for _, to := range []string{"direct", "block"} {
		if to == "block" && !block {
			continue
		}
		mark := ""
		if to == now {
			mark = "✓ "
		}
		fixed = append(fixed, p.change(mark+p.destPlain(RouteTo{ID: to}), make(to), back))
	}
	p.rows = append(p.rows, fixed)
	p.row(p.nav(p.t("b.back"), back))
}

func firstRoutes(r []RouteTo, n int) []RouteTo { return r[:min(n, len(r))] }

func (p *page) groups(n int) {
	p.line(p.t("gr.title"))
	if len(p.cfg.Groups) == 0 {
		p.line("")
		p.line(p.t("gr.none"))
	}
	part, n, pages := cut(p.cfg.Groups, n)
	var btns []InlineButton
	for _, g := range part {
		btns = append(btns, p.nav(p.destPlain(RouteTo{ID: g.ID, Name: g.Name, Kill: g.Kill}), "group:"+p.ref(g.ID)))
	}
	p.pairs(btns)
	if nav := p.pageNav("groups:", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	var on []string
	for _, c := range p.cfg.Conns {
		if c.Enabled {
			on = append(on, c.ID)
		}
	}
	if len(on) >= 2 && len(on) <= 30 {
		p.row(p.change(p.t("b.newgroup"), Change{Op: OpGroupNew, Name: p.t("gr.newname"), Value: ModeFastest, Values: on}, "groups:0"))
	}
	p.row(p.nav(p.t("b.back"), "menu"))
}

func (p *page) group(id string) bool {
	g, ok := p.cfg.groupByID(id)
	if !ok {
		return false
	}
	self := "group:" + p.ref(id)
	p.line("🧭 <b>" + esc(g.Name) + "</b> · " + p.t("gr.mode."+g.Mode))
	names := make([]string, 0, len(g.Members))
	for _, m := range g.Members[:min(8, len(g.Members))] {
		if m.ID == "direct" {
			names = append(names, p.t("to.direct"))
			continue
		}
		names = append(names, esc(m.Name))
	}
	s := strings.Join(names, " · ")
	if len(g.Members) > 8 {
		s += p.t("st.feeds.more", len(g.Members)-8)
	}
	p.line(s)
	p.line("")
	p.line(p.usedBy(g.UsedBy))
	if g.Kill {
		p.line("🛡 " + p.t("gr.kill.on"))
	}
	var modes []InlineButton
	for _, m := range []string{ModeFastest, ModeOrder} {
		mark := ""
		if g.Mode == m {
			mark = "✓ "
		}
		modes = append(modes, p.change(mark+p.t("gr.mode."+m), Change{Op: OpGroupMode, ID: id, Value: m, Name: g.Name, Rev: g.Rev}, self))
	}
	p.rows = append(p.rows, modes)
	if g.Kill {
		p.row(p.change(p.t("b.kill.off"), Change{Op: OpGroupKill, ID: id, Name: g.Name, Value: "off", Rev: g.Rev}, self))
	} else {
		p.row(p.change(p.t("b.kill.on"), Change{Op: OpGroupKill, ID: id, Name: g.Name, Value: "on", Rev: g.Rev}, self))
	}
	p.row(p.nav(p.t("b.members"), "members:"+p.ref(id)+":0"),
		p.c.btn(p.t("b.delete"), act{kind: doSure, arg: "gr.delete.ask", change: Change{Op: OpGroupDel, ID: id, Name: g.Name, Rev: g.Rev}, back: "groups:0"}))
	p.row(p.nav(p.t("b.back"), "groups:0"))
	return true
}

// members puts connections into a group and takes them out.
func (p *page) members(id string, n int) bool {
	g, ok := p.cfg.groupByID(id)
	if !ok {
		return false
	}
	in := map[string]bool{}
	for _, m := range g.Members {
		in[m.ID] = true
	}
	p.line("🧭 <b>" + esc(g.Name) + "</b>")
	p.line(p.t("gr.members.hint"))
	part, n, pages := cut(p.cfg.Conns, n)
	self := "members:" + p.ref(id) + ":" + itoa(n)
	var btns []InlineButton
	for _, c := range part {
		op, mark := OpGroupAdd, "⬜ "
		if in[c.ID] {
			op, mark = OpGroupDrop, "✅ "
		}
		btns = append(btns, p.change(mark+truncate(c.Name, maxNameR), Change{Op: op, ID: id, Value: c.ID, Name: g.Name, Rev: g.Rev}, self))
	}
	p.pairs(btns)
	if nav := p.pageNav("members:"+p.ref(id)+":", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	p.row(p.nav(p.t("b.back"), "group:"+p.ref(id)))
	return true
}

func (p *page) dns(back string) {
	d := p.cfg.DNS
	p.line(p.t("ds.title"))
	p.line("")
	switch {
	case !d.On:
		p.line(p.t("ds.off"))
	case d.Via == "":
		p.line(p.t("ds.on", esc(d.Provider), p.t("to.direct")))
	default:
		p.line(p.t("ds.on", esc(d.Provider), esc(d.Via)))
	}
	if d.On && d.LeakProof {
		p.line("🛡 " + p.t("ds.leak"))
	}
	p.line("<i>" + p.t("ds.hint") + "</i>")
	var btns []InlineButton
	for _, o := range d.Offers {
		mark := ""
		if d.On && o.Name == d.Provider {
			mark = "✓ "
		}
		btns = append(btns, p.change(mark+truncate(p.daemon(o.Name), 48), Change{Op: OpDNSUse, Value: o.ID, Rev: d.Rev}, back))
	}
	p.pairs(btns)
	if d.On && back == "dns" {
		leak := Change{Op: OpDNSLeak, Value: "on", Rev: d.Rev}
		key := "b.leak.on"
		if d.LeakProof {
			leak.Value, key = "off", "b.leak.off"
		}
		p.row(p.change(p.t(key), leak, back))
		p.row(p.c.btn(p.t("b.dnsoff"), act{kind: doSure, arg: "ds.off.ask", change: Change{Op: OpDNSOff, Rev: d.Rev}, back: back}))
	}
}

// value is one side of a changed field.
func (p *page) value(s string) string {
	switch s {
	case "On":
		return p.t("cn.on")
	case "Off":
		return p.t("cn.off")
	}
	return truncate(orDash(s), 60)
}

func (p *page) changes(list []PendingChange, err error, n int) {
	p.line(p.t("ch.title"))
	p.line("")
	switch {
	case err != nil:
		p.line(p.t("err.backend", esc(errorText(p.view, err))))
	case len(list) == 0 && p.cfg.Pending: // no applied configuration to compare with
		p.line(p.t("ch.first"))
		p.row(btn(p.t("b.testchanges"), cbAsk+actApply))
	case len(list) == 0:
		p.line(p.t("mt.pending.none"))
	}
	part, n, pages := cut(list, n)
	var btns []InlineButton
	for i, c := range part {
		num := itoa(n*perPage + i + 1)
		s := num + ". " + changeIcon(c.What) + " " + p.kindName(c.Kind) + " «" + esc(truncate(c.Name, 60)) + "»"
		switch {
		case c.Before != "" || c.After != "":
			field := p.daemon(c.Fields[0])
			if c.Fields[0] == "Kill switch" {
				field = "kill switch" // by the name it has everywhere in the chat
			}
			s += ": " + esc(field) + " " + esc(p.value(c.Before)) + " → " + esc(p.value(c.After))
		case len(c.Fields) > 0:
			var fs []string
			for _, f := range c.Fields[:min(3, len(c.Fields))] {
				fs = append(fs, esc(p.daemon(f)))
			}
			s += ": " + strings.Join(fs, ", ")
			if len(c.Fields) > 3 {
				s += p.t("st.feeds.more", len(c.Fields)-3)
			}
		}
		p.line(s)
		if c.CanUndo {
			btns = append(btns, p.change("↩️ "+num, Change{Op: OpUndo, ID: c.ID, Kind: c.Kind, Name: c.Name, Rev: c.Rev}, "changes:"+itoa(n)))
		}
	}
	for i := 0; i < len(btns); i += 4 {
		p.rows = append(p.rows, btns[i:min(i+4, len(btns))])
	}
	if nav := p.pageNav("changes:", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	if len(list) > 0 {
		p.row(btn(p.t("b.testchanges"), cbAsk+actApply),
			p.c.btn(p.t("b.undoall"), act{kind: doSure, arg: "ch.undo.ask", change: Change{Op: OpUndoAll, Rev: list[0].Rev}, back: "changes:0"}))
	}
	p.row(p.nav(p.t("b.back"), "menu"))
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func changeIcon(what string) string {
	switch what {
	case "added":
		return "➕"
	case "removed":
		return "➖"
	}
	return "✏️"
}

func (v view) kindName(kind string) string {
	if _, ok := msgs["ch.kind."+kind]; ok {
		return v.t("ch.kind." + kind)
	}
	return esc(kind)
}

func (p *page) comps(list []Component, err error) {
	p.line(p.t("cp.title"))
	p.line("")
	if err != nil {
		p.line(p.t("err.backend", esc(errorText(p.view, err))))
	}
	for _, c := range list {
		switch {
		case c.Installed == "":
			p.line("⚪ " + esc(c.Name) + " · " + p.t("cp.absent"))
			if c.Latest != "" && c.Package == "" {
				p.row(p.c.btn(p.t("b.compadd", c.Name), act{kind: doComp, arg: c.ID, change: Change{Value: c.Latest, Name: c.Name}, back: "comps"}))
			}
		case c.Latest != "":
			p.line("⬆️ " + esc(c.Name) + " · " + esc(c.Installed) + " → " + esc(c.Latest))
			if c.Package == "" {
				p.row(p.c.btn(p.t("b.compup", c.Name, c.Latest), act{kind: doComp, arg: c.ID, change: Change{Value: c.Latest, Name: c.Name}, back: "comps"}))
			} else {
				p.line("   <i>" + p.t("cp.package", esc(c.Package)) + "</i>")
			}
		default:
			p.line("🟢 " + esc(c.Name) + " · " + esc(c.Installed))
		}
	}
	p.row(btn(p.t("b.updates"), cbDo+actUpdate), p.nav(p.t("b.back"), "menu"))
}

// catalogue pages.

func (p *page) presets() []Preset { return p.catalog }

func presetByID(all []Preset, id string) (Preset, bool) {
	for _, x := range all {
		if x.ID == id {
			return x, true
		}
	}
	return Preset{}, false
}

// usable are the ready-made lists this router can carry.
func (p *page) usable() []Preset {
	var out []Preset
	for _, x := range p.catalog {
		if !x.NeedsCore || p.cfg.Core {
			out = append(out, x)
		}
	}
	return out
}

func categories(all []Preset) []string {
	var out []string
	seen := map[string]bool{}
	for _, x := range all {
		if !seen[x.Category] {
			seen[x.Category] = true
			out = append(out, x.Category)
		}
	}
	return out
}

func (p *page) cats() {
	p.line(p.t("ct.title"))
	all := p.usable()
	for i, c := range categories(all) {
		p.row(p.nav(truncate(p.daemon(c), 48), "cat:"+itoa(i)+":0"))
	}
	p.locked()
	p.row(p.nav(p.t("b.back"), "lists:0"))
}

// locked says how many ready-made lists wait for sing-box, with the way to it.
func (p *page) locked() {
	if hidden := len(p.catalog) - len(p.usable()); hidden > 0 {
		p.line("<i>" + p.t("ct.core", hidden) + "</i>")
		p.row(p.nav(p.t("b.comps"), "comps"))
	}
}

func (p *page) newList(back string) InlineButton {
	return p.c.btn(p.t("b.newlist"), act{kind: doAsk, arg: "newlist", change: Change{Op: OpListNew, Name: p.t("ls.mine")}, back: back})
}

func (p *page) cat(i, n int) bool {
	all := p.usable()
	names := categories(all)
	if i < 0 || i >= len(names) {
		return false
	}
	var in []Preset
	for _, x := range all {
		if x.Category == names[i] {
			in = append(in, x)
		}
	}
	p.line("🗂 <b>" + esc(p.daemon(names[i])) + "</b>")
	p.line(p.t("ct.hint"))
	part, n, pages := cut(in, n)
	for _, x := range part {
		if x.Added {
			p.row(p.nav("✅ "+truncate(p.daemon(x.Name), 44), "list:"+p.ref(x.ID)))
			continue
		}
		p.row(p.presetButton(x, "cat:"+itoa(i)+":"+itoa(n)))
	}
	if nav := p.pageNav("cat:"+itoa(i)+":", n, pages); nav != nil {
		p.rows = append(p.rows, nav)
	}
	p.row(p.nav(p.t("b.back"), "cats"))
	return true
}

// presetButton adds a ready-made list: at once where there is one obvious destination, else after
// asking which.
func (p *page) presetButton(x Preset, back string) InlineButton {
	label := "➕ " + truncate(p.daemon(x.Name), 44)
	if x.Suggest == "block" || x.Suggest == "direct" {
		return p.change(label, Change{Op: OpListPreset, ID: x.ID, Value: x.Suggest, Name: p.daemon(x.Name)}, back)
	}
	if to := p.cfg.tunnels(); len(to) == 1 {
		return p.change(label, Change{Op: OpListPreset, ID: x.ID, Value: to[0].ID, Name: p.daemon(x.Name)}, back)
	}
	return p.nav(label, "via:p:"+p.ref(x.ID))
}

// errNoPage is an address no page answers to.
var errNoPage = errors.New("no such page")

// draw renders a settings page by its address.
func (b *Bot) draw(ctx context.Context, v view, who Actor, addr, note string) (string, *Keyboard, *card, error) {
	cctx, cancel := context.WithTimeout(ctx, backendWait)
	defer cancel()
	p := &page{view: v, c: b.acts.open(who.Chat, who.User, b.now(), actTTL, false)}
	name, arg, _ := strings.Cut(addr, ":")
	switch name { // the pages that need no configuration, or read more than it
	case "log":
		n, _ := strconv.Atoi(arg)
		text, kb := v.Journal(b.be.Journal(200), n)
		return withNote(note, text), kb, nil, nil
	}
	p.cfg = b.be.Config(cctx)
	if !p.cfg.Known {
		return withNote(note, v.t("cf.unknown")), v.configBack(), nil, nil
	}
	ref, num, _ := strings.Cut(arg, ":")
	n, _ := strconv.Atoi(num)
	first, _ := strconv.Atoi(ref)
	id, found := b.refs.resolve(ref)
	ok := true
	switch name {
	case "", "menu":
		text, kb := v.ConfigMenu(p.cfg, b.be.Access())
		return withNote(note, text), kb, nil, nil
	case "conns":
		p.conns(first)
	case "conn":
		ok = found && p.conn(id)
	case "lists":
		p.lists(first)
	case "list":
		ok = found && p.list(id)
	case "own":
		ok = found && p.own(id, n)
	case "via":
		what, r, _ := strings.Cut(arg, ":")
		id, found = b.refs.resolve(r)
		p.catalog = b.be.Catalog(cctx)
		ok = (found || what == "d") && p.via(what, r, id)
	case "groups":
		p.groups(first)
	case "group":
		ok = found && p.group(id)
	case "members":
		ok = found && p.members(id, n)
	case "dns":
		p.dns("dns")
		p.row(p.nav(p.t("b.back"), "menu"))
	case "changes":
		list, err := b.be.PendingChanges(cctx)
		p.changes(list, err, first)
	case "comps":
		cancel()
		lctx, lcancel := context.WithTimeout(ctx, 25*time.Second)
		list, err := b.be.Components(lctx)
		lcancel()
		p.comps(list, err)
	case "cats":
		p.catalog = b.be.Catalog(cctx)
		p.cats()
	case "cat":
		p.catalog = b.be.Catalog(cctx)
		ok = p.cat(first, n)
	case "setup":
		p.catalog = b.be.Catalog(cctx)
		b.setupPage(cctx, p, ref)
	case "add":
		b.addPage(cctx, p)
	default:
		return "", nil, nil, errNoPage
	}
	if !ok {
		return "", nil, nil, ErrGone
	}
	if p.cfg.Pending && name != "changes" && name != "setup" && name != "add" && name != "comps" {
		p.rows = append(p.rows, []InlineButton{btn(v.t("b.testchanges"), cbAsk+actApply)})
	}
	text, kb := p.end()
	return withNote(note, text), kb, p.c, nil
}

func withNote(note, text string) string {
	if note == "" {
		return text
	}
	return note + "\n\n" + text
}

// showPage shows a settings page in m, with a line above it about what was just done.
func (b *Bot) showPage(ctx context.Context, v view, who Actor, m *Message, addr, note string) {
	text, kb, c, err := b.draw(ctx, v, who, addr, note)
	if err != nil {
		if note == "" {
			note = "<i>" + v.t("cf.gone") + "</i>"
		}
		text, kb, c, err = b.draw(ctx, v, who, "menu", note)
		if err != nil {
			return
		}
	}
	id := b.show(ctx, m, text, kb)
	c.bind(id)
	if id != 0 {
		m.MessageID = id
	}
}
