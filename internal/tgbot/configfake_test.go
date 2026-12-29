package tgbot

import (
	"context"
	"strings"
	"sync"
)

// fakeConfig is the daemon's side of the settings: it keeps to the rules of Configurator that the bot
// relies on (who may change, what weakens), and records what it was asked.
type fakeConfig struct {
	cmu     sync.Mutex
	access  Access
	pin     string
	conf    ConfigView
	catalog []Preset
	pending []PendingChange
	made    []Change
	actors  []Actor
	weakens map[Op]bool // these ask for Strong
	chErr   error
	read    []ImportSource
	readRaw []string // the data as it was when it arrived: the bot wipes it afterwards
	imp     ImportPreview
	readErr error
	saved   []string
	swapped []string
	dropped []string
	report  SiteReport
	looked  []string
	comps   []Component
	compsIn []string
	found   []FoundTunnel
	journal []JournalEntry
	pins    []string
}

func (f *fakeConfig) Access() Access {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	a := f.access
	a.PIN = f.pin != ""
	return a
}

func (f *fakeConfig) CheckPIN(_ context.Context, pin string) bool {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.pins = append(f.pins, pin)
	return pin == f.pin
}

func (f *fakeConfig) Config(context.Context) ConfigView {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	return f.conf
}

func (f *fakeConfig) Catalog(context.Context) []Preset { return f.catalog }

func (f *fakeConfig) Change(_ context.Context, who Actor, c Change) (Changed, error) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	if f.chErr != nil {
		return Changed{}, f.chErr
	}
	if f.weakens[c.Op] && !c.Strong {
		return Changed{}, ErrWeakens
	}
	f.made = append(f.made, c)
	f.actors = append(f.actors, who)
	f.conf.Pending = true
	name := c.Name
	for _, x := range f.conf.Conns {
		if x.ID == c.ID {
			name = x.Name
		}
	}
	return Changed{ID: c.ID, Name: name, Count: len(c.Values)}, nil
}

func (f *fakeConfig) PendingChanges(context.Context) ([]PendingChange, error) { return f.pending, nil }

func (f *fakeConfig) ReadImport(_ context.Context, _ Actor, src ImportSource) (ImportPreview, error) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.read = append(f.read, src)
	f.readRaw = append(f.readRaw, string(src.Data))
	return f.imp, f.readErr
}

func (f *fakeConfig) SaveImport(_ context.Context, _ Actor, ticket, group string) (ImportResult, error) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.saved = append(f.saved, ticket+"/"+group)
	r := ImportResult{GroupName: group}
	for _, it := range f.imp.Items {
		r.Added++
		r.Names = append(r.Names, it.Name)
		f.conf.Conns = append(f.conf.Conns, ConnItem{ID: strings.ToLower(it.Name), Name: it.Name, Kind: it.Kind, Enabled: true})
	}
	return r, nil
}

func (f *fakeConfig) PreviewReplace(_ context.Context, _ Actor, ticket, conn string) (ReplacePreview, error) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	c, ok := f.conf.connByID(conn)
	if !ok {
		return ReplacePreview{}, ErrGone
	}
	return ReplacePreview{Name: c.Name, Was: c.Server, Now: "new.example.net:443", NewKeys: true, Changed: []string{"MTU"}, Rev: c.Rev}, nil
}

func (f *fakeConfig) SaveReplace(_ context.Context, _ Actor, ticket, conn, rev string) error {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.swapped = append(f.swapped, ticket+"/"+conn+"/"+rev)
	return nil
}

func (f *fakeConfig) DropImport(ticket string) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.dropped = append(f.dropped, ticket)
}

func (f *fakeConfig) Doctor(_ context.Context, site string) (SiteReport, error) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.looked = append(f.looked, site)
	return f.report, nil
}

func (f *fakeConfig) Components(context.Context) ([]Component, error) { return f.comps, nil }

func (f *fakeConfig) InstallComponent(_ context.Context, _ Actor, id, version string) error {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.compsIn = append(f.compsIn, id+" "+version)
	return nil
}

func (f *fakeConfig) FoundTunnels(context.Context) []FoundTunnel { return f.found }

func (f *fakeConfig) Record(e JournalEntry) {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	f.journal = append(f.journal, e)
}

func (f *fakeConfig) Journal(limit int) []JournalEntry {
	f.cmu.Lock()
	defer f.cmu.Unlock()
	out := []JournalEntry{}
	for i := len(f.journal) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, f.journal[i])
	}
	return out
}

// sampleConfig is a router with two connections, a group, two lists and nothing pending.
func sampleConfig() ConfigView {
	nl := RouteTo{ID: "nl", Name: "NL"}
	return ConfigView{
		Known: true, Applied: true, Core: true,
		Conns: []ConnItem{
			{ID: "nl", Name: "NL", Kind: "wireguard", Server: "nl.example.net:51820", Enabled: true, UsedBy: []string{"Video"}, Rev: "r1"},
			{ID: "de", Name: "DE", Kind: "vless", Server: "de.example.net:443", Rev: "r2", NeedsCore: true},
		},
		Groups:  []GroupItem{{ID: "grp", Name: "Fast", Mode: ModeFastest, Members: []RouteTo{nl}, Kill: true, Rev: "g1"}},
		Lists:   []ListItem{{ID: "video", Name: "Video", Enabled: true, Via: nl, Own: []string{"example.com", "192.0.2.0/24"}, OwnTotal: 2, Rev: "l1"}, {ID: "work", Name: "Work", Via: RouteTo{ID: "direct"}, Rev: "l2"}},
		Default: RouteTo{ID: "direct"}, DefRev: "d1",
		DNS: DNSItem{Rev: "n1", Offers: []DNSOffer{{ID: "quad9", Name: "Quad9"}, {ID: "adguard", Name: "AdGuard"}}},
	}
}
