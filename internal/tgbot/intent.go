package tgbot

import (
	"context"
	"strings"
)

// A sentence typed to the bot is answered with the page it is about. It is a list of words, not a
// guess by a machine that was sent the text: nothing leaves the router, and a sentence never changes
// anything by itself, it only opens the page with the button.

type intent struct {
	page  string   // a settings page, or one of the words below
	words []string // beginnings of words, any of them
	also  []string // when not empty, one of these as well
}

const (
	inDoctor  = "!doctor"
	inStatus  = "!status"
	inExits   = "!exits"
	inEvents  = "!events"
	inDevices = "!devices"
	inSpeed   = "!speed"
	inDiag    = "!diag"
	inMaint   = "!maint"
	inHelp    = "!help"
)

// intents are tried in order: the narrow ones first.
var intents = []intent{
	{inDoctor, []string{"why", "почему", "чому"}, []string{"open", "load", "work", "откр", "груз", "работ", "відкр", "вантаж", "прац"}},
	{inDoctor, []string{"not", "doesn", "won't", "can't", "не"}, []string{"open", "load", "откр", "груз", "відкр", "вантаж"}},
	{"setup", []string{"setup"}, nil},
	{"setup", []string{"set", "start", "настро", "налашт"}, []string{"up", "scratch", "begin", "нуля", "начал", "сначал", "спочат", "початк"}},
	{"add", []string{"add", "import", "new", "добав", "импорт", "нов", "дода", "імпорт"}, []string{"tunnel", "vpn", "connection", "config", "file", "тунн", "впн", "подключ", "конфиг", "файл", "тунел", "підключ", "конфіг"}},
	{"dns", []string{"dns", "днс"}, nil},
	{"changes:0", []string{"change", "pending", "undo", "измен", "отмен", "зміни", "скасув"}, nil},
	{"log:0", []string{"journal", "журнал"}, nil},
	{"groups:0", []string{"group", "failover", "групп", "резерв", "груп"}, nil},
	{"cats", []string{"catalog", "каталог", "ready", "готов"}, nil},
	{"lists:0", []string{"list", "site", "список", "списк", "сайт"}, nil},
	{inSpeed, []string{"speed", "slow", "скорост", "медлен", "швидк", "повільн"}, nil},
	{"comps", []string{"component", "engine", "компонент"}, nil},
	{inMaint, []string{"update", "restart", "backup", "обнов", "перезап", "бэкап", "копи", "онов"}, nil},
	{"conns:0", []string{"connection", "tunnel", "подключен", "туннел", "підключен", "тунел"}, nil},
	{inDevices, []string{"device", "who", "устройств", "кто", "пристр", "хто"}, nil},
	{inEvents, []string{"event", "happen", "событ", "случил", "поді", "сталос"}, nil},
	{inExits, []string{"exit", "country", "выход", "страна", "вихід", "країн"}, nil},
	{inDiag, []string{"check", "diagnos", "провер", "диагност", "перевір", "діагност"}, nil},
	{inStatus, []string{"status", "статус", "работает", "працює", "how", "как", "як"}, nil},
	{"menu", []string{"setting", "config", "настрой", "параметр", "налаштув"}, nil},
	{inHelp, []string{"help", "помо", "умеешь", "допомо", "вмієш"}, nil},
}

// intentOf says which page a sentence is about, "" when no word of it is known.
func intentOf(text string) string {
	words := strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return strings.ContainsRune(" \t\n\r,.;:!?()\"«»", r) })
	has := func(starts []string) bool {
		for _, w := range words {
			for _, s := range starts {
				if strings.HasPrefix(w, s) {
					return true
				}
			}
		}
		return false
	}
	for _, in := range intents {
		if has(in.words) && (len(in.also) == 0 || has(in.also)) {
			return in.page
		}
	}
	return ""
}

// understand answers a sentence typed in a private chat. False: it is about nothing the bot knows.
func (b *Bot) understand(ctx context.Context, v view, who Actor, text string) bool {
	host := firstHost(text)
	what := intentOf(text)
	if host != "" {
		switch {
		case what == inDoctor:
			b.doctor(ctx, v, who, host, nil)
		case v.config && namesTunnel(text):
			b.postPage(ctx, v, who, "via:s:"+b.refs.ref(host), "")
		default:
			b.route(ctx, v, who.Chat, host, nil)
		}
		return true
	}
	render := func(f func() (string, *Keyboard)) bool { b.reply(ctx, who.Chat, "", f); return true }
	switch what {
	case "":
		return false
	case inDoctor:
		b.doctor(ctx, v, who, "", nil)
		return true
	case inStatus:
		return render(func() (string, *Keyboard) { return v.Status(b.status(ctx)) })
	case inExits:
		return render(func() (string, *Keyboard) { return v.Exits(b.status(ctx), 0) })
	case inEvents:
		return render(func() (string, *Keyboard) { return v.Events(b.be.Events(256), 0) })
	case inDevices:
		b.devices(ctx, v, who.Chat, nil)
		return true
	case inDiag:
		b.diag(ctx, v, who.Chat, nil, nil)
		return true
	case inHelp:
		return render(func() (string, *Keyboard) { return v.Help(v.role) })
	case inSpeed, inMaint:
		if v.role != roleOwner {
			return render(v.More)
		}
		if what == inSpeed {
			return render(func() (string, *Keyboard) { return b.speedAsk(ctx, v, who.Chat, "") })
		}
		return render(func() (string, *Keyboard) { return v.Maintenance(b.status(ctx)) })
	}
	if !v.config {
		return false
	}
	b.postPage(ctx, v, who, what, "")
	return true
}

// namesTunnel: "send example.com through the VPN".
func namesTunnel(text string) bool {
	text = strings.ToLower(text)
	for _, w := range []string{"vpn", "впн", "through", "via", "через", "direct", "напрям", "block", "заблок"} {
		if strings.Contains(text, w) {
			return true
		}
	}
	return false
}
