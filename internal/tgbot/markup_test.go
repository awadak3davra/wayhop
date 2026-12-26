package tgbot

import (
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// hostile are the strings other people choose: names from share links, host names devices give
// themselves, a server's error text, a matcher's wording.
var hostile = []string{`<x9>&"'`, "</b><x9>", "a\nb <x9>", "domain_suffix <x9>", "domain <x9>&", "<x9> — needs the on-router dataset",
	"&lt;x9&gt;", "\u202e<x9>", strings.Repeat("<x9>&", 80), "", "alive", "down", "nl-1", "direct", "block", "https://x9.example/<x9>?a=1&b=2"}

func fill(r *rand.Rand, v reflect.Value, depth int) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(hostile[r.Intn(len(hostile))])
	case reflect.Bool:
		v.SetBool(r.Intn(2) == 0)
	case reflect.Int, reflect.Int64, reflect.Int32:
		if v.Type() == reflect.TypeOf(time.Duration(0)) {
			v.SetInt(int64(time.Duration(r.Intn(200000)) * time.Second))
			return
		}
		v.SetInt(int64(r.Intn(6)))
	case reflect.Uint64, reflect.Uint32, reflect.Uint:
		v.SetUint(uint64(r.Intn(1 << 30)))
	case reflect.Float64:
		v.SetFloat(r.Float64() * 100)
	case reflect.Slice:
		n := r.Intn(5)
		if r.Intn(8) == 0 {
			n = 60
		}
		if depth > 3 {
			n = r.Intn(2)
		}
		s := reflect.MakeSlice(v.Type(), n, n)
		for i := range n {
			fill(r, s.Index(i), depth+1)
		}
		v.Set(s)
	case reflect.Func: // the daemon's sentence in a language: func(lang string) string
		s := hostile[r.Intn(len(hostile))]
		v.Set(reflect.ValueOf(func(string) string { return s }))
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		fill(r, p.Elem(), depth+1)
		v.Set(p)
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			if r.Intn(4) > 0 {
				v.Set(reflect.ValueOf(testNow.Add(-time.Duration(r.Intn(90000)) * time.Second)))
			}
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).Name == "Window" {
				v.Field(i).SetString("a1b2c3d4") // the daemon's own hash, not text from outside
				continue
			}
			if v.Field(i).CanSet() {
				fill(r, v.Field(i), depth+1)
			}
		}
	}
}

func made[T any](r *rand.Rand) T { var x T; fill(r, reflect.ValueOf(&x).Elem(), 0); return x }

var okTagRE = regexp.MustCompile(`^<(/?)(b|i|u|s|code|pre|blockquote|a)( expandable| href="[^"<>]*")?>`)
var okEntityRE = regexp.MustCompile(`^&(amp|lt|gt|quot|#39|#34);`)

func markupProblem(s string) string {
	var open []string
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			m := okTagRE.FindStringSubmatch(s[i:])
			if m == nil {
				return "raw < at " + s[i:min(len(s), i+40)]
			}
			if m[1] == "" {
				open = append(open, m[2])
			} else if len(open) == 0 || open[len(open)-1] != m[2] {
				return "closes " + m[2] + " with open " + fmt.Sprint(open)
			} else {
				open = open[:len(open)-1]
			}
			i += len(m[0]) - 1
		case '&':
			if !okEntityRE.MatchString(s[i:]) {
				return "raw & at " + s[i:min(len(s), i+40)]
			}
		}
	}
	if len(open) > 0 {
		return "left open " + fmt.Sprint(open)
	}
	if strings.Contains(s, "%!") {
		return "bad format " + s[strings.Index(s, "%!"):]
	}
	return ""
}

// Every screen and alert, in every language, with text other people choose in every field: no message
// carries it as markup, closes its tags wrongly, passes Telegram's limits or has a button it refuses.
func TestHostileTextNeverBecomesMarkup(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	refs := newRefTable()
	seen := map[string]int{}
	check := func(what, text string, kb *Keyboard) {
		seen[what]++
		if p := markupProblem(fit(text)); p != "" && seen["!"+what] < 2 {
			seen["!"+what]++
			t.Errorf("%s: %s", what, p)
		}
		if n := textLen(fit(text)); n > 4096 && seen["!len"+what] < 1 {
			seen["!len"+what]++
			t.Errorf("%s: %d characters", what, n)
		}
		if strings.TrimSpace(stripTags(text)) == "" && seen["!e"+what] < 1 {
			seen["!e"+what]++
			t.Errorf("%s: empty message", what)
		}
		if kb == nil {
			return
		}
		for _, row := range kb.Rows {
			for _, b := range row {
				if (len(b.CallbackData) > 64 || b.CallbackData == "" || strings.TrimSpace(b.Text) == "") && seen["!kb"+what] < 1 {
					seen["!kb"+what]++
					t.Errorf("%s: button %q data %d bytes %q", what, b.Text, len(b.CallbackData), b.CallbackData)
				}
			}
		}
	}
	for i := range 300 {
		lang := Languages[i%len(Languages)]
		v := view{lang: lang, now: testNow, ref: refs.ref, role: []string{roleOwner, roleViewer}[i%2]}
		s := made[Status](r)
		for name, f := range map[string]func() (string, *Keyboard){
			"status": func() (string, *Keyboard) { return v.Status(s) }, "exits": func() (string, *Keyboard) { return v.Exits(s, r.Intn(3)) },
			"exit": func() (string, *Keyboard) { return v.Exit(made[Exit](r), "") }, "events": func() (string, *Keyboard) { return v.Events(made[EventLog](r), r.Intn(3)) },
			"trace": func() (string, *Keyboard) { return v.Trace(made[Trace](r), s) }, "devices": func() (string, *Keyboard) { return v.Devices(made[DeviceList](r)) },
			"diag": func() (string, *Keyboard) { return v.Diag(made[[]Check](r), testNow) }, "ping": func() (string, *Keyboard) { return v.Ping(made[PingResult](r)), nil },
			"lookup": func() (string, *Keyboard) { return v.Lookup(made[LookupResult](r)), nil }, "speed": func() (string, *Keyboard) { return v.Speed(made[SpeedReport](r)), nil },
			"update": func() (string, *Keyboard) { return v.Update(made[UpdateInfo](r)) }, "digest": func() (string, *Keyboard) { return v.Digest(made[digest](r)) },
			"maint": func() (string, *Keyboard) { return v.Maintenance(s) }, "routing": func() (string, *Keyboard) { return v.Routing(s) },
		} {
			text, kb := f()
			check(name, text, kb)
		}
		alerts := map[string]Alert{"a.update": updateAlert(made[UpdateInfo](r), testNow), "a.boot": bootAlert(made[BootInfo](r), testNow),
			"a.list": listUpdateAlert(made[Event](r)), "a.comp": componentUpdateAlert(made[Event](r)), "a.pending": pendingChangesAlert(made[Event](r)),
			"a.dns": dnsResolverFailAlert(made[Event](r)), "a.underlay": underlayAlert(made[Event](r)), "a.switch": groupSwitch(made[Event](r), s),
			"a.down": exitDown(made[Event](r), s), "a.manydown": manyDown([]Event{made[Event](r), made[Event](r), made[Event](r)}, s), "a.up": exitUp(made[Event](r), time.Hour),
			"a.core": coreDown(testNow, time.Minute, hostile[r.Intn(len(hostile))]), "a.restart": coreRestarted(testNow, made[CorePulse](r), made[CorePulse](r)),
			"a.rbfail": applyRollbackFailed(testNow, hostile[r.Intn(len(hostile))]), "a.closedfail": applyClosedRollbackFailed(testNow, hostile[r.Intn(len(hostile))], "abc123"),
			"a.armed": applyArmed(testNow, made[FailSafePulse](r)), "a.digest": digestAlert(made[digest](r))}
		for name, a := range alerts {
			if a.Render != nil {
				text, kb := a.Render(lang, v.role)
				if text == "" && name == "a.update" {
					continue
				}
				check(name, text, kb)
			}
			if a.Line != nil {
				check(name+".line", a.Line(lang)+" ", nil)
			}
		}
	}
}
