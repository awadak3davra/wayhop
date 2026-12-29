package tgbot

import (
	"strings"
	"testing"
)

// The connection's card said "Up for 1 min" after every restart of WayHop, over a tunnel up for weeks.
func TestExitCardAfterARestartOfWayHop(t *testing.T) {
	e := Exit{ID: "a", Name: "a", State: StateAlive, UptimeS: 60, SinceStartS: 62}
	for lang, want := range map[string]string{"en": "WayHop started 1", "ru": "WayHop запущен 1", "uk": "WayHop запущено 1"} {
		text, _ := (view{lang: lang, now: testNow, ref: func(id string) string { return id }}).Exit(e, "")
		if !strings.Contains(text, want) {
			t.Errorf("%s: no %q in:\n%s", lang, want, text)
		}
	}
	e.SinceStartS = 0
	if text, _ := (view{lang: "en", now: testNow, ref: func(id string) string { return id }}).Exit(e, ""); !strings.Contains(text, "Up for 1") || strings.Contains(text, "WayHop started") {
		t.Errorf("came up while watched:\n%s", text)
	}
}
