package tgbot

import (
	"strings"
	"testing"
	"time"
)

// A carried tunnel's carrier events are told in their own words, under the switch news, and never
// as an exit's outage.
func TestWatcherUnderlayEvents(t *testing.T) {
	w := newWatcher()
	w.step(testNow, Pulse{}, EventLog{Known: true}, sampleStatus)
	at := testNow.Add(5 * time.Second)
	evs := []Event{
		{At: at, Kind: "switch", ID: "underlay:ca", Name: "CA-house", From: "RU 1", To: "NL-AWG", Underlay: "switch", TookS: 71},
		{At: at.Add(time.Second), Kind: "down", ID: "underlay:ca2", Name: "CA-2", From: "RU 2", Underlay: "down"},
		{At: at.Add(2 * time.Second), Kind: "switch", ID: "underlay:ca", Name: "CA-house", From: "NL-AWG", To: "RU 1", Underlay: "back"},
	}
	got := w.step(testNow.Add(10*time.Second), Pulse{}, logOf(evs...), sampleStatus)
	if len(got) != 3 {
		t.Fatalf("got %d alerts: %+v", len(got), got)
	}
	want := []string{
		"<b>CA-house</b>: RU 1 stopped answering, moved to NL-AWG in",
		"<b>CA-2</b>: nothing carries it, RU 2",
		"<b>CA-house</b>: back on RU 1 (was on NL-AWG)",
	}
	for i, a := range got {
		if a.Kind != KindSwitches || a.Incident != "" {
			t.Fatalf("alert %d: kind %s incident %q", i, a.Kind, a.Incident)
		}
		text, _ := rendered(a, "en", roleOwner)
		if !strings.Contains(text, want[i]) {
			t.Fatalf("alert %d: %q lacks %q", i, text, want[i])
		}
	}
	ru, _ := rendered(got[0], "ru", roleOwner)
	if !strings.Contains(ru, "RU 1 не отвечает, пересел на NL-AWG за") {
		t.Fatalf("ru: %q", ru)
	}
}

// The direct path arrives as a reserved name and is told in the chat's language.
func TestWatcherUnderlayDirectToken(t *testing.T) {
	w := newWatcher()
	w.step(testNow, Pulse{}, EventLog{Known: true}, sampleStatus)
	e := Event{At: testNow.Add(time.Second), Kind: "switch", ID: "underlay:ca", Name: "CA", From: "@direct", To: "RU 1", Underlay: "back"}
	got := w.step(testNow.Add(5*time.Second), Pulse{}, logOf(e), sampleStatus)
	if len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	if text, _ := rendered(got[0], "ru", roleOwner); !strings.Contains(text, "(был на напрямую)") && !strings.Contains(text, "напрямую") {
		t.Fatalf("ru: %q", text)
	}
	if text, _ := rendered(got[0], "en", roleOwner); !strings.Contains(text, "was on the direct path") || strings.Contains(text, "@direct") {
		t.Fatalf("en: %q", text)
	}
}
