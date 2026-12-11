package tgbot

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Component updates (wave 10): held or rolled back is told at once under "Component updates"; found or
// installed by itself waits for the daily summary. The unapplied-changes reminder is its own kind.
func TestComponentUpdateAlerts(t *testing.T) {
	w := newWatcher()
	w.step(testNow, Pulse{}, EventLog{Known: true}, sampleStatus)
	at := testNow.Add(time.Minute)
	log := EventLog{Known: true, Events: []Event{
		{At: at.Add(4 * time.Second), Kind: "pending_changes", ID: "pending:abc", To: "25 h"},
		{At: at.Add(3 * time.Second), Kind: "component_update", ID: "comp:tg-ws-proxy", Name: "Telegram bridge", From: "rolled_back", To: "v2.5.8 → v2.5.9", Detail: "the Telegram bridge did not run again"},
		{At: at.Add(2 * time.Second), Kind: "component_update", ID: "comp:amneziawg-go", Name: "AWG", From: "held", To: "v1 → v2", Detail: "a Safe Test is running"},
		{At: at.Add(time.Second), Kind: "component_update", ID: "comp:sing-box", Name: "sing-box", From: "available", To: "1.12.17 → 1.12.18"},
		{At: at, Kind: "component_update", ID: "comp:self", Name: "WayHop", From: "installed", To: "0.5.11 → 0.5.12"},
	}}
	got := w.step(at.Add(5*time.Second), Pulse{}, log, sampleStatus)
	if len(got) != 3 {
		t.Fatalf("%d alerts, want held, rolled back and the reminder", len(got))
	}
	if got[0].Kind != KindComponents || got[1].Kind != KindComponents || got[2].Kind != KindPending {
		t.Fatalf("kinds %q %q %q", got[0].Kind, got[1].Kind, got[2].Kind)
	}
	if text, _ := got[0].Render("en", roleOwner); !strings.Contains(text, "AWG") || !strings.Contains(text, "a Safe Test is running") {
		t.Errorf("held: %q", text)
	}
	if text, _ := got[1].Render("en", roleOwner); !strings.Contains(text, "rolled back") || got[1].Sev != SevWarning {
		t.Errorf("rolled back: %q sev %d", text, got[1].Sev)
	}
	if text, _ := got[2].Render("en", roleOwner); !strings.Contains(text, "25 h") {
		t.Errorf("reminder: %q", text)
	}
	lines := componentUpdates(log, testNow, at.Add(time.Hour))
	if len(lines) != 2 || lines[0].Name != "WayHop" || lines[1].Outcome != "available" {
		t.Fatalf("summary lines %+v", lines)
	}
	d := digest{At: at.Add(time.Hour), Status: sampleStatus(), Components: lines}
	text, _ := (view{lang: "en", now: d.At, role: roleOwner}).Digest(d)
	if !strings.Contains(text, "sing-box: update 1.12.17 → 1.12.18 available") || !strings.Contains(text, "WayHop: 0.5.11 → 0.5.12 installed automatically") {
		t.Errorf("digest: %q", text)
	}
	for _, k := range []string{KindComponents, KindPending} {
		if !slices.Contains(AlertKinds, k) {
			t.Errorf("%s cannot be switched off", k)
		}
		if T("en", "kind."+k) == "kind."+k {
			t.Errorf("kind.%s has no label", k)
		}
	}
}

// The daemon's "default resolver keeps failing" event reaches the chat as one exits-kind warning.
func TestDNSResolverFailAlert(t *testing.T) {
	w := newWatcher()
	w.step(testNow, Pulse{}, EventLog{Known: true}, sampleStatus)
	at := testNow.Add(time.Minute)
	log := EventLog{Known: true, Events: []Event{
		{At: at, Kind: "dns_resolver_fail", ID: "dns:default", Name: "Quad9", To: "awg-example", Detail: "3 measures in a row failed."},
	}}
	got := w.step(at.Add(5*time.Second), Pulse{}, log, sampleStatus)
	if len(got) != 1 || got[0].Kind != KindExits || got[0].Sev != SevWarning {
		t.Fatalf("alerts %+v", got)
	}
	if text, _ := got[0].Render("en", roleOwner); !strings.Contains(text, "Quad9") || !strings.Contains(text, "3 measures") {
		t.Errorf("text %q", text)
	}
}
