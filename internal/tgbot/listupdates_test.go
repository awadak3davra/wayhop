package tgbot

import (
	"strings"
	"testing"
	"time"
)

// A routing list's feed update (wave 9): held or put back is told at once under "List updates"; one
// that went in by itself waits for the daily summary.
func TestListUpdateAlerts(t *testing.T) {
	w := newWatcher()
	w.step(testNow, Pulse{}, EventLog{Known: true}, sampleStatus)
	at := testNow.Add(time.Minute)
	log := EventLog{Known: true, Events: []Event{
		{At: at.Add(2 * time.Second), Kind: "list_update", ID: "listupd:af", Name: "Antifilter", From: "reverted", To: "+399 -0", Detail: "connectivity was lost"},
		{At: at.Add(time.Second), Kind: "list_update", ID: "listupd:ru", Name: "RU", From: "held", To: "+9000 -0", Detail: "the change is too large"},
		{At: at, Kind: "list_update", ID: "listupd:x", Name: "X", From: "applied", To: "+3 -1"},
	}}
	got := w.step(at.Add(5*time.Second), Pulse{}, log, sampleStatus)
	if len(got) != 2 {
		t.Fatalf("%d alerts, want the held and the reverted one", len(got))
	}
	for _, a := range got {
		if a.Kind != KindLists || a.Sev != SevWarning {
			t.Errorf("alert kind %q sev %d", a.Kind, a.Sev)
		}
	}
	if text, _ := got[0].Render("en", roleOwner); !strings.Contains(text, "RU") || !strings.Contains(text, "waits for your review") {
		t.Errorf("held: %q", text)
	}
	if text, _ := got[1].Render("en", roleOwner); !strings.Contains(text, "Antifilter") || !strings.Contains(text, "put back") {
		t.Errorf("reverted: %q", text)
	}
	if ups := listUpdates(log, testNow, at.Add(time.Hour)); len(ups) != 1 || ups[0] != "X +3 -1" {
		t.Errorf("summary lines %v", ups)
	}
	d := digest{At: at.Add(time.Hour), Status: sampleStatus(), ListUpdates: []string{"X +3 -1"}}
	if text, _ := (view{lang: "en", now: d.At, role: roleOwner}).Digest(d); !strings.Contains(text, "List updates applied automatically: X +3 -1") {
		t.Errorf("digest: %q", text)
	}
	found := false
	for _, k := range AlertKinds {
		found = found || k == KindLists
	}
	if !found {
		t.Error("List updates cannot be switched off")
	}
}
