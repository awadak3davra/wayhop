package tgbot

import (
	"strings"
	"testing"
	"time"
)

func TestKIMID16BurstAlertUsesLocalizedCause(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	var events []Event
	var exits []Exit
	for _, id := range []string{"one", "two", "three"} {
		events = append(events, Event{At: now, Kind: "down", ID: id, Name: id})
		exits = append(exits, Exit{ID: id, Name: id, State: StateDown, CauseID: "no-response",
			Cause: T("en", "cause.no-response"), Fix: T("en", "cause.no-response.fix")})
	}
	a := manyDown(events, Status{Exits: exits})
	text, _ := a.Render("ru", roleOwner)
	if !strings.Contains(text, T("ru", "cause.no-response")) || strings.Contains(text, T("en", "cause.no-response")) {
		t.Fatalf("burst alert kept the English monitor cause instead of the chat's language:\n%s", text)
	}
}

func TestKIMID16DigestSortsLateAppendedEvents(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	from := now.Add(-time.Hour)
	down := Event{At: now.Add(-20 * time.Minute), Kind: "down", ID: "exit", Name: "Exit"}
	up := Event{At: now.Add(-15 * time.Minute), Kind: "up", ID: "exit", Name: "Exit"}
	// Events is newest-append-first. The earlier-stamped down was appended after the up,
	// as a probe round finishing after an immediate probe produces.
	got := outages(EventLog{Known: true, Since: from, Events: []Event{down, up}}, from, now, nil)
	if len(got) != 1 || got[0].Count != 1 || got[0].Down != 5*time.Minute || got[0].Open {
		t.Errorf("late-appended down produced %+v; want one closed five-minute outage", got)
	}

	late := Event{At: now.Add(-20 * time.Minute), Kind: "switch", ID: "group", Name: "Group", From: "a", To: "b"}
	later := Event{At: now.Add(-15 * time.Minute), Kind: "switch", ID: "group", Name: "Group", From: "b", To: "c"}
	sw := switches(EventLog{Known: true, Since: from, Events: []Event{late, later}}, from, now)
	if len(sw) != 1 || sw[0].Now != "c" {
		t.Fatalf("late-appended switch produced %+v; want the chronologically last member c", sw)
	}
}

func TestKIMID16ExitsDoNotCallKnownGroupsUnconfigured(t *testing.T) {
	s := Status{Groups: []Group{{ID: "group", Name: "Failover", Members: []string{"exit"}, Elected: "exit"}}}
	text, _ := (view{lang: "en"}).Exits(s, 0)
	if strings.Contains(text, T("en", "ex.none")) || !strings.Contains(text, "Failover") {
		t.Fatalf("configured group with unknown member health was answered as an empty configuration:\n%s", text)
	}
}
