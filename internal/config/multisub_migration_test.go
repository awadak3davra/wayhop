package config

import (
	"encoding/json"
	"os"
	"testing"
)

// A config written by 0.6.5: one subscription, no IDs, no more_subscriptions. Documentation
// addresses only.
const subs065JSON = `{
  "listen": ":8088",
  "ports": {"ui": 8088, "clash": 9091, "dns": 5353, "mixed": 7890},
  "subscription": {
    "url": "https://sub.example.com/t0ken",
    "refresh_hours": 6,
    "user_agent": "clash.meta",
    "hwid": "0123456789abcdef",
    "generated_hwid": "0123456789abcdef",
    "include": "de,nl",
    "target_group": "g-fast"
  }
}`

// The 0.6.5 subscription becomes the first of the list with everything it had, and a config with a
// second one added still gives 0.6.5 the first one where it reads it, so going back keeps it working.
func TestMigration_OneSubscriptionBecomesTheFirstAndRollsBack(t *testing.T) {
	path := writeTemp(t, "config.json", subs065JSON)
	c, err := Load(path)
	if err != nil {
		t.Fatalf("a 0.6.5 config must load: %v", err)
	}
	list := c.SubList()
	if len(list) != 1 {
		t.Fatalf("subscriptions = %d, want the one 0.6.5 had", len(list))
	}
	first := list[0]
	if first.ID != PrimarySubID || first.URL != "https://sub.example.com/t0ken" || first.RefreshHours != 6 ||
		first.UserAgent != "clash.meta" || first.HWID != "0123456789abcdef" || first.Include != "de,nl" ||
		first.TargetGroup != "g-fast" {
		t.Fatalf("migrated subscription = %+v", first)
	}
	if c.SubByID(PrimarySubID) != &c.Subscription || c.SubByID("") != &c.Subscription {
		t.Fatal(`"main" and "" must name the subscription 0.6.5 had`)
	}

	// Add a second one the way the import does and save.
	c.MoreSubscriptions = append(c.MoreSubscriptions, Subscription{ID: "sub-b", Name: "B", URL: "https://b.example.net/x"})
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// What 0.6.5 reads: only "subscription"; it ignores keys it does not know.
	var old struct {
		Subscription struct {
			URL          string `json:"url"`
			RefreshHours int    `json:"refresh_hours"`
			UserAgent    string `json:"user_agent"`
			HWID         string `json:"hwid"`
			Include      string `json:"include"`
		} `json:"subscription"`
	}
	if err := json.Unmarshal(data, &old); err != nil {
		t.Fatalf("0.6.5 could not read the saved file: %v", err)
	}
	if old.Subscription.URL != "https://sub.example.com/t0ken" || old.Subscription.RefreshHours != 6 ||
		old.Subscription.UserAgent != "clash.meta" || old.Subscription.HWID != "0123456789abcdef" ||
		old.Subscription.Include != "de,nl" {
		t.Fatalf("0.6.5 reads the first subscription as %+v", old.Subscription)
	}

	// And this build reads both back.
	again, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if l := again.SubList(); len(l) != 2 || l[0].URL != first.URL || l[1].ID != "sub-b" {
		t.Fatalf("after save and load: %+v", l)
	}
}

// A file with no subscription at all stays without one: no empty entry appears in the list's place.
func TestMigration_NoSubscriptionAddsNone(t *testing.T) {
	c, err := Load(writeTemp(t, "config.json", legacyConfigJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.MoreSubscriptions) != 0 || c.Subscription.URL != "" {
		t.Fatalf("subscriptions appeared: %+v / %+v", c.Subscription, c.MoreSubscriptions)
	}
}
