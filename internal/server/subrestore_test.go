package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/config"
)

// fileOfTwoSubs is the settings file of a router with two subscriptions, saved with its secrets.
func fileOfTwoSubs(from config.Config) config.Config {
	off := false
	from.Subscription = config.Subscription{ID: "sub-aaaaaa", Name: "First", URL: "https://one.example/s?token=secret-one", RefreshHours: 6,
		UserAgent: "sing-box", HWID: "hwid-first-1", Include: "NL", Exclude: "test", MatchServer: true, Prune: &off, TargetGroup: "g1"}
	from.MoreSubscriptions = []config.Subscription{{ID: "sub-bbbbbb", Name: "Second", URL: "https://two.example/secret-two", HWID: "hwid-second"}}
	return from
}

func importSettings(t *testing.T, s *Server, file config.Config) (string, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(file)
	w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("import = %d: %s", w.Code, w.Body.String())
	}
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Body.String(), out
}

func restoreSubs(t *testing.T, s *Server, file config.Config, want int) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"subscription": file.Subscription, "more_subscriptions": file.MoreSubscriptions})
	w := opshandlers_post(s.handleRestoreSubscriptions, "/api/subscription/restore", string(body))
	if w.Code != want {
		t.Fatalf("restore = %d, want %d: %s", w.Code, want, w.Body.String())
	}
	return strings.TrimSpace(w.Body.String())
}

// A settings file with secrets holds the subscription links. The import dropped them without a word: the
// restored router had the connections and never refreshed them again. It names them now, and takes them
// only when they are sent on purpose.
func TestSubscriptionLinksOfASettingsFile(t *testing.T) {
	s := cfgFileServer(t)
	file := fileOfTwoSubs(s.config())
	raw, out := importSettings(t, s, file)
	offer, _ := json.Marshal(out["subscriptions_available"])
	if want := `[{"name":"First","source":"https://one.example/…"},{"name":"Second","source":"https://two.example/…"}]`; string(offer) != want {
		t.Errorf("offered %s, want %s", offer, want)
	}
	if strings.Contains(raw, "secret-") {
		t.Errorf("the answer repeats a link: %s", raw)
	}
	if c := s.config(); c.Subscription.URL != "" || len(c.MoreSubscriptions) != 0 {
		t.Fatalf("a link was taken unasked: %+v", c.SubList())
	}

	// A full backup restored before it left the second one waiting for its link, by ID.
	s.cfgMu.Lock()
	s.cfg.Subscription.GeneratedHWID = "0123456789abcdef" // the ID this router is known by, whatever link it uses
	s.cfg.MoreSubscriptions = []config.Subscription{{ID: "sub-bbbbbb", Name: "Second", HWID: "hwid-second"}}
	s.cfgMu.Unlock()
	if got := restoreSubs(t, s, file, http.StatusOK); got != `{"added":2,"skipped":0}` {
		t.Errorf("restore says %s", got)
	}
	onDisk, err := config.Load(s.cfg.Path())
	if err != nil {
		t.Fatal(err)
	}
	first := file.Subscription
	first.GeneratedHWID = "0123456789abcdef"
	want, _ := json.Marshal(append([]config.Subscription{first}, file.MoreSubscriptions...))
	for name, c := range map[string]config.Config{"memory": s.config(), "disk": *onDisk} {
		if got, _ := json.Marshal(append([]config.Subscription{c.Subscription}, c.MoreSubscriptions...)); string(got) != string(want) {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}

	// Once here, they are neither offered nor added again.
	if _, out := importSettings(t, s, file); out["subscriptions_available"] != nil {
		t.Errorf("offered again: %v", out["subscriptions_available"])
	}
	if got := restoreSubs(t, s, file, http.StatusOK); got != `{"added":0,"skipped":0}` {
		t.Errorf("a second restore says %s", got)
	}
}

// What the router has is never replaced, and an entry the import dialog would refuse is left out.
func TestSubscriptionLinksKeepWhatIsHere(t *testing.T) {
	s := cfgFileServer(t)
	s.cfgMu.Lock()
	s.cfg.Subscription = config.Subscription{ID: "sub-aaaaaa", Name: "Mine", URL: "https://mine.example/x"}
	s.cfgMu.Unlock()
	file := fileOfTwoSubs(s.config())
	good := config.Subscription{Name: "Good\u202e", URL: "https://good.example/x"}
	file.MoreSubscriptions = []config.Subscription{
		{Name: "file", URL: "file:///etc/passwd"}, {Name: "no host", URL: "https:///x"}, {Name: "hours", URL: "https://a.example/1", RefreshHours: 100000},
		{Name: "agent", URL: "https://a.example/2", UserAgent: "x\r\nCookie: y"}, {Name: "hwid", URL: "https://a.example/3", HWID: "a b"},
		{Name: "filter", URL: "https://a.example/4", Include: "/(/"}, good, {Name: "masked", URL: config.RedactedMark},
	}
	if _, out := importSettings(t, s, file); len(out["subscriptions_available"].([]any)) != 2 {
		t.Errorf("offered: %v", out["subscriptions_available"])
	}
	if got := restoreSubs(t, s, file, http.StatusOK); got != `{"added":2,"skipped":6}` {
		t.Errorf("restore says %s", got)
	}
	c := s.config()
	if c.Subscription.Name != "Mine" || len(c.MoreSubscriptions) != 2 {
		t.Fatalf("subscriptions: %+v", c.SubList())
	}
	ids := map[string]bool{c.Subscription.ID: true}
	for _, sub := range c.MoreSubscriptions {
		if !validSubID(sub.ID) || ids[sub.ID] {
			t.Errorf("%s has the id %q", sub.Name, sub.ID)
		}
		ids[sub.ID] = true
	}
	if c.MoreSubscriptions[1].Name != "Good" {
		t.Errorf("name kept as %q", c.MoreSubscriptions[1].Name)
	}

	// No more than a router keeps.
	file.MoreSubscriptions = nil
	for i := range 40 {
		file.MoreSubscriptions = append(file.MoreSubscriptions, config.Subscription{URL: fmt.Sprintf("https://many.example/%d", i)})
	}
	restoreSubs(t, s, file, http.StatusOK)
	if n := 1 + len(s.config().MoreSubscriptions); n != config.MaxSubscriptions {
		t.Errorf("%d subscriptions, want %d", n, config.MaxSubscriptions)
	}

	// A flash that cannot be written leaves the router as it was.
	ro := unwritableCfgServer(t)
	restoreSubs(t, ro, fileOfTwoSubs(ro.config()), http.StatusInternalServerError)
	if c := ro.config(); c.Subscription.URL != "" || len(c.MoreSubscriptions) != 0 {
		t.Errorf("only in memory: %+v", c.SubList())
	}
}

// A file saved without its secrets says that the links are not in it.
func TestMaskedSubscriptionLinksAreSaid(t *testing.T) {
	s := cfgFileServer(t)
	_, out := importSettings(t, s, fileOfTwoSubs(s.config()).Redacted())
	if kept, _ := json.Marshal(out["secrets_kept"]); !strings.Contains(string(kept), `"subscription.url"`) || out["subscriptions_available"] != nil {
		t.Errorf("kept %s, offered %v", kept, out["subscriptions_available"])
	}
	if c := s.config(); c.Subscription.URL != "" {
		t.Errorf("the mask became the link: %q", c.Subscription.URL)
	}
}

// The daily choice of the fastest resolver and the switch of the "does not open directly" hints stand on
// the DNS and Routing pages but live in the config: neither file brought them back.
func TestBackupsCarryTheDNSAndHintSwitches(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	from, _ := backup_newServer(t)
	from.cfgMu.Lock()
	from.cfg.DNSAutoFastest = &config.DNSAutoFastest{Enabled: true, LastTo: "Theirs"}
	from.cfg.RouteHints = &config.RouteHints{Off: true, Ignore: []string{"theirs.example"}}
	from.cfgMu.Unlock()
	bundle, _ := json.Marshal(from.buildBackupBundle())
	settings, _ := json.Marshal(from.config())

	for name, restore := range map[string]func(s *Server) (int, string){
		"full backup": func(s *Server) (int, string) {
			w := opshandlers_post(s.handleBackupRestore, "/api/backup/restore", string(bundle))
			return w.Code, w.Body.String()
		},
		"settings file": func(s *Server) (int, string) {
			w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(settings))
			return w.Code, w.Body.String()
		},
	} {
		s, _ := backup_newServer(t)
		s.cfgMu.Lock()
		s.cfg.DNSAutoFastest = &config.DNSAutoFastest{LastTo: "Mine", LastSwitchAt: at}
		s.cfg.RouteHints = &config.RouteHints{Ignore: []string{"mine.example"}}
		s.cfgMu.Unlock()
		if code, body := restore(s); code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		c := s.config()
		if d := c.DNSAutoFastest; !d.Enabled || d.LastTo != "Mine" || !d.LastSwitchAt.Equal(at) {
			t.Errorf("%s: daily resolver choice %+v", name, *d)
		}
		if h := c.RouteHints; !h.Off || !slices.Equal(h.Ignore, []string{"mine.example"}) {
			t.Errorf("%s: hints %+v", name, *h)
		}
	}

	// A backup made before they travelled leaves the router's own.
	older := from.buildBackupBundle()
	older.backupSwitches = backupSwitches{}
	raw, _ := json.Marshal(older)
	if w := opshandlers_post(from.handleBackupRestore, "/api/backup/restore", string(raw)); w.Code != http.StatusOK {
		t.Fatalf("older backup: %d %s", w.Code, w.Body.String())
	}
	if c := from.config(); !c.DNSAutoFastest.Enabled || !c.RouteHints.Off {
		t.Errorf("an older backup switched them: %+v %+v", *c.DNSAutoFastest, *c.RouteHints)
	}

	ro, on := unwritableCfgServer(t), true
	if err := ro.restoreConfig("fast", false, "", "", nil, backupSwitches{DNSAutoFastest: &on, RouteHintsOff: &on}); err == nil {
		t.Fatal("no save error")
	}
	if c := ro.config(); c.DNSAutoFastest != nil || c.RouteHints != nil {
		t.Error("a failed save left the switches changed in memory")
	}
}
