package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

// A config exported on one router and imported on another brings the setup and leaves this
// router's own facts alone: where its panel listens, who may reach it, where its files are. With
// the other router's listen address stored, the daemon could not bind at the next start and
// exited, and only SSH and a hand edit got the operator back in.
func TestConfigImportKeepsWhatDescribesThisRouter(t *testing.T) {
	s := cfgFileServer(t)
	before := s.config()

	imp := s.config()
	imp.Listen = "203.0.113.1:9099"
	imp.Ports.UI = 9099
	imp.AllowedHosts = []string{"other.lan"}
	imp.DataDir = "/opt/etc/wayhop-other"
	imp.SingBox.Bin = "/opt/bin/sing-box"
	imp.SingBox.Config = "/opt/etc/wayhop-other/singbox.json"
	imp.Backup.Dir = "/opt/backups"
	imp.RoutingMode = "fast"
	imp.Gateway = !before.Gateway
	body, _ := json.Marshal(imp)
	w := opshandlers_post(s.handleConfigImport, "/api/config/import", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("import = %d: %s", w.Code, w.Body.String())
	}
	got := s.config()
	if got.Listen != before.Listen || got.Ports.UI != before.Ports.UI {
		t.Errorf("the panel moved to %s (port %d), want it left at %s", got.Listen, got.Ports.UI, before.Listen)
	}
	if !slices.Equal(got.AllowedHosts, before.AllowedHosts) {
		t.Errorf("allowed hosts = %v, want this router's %v", got.AllowedHosts, before.AllowedHosts)
	}
	if got.DataDir != before.DataDir || got.SingBox != before.SingBox || got.Backup.Dir != before.Backup.Dir {
		t.Errorf("paths were imported: data %q, core %+v, backups %q", got.DataDir, got.SingBox, got.Backup.Dir)
	}
	// The setup itself is imported.
	if got.RoutingMode != "fast" || got.Gateway == before.Gateway {
		t.Errorf("the setup was not imported: mode %q, gateway %v", got.RoutingMode, got.Gateway)
	}
	// And the answer says what was left out.
	var out struct {
		Kept []string `json:"kept"`
		Note string   `json:"kept_note"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"listen", "allowed_hosts", "data_dir", "singbox", "backup.dir"} {
		if !slices.Contains(out.Kept, name) {
			t.Errorf("the answer does not name %q among what was kept: %v", name, out.Kept)
		}
	}
	if out.Note == "" {
		t.Error("the answer does not say why")
	}

	// The other router's bot and panel HTTPS are not imported, so a fault in them does not refuse the
	// rest: its HTTPS port may be this panel's own. The answer names both.
	imp = s.config()
	imp.Telegram = config.Telegram{Enabled: true, Token: "not a token"}
	imp.PanelTLS = &config.PanelTLS{Listen: ":" + strconv.Itoa(before.Ports.UI), Cert: "/x/cert.pem", Key: "/x/key.pem"}
	imp.BlockQUIC = !before.BlockQUIC
	body, _ = json.Marshal(imp)
	w = opshandlers_post(s.handleConfigImport, "/api/config/import", string(body))
	out.Kept = nil
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if got := s.config(); w.Code != http.StatusOK || got.BlockQUIC == before.BlockQUIC || got.PanelTLS != nil || got.Telegram.Token != "" {
		t.Errorf("import with another router's bot and HTTPS = %d %s: quic %v, tls %+v", w.Code, w.Body.String(), got.BlockQUIC, got.PanelTLS)
	}
	if !slices.Contains(out.Kept, "telegram") || !slices.Contains(out.Kept, "panel_tls") {
		t.Errorf("the answer does not name the bot and the panel's HTTPS: %v", out.Kept)
	}

	// An import of this router's own export keeps nothing back and says nothing.
	own, _ := json.Marshal(s.config())
	w = opshandlers_post(s.handleConfigImport, "/api/config/import", string(own))
	out.Kept, out.Note = nil, ""
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != http.StatusOK || len(out.Kept) != 0 || out.Note != "" {
		t.Errorf("own export: %d, kept %v, note %q", w.Code, out.Kept, out.Note)
	}
}

// A scheduled backup of a setup nobody touched is not written again: the newest file already holds
// it, and a new copy every interval is flash wear that also pushes the real history out of the
// retention. A changed setup is written.
func TestAutoBackupIsNotRewrittenWhenNothingChanged(t *testing.T) {
	s, _ := backup_newServer(t)
	dir := filepath.Join(t.TempDir(), "backups")
	s.cfg.Backup.Dir = dir
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	first, wrote, err := s.autoBackupIfChanged(base)
	if err != nil || !wrote {
		t.Fatalf("first backup: wrote %v, error %v", wrote, err)
	}
	for i := 1; i <= 5; i++ {
		path, wrote, err := s.autoBackupIfChanged(base.Add(time.Duration(i) * time.Hour))
		if err != nil || wrote || path != first {
			t.Fatalf("unchanged setup, run %d: wrote %v, path %q, error %v; want nothing written and %q named", i, wrote, path, err, first)
		}
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "wayhop-backup-*.json")); len(files) != 1 {
		t.Fatalf("%d backup files after six runs over an unchanged setup, want 1", len(files))
	}

	// The retention still applies while nothing is written: a lowered keep_n prunes now.
	for i, name := range []string{"wayhop-backup-20250101T000000Z.json", "wayhop-backup-20250102T000000Z.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte{byte('a' + i)}, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.cfg.Backup.KeepN = 1
	if _, wrote, err := s.autoBackupIfChanged(base.Add(6 * time.Hour)); err != nil || wrote {
		t.Fatalf("unchanged setup with older files beside it: wrote %v, error %v", wrote, err)
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "wayhop-backup-*.json")); len(files) != 1 || files[0] != first {
		t.Fatalf("keep_n 1 left %v, want only the newest backup %s", files, first)
	}

	s.cfg.Gateway = !s.cfg.Gateway // the bundle carries it
	second, wrote, err := s.autoBackupIfChanged(base.Add(10 * time.Hour))
	if err != nil || !wrote || second == first {
		t.Fatalf("changed setup: wrote %v, path %q, error %v", wrote, second, err)
	}
	if _, err := os.Stat(second); err != nil {
		t.Fatal(err)
	}
}

// keep_n has an upper bound: each file is a whole setup, and an unbounded retention fills the flash.
func TestAutoBackupRetentionIsBounded(t *testing.T) {
	s, _ := backup_newServer(t)
	s.cfg.Backup.KeepN = 1 << 30
	if got := backupKeepN(s.config()); got != autoBackupMaxKeep {
		t.Errorf("keep_n of 2^30 keeps %d, want the bound %d", got, autoBackupMaxKeep)
	}
	s.cfg.Backup.KeepN = 5
	if got := backupKeepN(s.config()); got != 5 {
		t.Errorf("keep_n 5 keeps %d", got)
	}
}

// A restored backup's list contents are on flash when the restore answers. They are written behind
// in normal running (the next Apply, a clean shutdown, a daily flush), and a router that lost power
// before that came back with the restored lists empty.
func TestBackupRestoreWritesTheListsAtOnce(t *testing.T) {
	s, _ := backup_newServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "profile.json")
	st, err := store.OpenWith(path, store.Options{CacheFlushEvery: time.Hour, CacheDebounce: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s.store = st

	bundle := s.buildBackupBundle()
	bundle.Profile.RoutingLists = []model.RoutingList{{
		ID: "ru", Name: "RU", Enabled: true, Outbound: "direct",
		CIDRSource: "https://example.com/ru.txt", CIDRCache: []string{"198.51.100.0/24", "203.0.113.0/24"},
	}}
	body, _ := json.Marshal(bundle)
	w := opshandlers_post(s.handleBackupRestore, "/api/backup/restore", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("restore = %d: %s", w.Code, w.Body.String())
	}

	// What a restart after a power cut would read: the files as they are now, without Close.
	again, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	lists := again.Profile().RoutingLists
	if len(lists) != 1 || len(lists[0].CIDRCache) != 2 {
		t.Fatalf("after a restart the restored list holds %+v, want its two cached networks", lists)
	}
}

// A restore is all of it or none: when the config cannot be saved after the profile was replaced,
// the profile is put back, so the router is not left with the backup's exits under its own routing
// mode.
func TestBackupRestoreThatFailsPutsTheProfileBack(t *testing.T) {
	b, _ := backup_newServer(t)
	s := unwritableCfgServer(t) // its config cannot be saved
	s.store, s.servers, s.monitor = b.store, b.servers, b.monitor
	cfgCapableHost(s)
	if err := s.store.Replace(model.Profile{Endpoints: []model.Endpoint{{
		ID: "mine", Name: "mine", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "198.51.100.7", Port: 443, Enabled: true, Params: map[string]any{"password": "p"},
	}}}); err != nil {
		t.Fatal(err)
	}

	bundle := s.buildBackupBundle()
	bundle.Profile = model.Profile{Endpoints: []model.Endpoint{{
		ID: "theirs", Name: "theirs", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
		Server: "198.51.100.8", Port: 443, Enabled: true, Params: map[string]any{"password": "p"},
	}}}
	body, _ := json.Marshal(bundle)
	w := opshandlers_post(s.handleBackupRestore, "/api/backup/restore", string(body))
	if w.Code == http.StatusOK {
		t.Fatalf("a restore whose config could not be saved answered 200: %s", w.Body.String())
	}
	eps := s.store.Profile().Endpoints
	if len(eps) != 1 || eps[0].ID != "mine" {
		t.Fatalf("after the failed restore the profile holds %+v, want it as it was", eps)
	}
}
