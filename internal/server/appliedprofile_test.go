package server

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/salvage"
	"wayhop/internal/store"
)

func TestALostProfileComesBackFromWhatWasApplied(t *testing.T) {
	dir := t.TempDir()
	if p, at := AppliedProfile(dir); p != nil || at != 0 {
		t.Fatalf("out of nothing: %+v", p)
	}
	s := &Server{applyStateDir: dir}
	prof := model.Profile{
		Endpoints:    []model.Endpoint{{ID: "de", Name: "DE", Enabled: true}},
		RoutingLists: []model.RoutingList{{ID: "l", Name: "L", Enabled: true, CIDRCache: []string{"198.51.100.0/24"}, CIDRRefreshed: 7}},
	}
	record := func(schema2 bool) {
		s.applyState.mu.Lock()
		s.stateLocked().Committed = &appliedRevision{Rev: "r1", At: 1700, Desired: &appliedDesired{Profile: prof}}
		s.persistLocked()
		s.applyState.mu.Unlock()
		if schema2 {
			if err := WriteLegacyApplyState(filepath.Join(dir, applyStateFileName)); err != nil {
				t.Fatal(err)
			}
		}
	}
	path := filepath.Join(dir, "profile.json")
	for name, tc := range map[string]struct {
		hurt    []byte
		schema2 bool
	}{"zeros": {make([]byte, 100), false}, "empty": {nil, false}, "an older record": {[]byte("{"), true}} {
		record(tc.schema2)
		if err := os.WriteFile(path, tc.hurt, 0o600); err != nil {
			t.Fatal(err)
		}
		opt := store.Options{Applied: func() (*model.Profile, int64) { return AppliedProfile(dir) }}
		for start := 1; start <= 2; start++ {
			st, err := store.OpenWith(path, opt)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := st.Profile()
			if len(got.Endpoints) != 1 || got.Endpoints[0].ID != "de" || len(got.RoutingLists) != 1 || len(got.RoutingLists[0].CIDRCache) != 1 {
				t.Fatalf("%s, start %d: %+v", name, start, got)
			}
		}
		ev := salvage.Events(dir)
		if len(ev) != 1 || ev[0].File != "profile.json" || ev[0].From != 1700 || (ev[0].Aside != "") != (len(tc.hurt) > 0) {
			t.Fatalf("%s: the panel is told %+v", name, ev)
		}
		_ = salvage.Forget(dir)
	}
}

func TestTheStateTellsOfRestoredSettingsUntilRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	salvage.Note(path, &salvage.Damage{Why: salvage.Damaged, Line: 12}, path+".damaged", 1700)
	s := gateSeed(t)
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg = cfg
	s.loadRestored()
	state := func() string {
		w := httptest.NewRecorder()
		s.handleState(w, httptest.NewRequest("GET", "/api/state", nil))
		return w.Body.String()
	}
	if b := state(); !strings.Contains(b, `"restored":[{"file":"config.json"`) || !strings.Contains(b, `"line":12`) {
		t.Fatalf("state: %.400s", b)
	}
	w := httptest.NewRecorder()
	s.handleRestoredSeen(w, httptest.NewRequest("POST", "/api/state/restored/seen", nil))
	if w.Code != 200 || strings.Contains(state(), `"restored"`) || len(salvage.Events(dir)) != 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
