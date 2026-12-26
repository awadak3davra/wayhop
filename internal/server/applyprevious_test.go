package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
)

// "Apply & Save" had no way back: the configuration it replaced was gone with the Apply.
func TestApplyPrevious_PutsTheSettingsBack(t *testing.T) {
	s := applyhealth_server(t)
	apply := func(p model.Profile) string {
		t.Helper()
		if err := s.store.Replace(p); err != nil {
			t.Fatal(err)
		}
		d, err := s.captureDesiredSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		s.recordApplied(true, &appliedRevision{Rev: d.DesiredRev, At: time.Now().Unix(), Desired: &appliedDesired{Profile: d.Profile, Config: d.Config}})
		return d.DesiredRev
	}
	put := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleApplyPrevious(w, httptest.NewRequest(http.MethodPost, "/api/apply/previous", nil))
		return w
	}
	profile := func(port int, cache ...string) model.Profile {
		return model.Profile{
			Endpoints: []model.Endpoint{{ID: "a", Name: "Alpha", Engine: model.EngineSingBox, Protocol: model.ProtoTrojan,
				Server: "203.0.113.9", Port: port, Enabled: true, Params: map[string]any{"password": "p"}}},
			RoutingLists: []model.RoutingList{{ID: "l", Name: "L", Enabled: true, Outbound: "a", Manual: []string{"example.com"},
				DomainSource: "https://example.com/list.txt", DomainCache: cache}},
		}
	}
	good := apply(profile(443, "one.example.com"))
	if w := put(); w.Code != http.StatusConflict || s.previousSettings() != nil {
		t.Fatalf("nothing was replaced yet: %d (%s)", w.Code, w.Body.String())
	}
	apply(profile(8443, "one.example.com"))
	// A list that refreshed and applied by itself is not a change of the operator's.
	apply(profile(8443, "two.example.com"))
	if p := s.previousSettings(); p == nil || p.Rev != good {
		t.Fatalf("offered %+v, want the settings of %s", p, good)
	}
	// It survives a restart of the daemon.
	s.applyState.loaded, s.applyState.rec, s.applyState.blobMemo = false, applyStateRecord{}, nil
	if p := s.previousSettings(); p == nil || p.Rev != good {
		t.Fatalf("after a restart: %+v", p)
	}
	w := put()
	if w.Code != http.StatusOK {
		t.Fatalf("put back: %d (%s)", w.Code, w.Body.String())
	}
	if p := s.store.Profile(); p.Endpoints[0].Port != 443 {
		t.Errorf("the port is %d, want the one from before", p.Endpoints[0].Port)
	}
	if m := decodeChangeSetResp(t, w); m["pending"] != true || m["count"].(float64) != 1 {
		t.Errorf("the change waits for an Apply: %v", m)
	}
	// Its day over, neither the offer nor the file stays.
	blob := s.applyState.rec.Previous.Blob
	s.applyState.rec.Previous.At -= int64(previousFor/time.Second) + 1
	if s.previousSettings() != nil {
		t.Error("still offered after a day")
	}
	s.applyState.rec.Previous = nil
	s.persistLocked()
	if _, err := os.Stat(blobPath(s.applyBlobDir(), blob)); !os.IsNotExist(err) {
		t.Errorf("the file of the earlier settings stayed: %v", err)
	}
	if strings.Contains(w.Body.String(), "password") {
		t.Error("the answer names a secret")
	}
}
