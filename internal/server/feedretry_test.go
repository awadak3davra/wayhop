package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// A list whose source answers with an error is asked again within the hour and further apart as it goes
// on failing, not after another whole interval (up to a week); one that worked waits its interval.
func TestAFailedFeedIsAskedAgainSoon(t *testing.T) {
	down := false
	asked := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		if down {
			http.Error(w, "backend is busy", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("198.51.100.0/24\n"))
	}))
	defer ts.Close()
	start := time.Now()
	s, _ := sharehandlers_server(t)
	s.allowInternalFetch = true
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "l", Name: "L", Enabled: true, Outbound: "direct", CIDRSource: ts.URL, RefreshHours: 24,
		CIDRCache: []string{"198.51.100.0/24"}, CIDRRefreshed: start.Add(-25 * time.Hour).Unix()}); err != nil {
		t.Fatal(err)
	}
	due := map[string]time.Time{}
	var hours []int
	for h := 0; h <= 80; h++ {
		down = h >= 24 && h < 30
		n := asked
		// Each tick a little earlier than an exact hour after the first.
		s.cidrRefreshTick(context.Background(), due, start.Add(time.Duration(h)*time.Hour+time.Duration(80-h)*time.Millisecond))
		if asked > n {
			hours = append(hours, h)
		}
	}
	if want := []int{0, 24, 25, 27, 31, 55, 79}; !slices.Equal(hours, want) {
		t.Fatalf("asked at hours %v, want %v", hours, want)
	}
	if feedRetryIn(0, 24*time.Hour) != 24*time.Hour || feedRetryIn(1, 24*time.Hour) > time.Hour || feedRetryIn(6, 24*time.Hour) != 24*time.Hour || feedRetryIn(40, 168*time.Hour) != 168*time.Hour {
		t.Error("the wait does not grow from an hour to the interval")
	}
}

// A rule-set the daemon holds keeps routing while its source is down, and the page is told so; one it
// does not hold, or holds from another address, is a list with nothing in it.
func TestTheStatusSaysAListKeepsItsCopy(t *testing.T) {
	s := bindTestServer(t, feedProfile(), "")
	s.cfg.RoutingMode = "fast"
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	rl := model.RoutingList{ID: "geo", Source: "https://feed.example/geo.srs"}
	if s.holdsRemote(rl) {
		t.Fatal("held before anything was loaded")
	}
	s.fastDNS.remote = map[string]fastRemoteEntry{"geo": {set: pbr.RemoteSet{Source: rl.Source}, fetched: time.Now()}}
	if !s.holdsRemote(rl) {
		t.Fatal("the loaded copy is not counted")
	}
	rl.Source = "https://feed.example/other.srs"
	if s.holdsRemote(rl) {
		t.Fatal("a copy of another source is taken for this one")
	}
}

// A router whose applied plan runs no proxy core may still have a core's file from before. The lists in
// it are not the core's: Routing and Diagnostics must not say so.
func TestAnOldCoreFileCarriesNoList(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.platformOf = func() platform.Platform { return platform.OpenWrt }
	s.cfg.RoutingMode = "tun"
	s.cfg.SingBox.Config = filepath.Join(t.TempDir(), "singbox.json")
	if err := os.WriteFile(s.cfg.SingBox.Config, []byte(`{"route":{"rule_set":[{"tag":"rsm-l"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "l", Name: "L", Enabled: true, Outbound: "direct", Manual: []string{"198.51.100.0/24"}}); err != nil {
		t.Fatal(err)
	}
	asks := func() (visible bool, row healthRow) {
		rec := httptest.NewRecorder()
		s.handleRoutingTraffic(rec, httptest.NewRequest(http.MethodGet, "/api/routing/traffic", nil))
		var d struct {
			CoreVisible map[string]bool `json:"core_visible"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d.CoreVisible["l"], s.listsInForceCheck(context.Background())
	}
	revision := func(a ExecutionActionV1) *appliedRevision {
		return &appliedRevision{Materialization: executionMaterializationV1{SchemaVersion: ExecutionSnapshotSchemaV1, Core: executionCoreArtifactV1{Action: a}}}
	}
	s.applyState.loaded = true
	s.applyState.rec.Committed = revision(ExecutionEnsurePresent)
	if visible, row := asks(); !visible || row.Status != "pass" {
		t.Fatalf("with a core the list is the core's: visible %v, %+v", visible, row)
	}
	s.applyState.rec.Committed = revision(ExecutionEnsureAbsent)
	if visible, row := asks(); visible || row.Status != "warn" || !strings.Contains(row.Detail, "neither the kernel plane nor the proxy core") {
		t.Fatalf("without a core its old file still speaks: visible %v, %+v", visible, row)
	}
}
