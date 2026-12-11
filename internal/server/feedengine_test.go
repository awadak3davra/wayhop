package server

import (
	"context"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/store"
)

// A feed update over a record another build wrote must not go in as a swap: the swap's record carries
// this build's stamp, so the build's own changes would go into service unreviewed and the WayHop
// update row would vanish. Once the engine check stamps the record, the swap goes in again.
func TestFeedPrepare_HoldsWhileTheRecordIsAnotherBuilds(t *testing.T) {
	s, _ := applytest_server(t)
	s.engineUpd.build = func() string { return "new" }
	apply_seedVLESS(t, s)
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "af", Name: "Antifilter", Enabled: true, Outbound: "direct",
		CIDRSource: "https://feed.example/a.txt", CIDRCache: feedCIDRs(0, 100), AutoApply: on()}); err != nil {
		t.Fatal(err)
	}
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	setBuild := func(build string) {
		s.applyState.mu.Lock()
		defer s.applyState.mu.Unlock()
		rec := s.stateLocked()
		c := *rec.Committed
		c.Build = build
		rec.Committed = &c
		s.persistLocked()
	}
	setBuild("old")
	if _, err := s.store.SetRoutingListCaches(map[string]store.CacheUpdate{
		"af": {Source: "https://feed.example/a.txt", CIDRs: feedCIDRs(0, 110)}}); err != nil {
		t.Fatal(err)
	}

	swap, hold, err := s.feedPrepare(context.Background(), []string{"af"})
	if err != nil || swap != nil || hold != feedHoldEngine {
		t.Fatalf("record of another build: swap %v hold %q err %v, want held for the WayHop update row", swap != nil, hold, err)
	}

	// The engine check found this build's output unchanged and stamped the record.
	setBuild("new")
	swap, hold, err = s.feedPrepare(context.Background(), []string{"af"})
	if err != nil || hold != "" || swap == nil {
		t.Fatalf("record of this build: swap %v hold %q err %v, want a swap", swap != nil, hold, err)
	}
}
