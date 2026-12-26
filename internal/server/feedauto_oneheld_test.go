package server

import (
	"context"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/store"
)

// The update of one list that cannot go in by itself does not hold the others'. In hybrid mode the
// core's config names the prefixes of a list at a kernel tunnel, so each of its updates needs a restart
// and waits for the operator; decided together, every other list waited with it, for as long as nobody
// opened the panel.
func TestFeedAutoPass_OneListThatMustWaitHoldsNoOther(t *testing.T) {
	h := newFeedHarness(t, on(), "https://feed.example/a.txt")
	s := h.s
	if err := s.store.UpsertRoutingList(model.RoutingList{ID: "slow", Name: "Slow", Enabled: true, Outbound: "direct",
		CIDRSource: "https://feed.example/b.txt", CIDRCache: feedCIDRs(20000, 10), AutoApply: on()}); err != nil {
		t.Fatal(err)
	}
	base := s.committedRevision()
	s.recordApplied(true, &appliedRevision{Rev: "rev-two", At: 2,
		Desired: &appliedDesired{Profile: s.store.Profile(), Config: s.config()}, Materialization: base.Materialization})
	inner := s.feedAuto.prepare
	const why = "this update needs a core restart, so it waits for Review & Apply"
	s.feedAuto.prepare = func(ctx context.Context, ids []string) (*feedSwap, string, error) {
		for _, id := range ids {
			if id == "slow" {
				return nil, why, nil
			}
		}
		return inner(ctx, ids)
	}
	h.download(plus10)
	if _, err := s.store.SetRoutingListCaches(map[string]store.CacheUpdate{
		"slow": {Source: "https://feed.example/b.txt", CIDRs: feedCIDRs(20000, 20)}}); err != nil {
		t.Fatal(err)
	}
	s.feedAutoPass(context.Background())
	if got := h.committedCIDRs(); got != 1010 {
		t.Errorf("the other list has %d entries in service, want 1010: it waits for a list it has nothing to do with (%+v)", got, s.feedState("af"))
	}
	if st := s.feedState("slow"); st.Outcome != feedOutcomeHeld || st.Reason != why {
		t.Errorf("the list that must wait: %+v", st)
	}
	if n := len(s.committedRevision().Desired.Profile.RoutingListByID("slow").CIDRCache); n != 10 {
		t.Errorf("the held update went in: %d entries", n)
	}
}

// The case above on what this build really makes of it: a list the core excludes from its TUN beside a
// list the core reads from a rule-set file.
func TestFeedPrepare_AKernelListNeedsARestartInHybridAndACoreListDoesNot(t *testing.T) {
	s, _ := applytest_server(t)
	s.cfg.RoutingMode = "hybrid"
	apply_seedVLESS(t, s)
	for id, out := range map[string]string{"kernel": "direct", "core": "v1"} {
		if err := s.store.UpsertRoutingList(model.RoutingList{ID: id, Name: id, Enabled: true, Outbound: out,
			CIDRSource: "https://feed.example/" + id, CIDRCache: feedCIDRs(len(id)*1000, 100), AutoApply: on()}); err != nil {
			t.Fatal(err)
		}
	}
	if _, aerr := s.runApply(context.Background(), applyRequest{Save: true}); aerr != nil {
		t.Fatalf("apply: %v", aerr.body())
	}
	for _, id := range []string{"kernel", "core"} {
		if _, err := s.store.SetRoutingListCaches(map[string]store.CacheUpdate{
			id: {Source: "https://feed.example/" + id, CIDRs: feedCIDRs(len(id)*1000, 110)}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		ids  []string
		hold string
	}{{[]string{"kernel", "core"}, feedHoldCore}, {[]string{"kernel"}, feedHoldCore}, {[]string{"core"}, ""}} {
		swap, hold, err := s.feedPrepare(context.Background(), c.ids)
		if err != nil || hold != c.hold || (hold == "") != (swap != nil) {
			t.Errorf("%v: swap %v hold %q err %v, want hold %q", c.ids, swap != nil, hold, err, c.hold)
		}
	}
}
