package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

// Review cycle 3, C3B-D1: the independent cache is FakeIP's implied change, so undoing the FakeIP row
// takes it back too, and the cache row names its cause.
func TestUndoFakeIPTakesImpliedCache(t *testing.T) {
	base := model.Profile{DNS: &model.DNSSettings{Enabled: true}}
	desired := model.Profile{DNS: &model.DNSSettings{Enabled: true, FakeIP: true, IndependentCache: true}}
	cs := Diff("a", "b", base, desired, config.Config{}, config.Config{})
	var cache *Change
	for i := range cs.Changes {
		if cs.Changes[i].Field == "Independent cache" {
			cache = &cs.Changes[i]
		}
	}
	if cache == nil || cache.Impact == "" || cache.Impact == "changes how names are resolved for routed traffic" {
		t.Fatalf("cache row should name FakeIP as its cause: %+v", cache)
	}
	np, _, err := Undo(base, desired, config.Config{}, config.Config{}, UndoRequest{Scope: ScopeField, ID: "dns", ObjectType: "dns", Field: "FakeIP"})
	if err != nil {
		t.Fatal(err)
	}
	if np.DNS.FakeIP || np.DNS.IndependentCache {
		t.Fatalf("undoing FakeIP must take the implied cache back: %+v", np.DNS)
	}
	// FakeIP turned off by hand leaves the cache on: its row says so and undoes on its own.
	left := model.Profile{DNS: &model.DNSSettings{Enabled: true, IndependentCache: true}}
	np, _, err = Undo(base, left, config.Config{}, config.Config{}, UndoRequest{Scope: ScopeField, ID: "dns", ObjectType: "dns", Field: "Independent cache"})
	if err != nil || np.DNS.IndependentCache {
		t.Fatalf("leftover cache row must undo: %v %+v", err, np.DNS)
	}
}
