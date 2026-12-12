package server

import (
	"fmt"
	"testing"

	"wayhop/internal/importer"
	"wayhop/internal/model"
)

func subNamesEp(i int, name string) model.Endpoint {
	return model.Endpoint{ID: fmt.Sprintf("e%d", i), Name: name, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
		Server: fmt.Sprintf("198.51.100.%d", 10+i), Port: 443, Enabled: true,
		Params: map[string]any{"uuid": "11111111-2222-3333-4444-555555555555"}}
}

// TestSplitSubscriptionNamesThatAreServers: a provider that ends every server's name with its channel
// ("Germany | t.me/provider") matched the status-message patterns on every entry, and the refresh took
// the whole subscription out of its automatic group. When most entries with a real address and account
// match by name alone, the names are the servers' and decide nothing; a lone status entry among real
// names is still one, and a placeholder address is one whatever the names.
func TestSplitSubscriptionNamesThatAreServers(t *testing.T) {
	var all []model.Endpoint
	for i, cc := range []string{"Germany", "Netherlands", "Finland", "Sweden", "Poland"} {
		all = append(all, subNamesEp(i, "\U0001F1E9\U0001F1EA "+cc+" | t.me/provider"))
	}
	placeholder := subNamesEp(9, "Germany | t.me/provider")
	placeholder.Server, placeholder.Port = "0.0.0.0", 1
	got := splitSubscription("", append(all, placeholder), nil, subFilter{})
	if !got.namesAreServers || len(got.keep) != len(all) || got.infoN != 1 {
		t.Fatalf("channel-suffixed servers: namesAreServers=%v keep=%d info=%d, want true/%d/1",
			got.namesAreServers, len(got.keep), got.infoN, len(all))
	}
	present := map[string]bool{}
	for _, e := range got.keep {
		present[importer.ContentKey(e)] = true
	}
	for _, e := range all {
		e.Origin = "sub"
		if subStoredReject(e, "sub", got.rejected, present, !got.namesAreServers) {
			t.Fatalf("stored %q is rejected by name although the names are the servers'", e.Name)
		}
	}

	var mixed []model.Endpoint
	for i, cc := range []string{"Germany", "Netherlands", "Finland", "Sweden", "Poland"} {
		mixed = append(mixed, subNamesEp(i, cc))
	}
	msg := subNamesEp(7, "Our channel t.me/example")
	got = splitSubscription("", append(mixed, msg), nil, subFilter{})
	if got.namesAreServers || len(got.keep) != len(mixed) || got.infoN != 1 {
		t.Fatalf("one status entry among servers: namesAreServers=%v keep=%d info=%d, want false/%d/1",
			got.namesAreServers, len(got.keep), got.infoN, len(mixed))
	}
	msg.Origin = "sub"
	if !subStoredReject(msg, "sub", got.rejected, nil, !got.namesAreServers) {
		t.Fatal("a stored status entry of this subscription is not rejected by its name")
	}
}
