package health

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"wayhop/internal/clash"
	"wayhop/internal/model"
)

func switchesOf(m *Monitor, group string) int {
	n := 0
	for _, e := range m.Events(100) {
		if e.Kind == EventSwitch && e.ID == group {
			n++
		}
	}
	return n
}

// The core's own election of a group is logged as a switch only where the core's election is what
// traffic follows. A group the daemon's elector steers through a routing table is recorded by that
// elector; the core's copy of it changing its mind named a member the table never used.
func TestCoreElectionOfAKernelGroupIsNotLoggedAsASwitch(t *testing.T) {
	var now atomic.Value
	now.Store("a")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxies" {
			http.NotFound(w, r)
			return
		}
		pick := now.Load().(string)
		_ = json.NewEncoder(w).Encode(map[string]any{"proxies": map[string]any{
			"core-group":   map[string]any{"type": "URLTest", "now": pick},
			"kernel-group": map[string]any{"type": "URLTest", "now": pick},
		}})
	}))
	defer ts.Close()
	cl, err := clash.New(strings.TrimPrefix(ts.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	ep := func(id string) model.Endpoint {
		return model.Endpoint{ID: id, Name: id, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "example.test", Port: 443, Enabled: true}
	}
	p := model.Profile{
		Endpoints: []model.Endpoint{ep("a"), ep("b")},
		Groups: []model.Group{
			{ID: "core-group", Name: "Core", Type: model.GroupURLTest, Members: []string{"a", "b"}},
			{ID: "kernel-group", Name: "Kernel", Type: model.GroupURLTest, Members: []string{"a", "b"}},
		},
	}
	m := NewMonitor(cl, health_newStore(t, p), nil, false)
	kernel := []string{"kernel-group"}
	m.SetKernelGroupResolver(func() []string { return kernel })

	m.sampleElection(context.Background()) // the baseline
	now.Store("b")
	m.sampleElection(context.Background())
	if n := switchesOf(m, "core-group"); n != 1 {
		t.Fatalf("the core's own group logged %d switches, want 1", n)
	}
	if n := switchesOf(m, "kernel-group"); n != 0 {
		t.Fatalf("the kernel-steered group logged %d switches from the core's election, want none", n)
	}

	// A group that leaves the kernel plane starts from a baseline: its first reading is no switch.
	kernel = nil
	m.sampleElection(context.Background())
	if n := switchesOf(m, "kernel-group"); n != 0 {
		t.Fatalf("leaving the kernel plane logged %d switches, want none", n)
	}
	now.Store("a")
	m.sampleElection(context.Background())
	if n := switchesOf(m, "kernel-group"); n != 1 {
		t.Fatalf("once the core carries the group its switch is logged: got %d, want 1", n)
	}
}
