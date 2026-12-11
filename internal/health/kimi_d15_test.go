package health

import (
	"testing"

	"wayhop/internal/model"
)

func TestKIMID15NativeWireGuardDownIsNotCoreMissing(t *testing.T) {
	p := model.Profile{Endpoints: []model.Endpoint{
		{ID: "native-wg", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Enabled: true, Server: "192.0.2.1", Port: 51820,
			Params: map[string]any{"private_key": "k", "peer_public_key": "pk"}},
		{ID: "compat-wg", Engine: model.EngineSingBox, Protocol: model.ProtoWireGuard, Enabled: true, Server: "192.0.2.2", Port: 51820,
			Params: map[string]any{"private_key": "k", "peer_public_key": "pk"}},
	}}
	m := NewMonitor(nil, health_newStore(t, p), nil, false)
	m.SetNativeInterfaceResolver(func() (map[string]string, bool) {
		return map[string]string{"native-wg": "wr_native"}, true
	})
	m.SetCoreAvailable(func() bool { return false })
	now := nowMS()
	for _, id := range []string{"native-wg", "compat-wg"} {
		m.record(id, id, "endpoint", Down, 0, now)
		m.record(id, id, "endpoint", Down, 0, now)
	}
	views := map[string]View{}
	for _, v := range m.Snapshot() {
		views[v.ID] = v
	}
	if got := views["native-wg"]; got.CauseID == causeEngineMissing {
		t.Fatalf("native WireGuard was blamed on the absent core: cause=%q fix=%q", got.Cause, got.CauseFix)
	}
	if got := views["compat-wg"]; got.CauseID != causeEngineMissing {
		t.Fatalf("compatibility WireGuard lost its missing-core diagnosis: %+v", got)
	}
}
