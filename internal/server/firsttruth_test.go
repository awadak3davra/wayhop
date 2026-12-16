package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/health"
	"wayhop/internal/model"
	"wayhop/internal/netvpn"
)

// The first health answer after a start already holds the router's word on adopted tunnels: it asks
// once, before answering, and never again (the panel's own discovery keeps the verdict fresh). A
// profile with no adopted tunnel does not ask at all.
func TestFirstHealthAnswerAsksTheRouterOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		eps  []model.Endpoint
		want int
	}{
		{"adopted", []model.Endpoint{{ID: "awg-a", Name: "AmneziaWG A", Engine: model.EngineExternal, Protocol: "amneziawg",
			Server: "198.51.100.20", Port: 51820, Enabled: true, Params: map[string]any{"interface": "awg-a"}}}, 1},
		{"none", []model.Endpoint{{ID: "v", Name: "V", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS,
			Server: "203.0.113.5", Port: 443, Enabled: true}}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := desiredSnapshotServer(t, model.Profile{Endpoints: tc.eps})
			s.monitor = health.NewMonitor(nil, s.store, nil, false)
			asked := 0
			s.discoverOf = func(context.Context) netvpn.Discovery { asked++; return netvpn.Discovery{} }
			for range 3 {
				rec := httptest.NewRecorder()
				s.handleHealthEndpoints(rec, httptest.NewRequest(http.MethodGet, "/api/health/endpoints", nil))
				if rec.Code != http.StatusOK {
					t.Fatalf("status %d", rec.Code)
				}
			}
			if asked != tc.want {
				t.Fatalf("the router was asked %d times, want %d", asked, tc.want)
			}
		})
	}
}
