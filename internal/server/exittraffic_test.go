package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"wayhop/internal/clash"
	"wayhop/internal/config"
	"wayhop/internal/exithist"
	"wayhop/internal/model"
	"wayhop/internal/store"
)

func exitHistServer(t *testing.T, demo bool) *Server {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.Demo = demo
	st, err := store.Open(filepath.Join(cfg.DataDir, "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Replace(model.Profile{Endpoints: []model.Endpoint{
		{ID: "vless-de", Name: "DE", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "203.0.113.10", Port: 443, Enabled: true},
		{ID: "awg-tun", Name: "NL", Engine: model.EngineExternal, Enabled: true, Params: map[string]any{"interface": "nwg5"}},
	}}); err != nil {
		t.Fatal(err)
	}
	return &Server{cfg: cfg, store: st, outbound: newObSampler(), exitHist: exithist.New(), startedAt: time.Now()}
}

func getHistory(t *testing.T, s *Server, id string) (int, exithist.Summary) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handleTrafficHistory(rec, httptest.NewRequest("GET", "/api/traffic/history?id="+id, nil))
	var sum exithist.Summary
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &sum); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, sum
}

// A proxy exit counts the bytes the core's connections carried through its tag; a kernel tunnel
// counts its interface's counters.
func TestTrafficHistoryCountsBothKindsOfExit(t *testing.T) {
	var up atomic.Int64
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"connections":[{"id":"c1","upload":%d,"download":0,"chains":["vless-de","auto"]}]}`, up.Load())
	}))
	defer core.Close()
	s := exitHistServer(t, false)
	cl, err := clash.New(strings.TrimPrefix(core.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	s.clash = cl

	up.Store(1000)
	s.sampleOutbounds(t.Context()) // baseline
	time.Sleep(10 * time.Millisecond)
	up.Store(251000)
	s.sampleOutbounds(t.Context())

	now := time.Now()
	s.observeIfaceTraffic(now, []Iface{{Name: "nwg5", RxBytes: 100, TxBytes: 50}}, []Iface{{Name: "nwg5", RxBytes: 700, TxBytes: 450}})
	// A counter that went backwards counts nothing for that interval.
	s.observeIfaceTraffic(now, []Iface{{Name: "nwg5", RxBytes: 700, TxBytes: 450}}, []Iface{{Name: "nwg5", RxBytes: 5, TxBytes: 450}})

	code, sum := getHistory(t, s, "vless-de")
	if code != http.StatusOK || sum.M5.Bytes != 250000 || sum.H24.Bytes != 250000 {
		t.Fatalf("proxy exit: %d %+v, want 250000 bytes", code, sum)
	}
	code, sum = getHistory(t, s, "awg-tun")
	if code != http.StatusOK || sum.M5.Bytes != 1000 {
		t.Fatalf("kernel exit: %d %+v, want 1000 bytes", code, sum)
	}
	if code, _ := getHistory(t, s, "nope"); code != http.StatusNotFound {
		t.Fatalf("unknown id = %d, want 404", code)
	}
}

// Before anything is counted the answer is an empty history that starts at the daemon's start.
func TestTrafficHistoryEmpty(t *testing.T) {
	s := exitHistServer(t, false)
	code, sum := getHistory(t, s, "vless-de")
	if code != http.StatusOK || sum.H24.Bytes != 0 || len(sum.Minutes) != 60 || sum.Since != s.startedAt.UnixMilli() {
		t.Fatalf("%d %+v", code, sum)
	}
}

// The demo answers a full day, so the panel has something to draw.
func TestTrafficHistoryDemo(t *testing.T) {
	s := exitHistServer(t, true)
	for _, id := range []string{"vless-de", "awg-tun"} {
		code, sum := getHistory(t, s, id)
		if code != http.StatusOK || sum.H24.Bytes <= sum.H1.Bytes || sum.H1.Bytes <= sum.M5.Bytes || sum.M5.Bytes <= 0 || sum.H1.Peak <= 0 {
			t.Fatalf("%s: %d %+v", id, code, sum)
		}
	}
}
