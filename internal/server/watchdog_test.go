package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/watchdog"
)

// stoppedSup is a Supervisor that is never running (demo-like).
type stoppedSup struct{}

func (stoppedSup) Desired() bool { return false }
func (stoppedSup) Alive() bool   { return false }
func (stoppedSup) Start() error  { return nil }

func TestHandleWatchdog(t *testing.T) {
	s := &Server{watchdog: watchdog.New("sing-box", stoppedSup{})}
	req := httptest.NewRequest(http.MethodGet, "/api/watchdog", nil)
	w := httptest.NewRecorder()
	s.handleWatchdog(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("got %d, want 200", w.Code)
	}
	// The JSON must carry the documented keys with the expected demo values.
	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, k := range []string{"supervised", "alive", "restarts", "failed_restarts"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("watchdog stats missing key %q (body=%s)", k, w.Body.String())
		}
	}
	var st watchdog.Stats
	_ = json.Unmarshal(w.Body.Bytes(), &st)
	if st.Supervised || st.Alive || st.Restarts != 0 {
		t.Fatalf("unexpected demo stats: %+v", st)
	}
}
