package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/logring"
)

func TestHandleLogs(t *testing.T) {
	_, _ = logring.Daemon.Write([]byte("logs-test: a line only this test writes\n"))
	s := &Server{}
	get := func(q string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleLogs(w, httptest.NewRequest(http.MethodGet, "/api/logs"+q, nil))
		return w
	}
	w := get("")
	var out struct {
		Source string   `json:"source"`
		Lines  []string `json:"lines"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Source != "wayhop" || len(out.Lines) == 0 ||
		out.Lines[len(out.Lines)-1] != "logs-test: a line only this test writes" {
		t.Fatalf("wayhop log = %d %s", w.Code, w.Body.String())
	}
	if w := get("?source=sing-box"); w.Code != http.StatusOK {
		t.Fatalf("sing-box log without a core = %d %s", w.Code, w.Body.String())
	}
	if w := get("?source=../etc"); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown source = %d", w.Code)
	}
}
