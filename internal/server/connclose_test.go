package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"wayhop/internal/clash"
)

func TestCoreConnIDsAndValidation(t *testing.T) {
	conns := []clash.Conn{
		{ID: "a1", Metadata: clash.ConnMeta{SourceIP: "192.168.1.20", SourcePort: "50123"}},
		{ID: "b2", Metadata: clash.ConnMeta{SourceIP: "fd00:0:0:0:0:0:0:5", SourcePort: "40000"}},
		{ID: "", Metadata: clash.ConnMeta{SourceIP: "192.168.1.21", SourcePort: "1"}},
		{ID: "c3"},
	}
	ids := coreConnIDs(conns)
	if ids[flowKey("192.168.1.20", "50123")] != "a1" || ids[flowKey("fd00::5", "40000")] != "b2" || len(ids) != 2 {
		t.Fatalf("ids = %v", ids)
	}
	for id, want := range map[string]bool{
		"7a3c9f2e-0b1d-4c5e-9f00-112233445566": true, "ABCDEF": true,
		"": false, "../proxies": false, "a/b": false, "a?b": false, "zz": false,
	} {
		if got := validCoreConnID(id); got != want {
			t.Errorf("validCoreConnID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestCloseConnectionRefusesABadID(t *testing.T) {
	s := &Server{}
	r := httptest.NewRequest(http.MethodDelete, "/api/connections/x", nil)
	r.SetPathValue("id", "../proxies/main")
	w := httptest.NewRecorder()
	s.handleCloseConnection(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad id = %d, want 400", w.Code)
	}
}
