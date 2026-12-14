package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// U-C5: a traceroute that could not run was streamed with 200 and ended "done", its only line the
// raw exec error. It is answered as a failure the page shows as one, in a sentence.
func TestNetDiagStream_MissingToolIsAFailure(t *testing.T) {
	s := opshandlers_server(t)
	t.Setenv("PATH", t.TempDir())
	w := httptest.NewRecorder()
	s.handleNetDiagStream(w, httptest.NewRequest(http.MethodGet, "/api/netdiag/stream?tool=traceroute&target=127.0.0.1", nil))
	if w.Code != http.StatusFailedDependency || !strings.Contains(w.Body.String(), "traceroute is not installed on this router") {
		t.Fatalf("missing traceroute = %d %s, want 424 with the sentence", w.Code, w.Body)
	}
}
