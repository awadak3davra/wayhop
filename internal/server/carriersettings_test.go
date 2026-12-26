package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// A tunnel's path saved with a retry Apply would refuse is refused at Save instead: the panel used to
// store "retry 10" and every Apply after it failed until the tunnel was found.
func TestUpsertEndpointRefusesBadCarrierSettings(t *testing.T) {
	s, _ := sharehandlers_server(t)
	post := func(e model.Endpoint) *httptest.ResponseRecorder {
		body, _ := json.Marshal(e)
		w := httptest.NewRecorder()
		s.handleUpsertEndpoint(w, httptest.NewRequest(http.MethodPost, "/api/endpoints", strings.NewReader(string(body))))
		return w
	}
	e := executionAWGEndpoint("awg-path")
	e.Carrier = &model.Carrier{Paths: []string{"wan:wan"}, Direct: true, Retry: 10}
	if w := post(e); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "carrier retry 10 out of range") {
		t.Fatalf("retry 10: %d %s", w.Code, w.Body.String())
	}
	e.Carrier = &model.Carrier{Paths: []string{"wan:wan"}, Direct: true, Probe: "abc"}
	if w := post(e); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "carrier probe") {
		t.Fatalf("probe abc: %d %s", w.Code, w.Body.String())
	}
	e.Carrier = &model.Carrier{Paths: []string{"wan:wan"}, Direct: true, Retry: 1800}
	if w := post(e); w.Code != http.StatusOK {
		t.Fatalf("a good path: %d %s", w.Code, w.Body.String())
	}
}
