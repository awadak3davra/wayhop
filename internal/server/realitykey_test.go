package server

import (
	"net/http"
	"strings"
	"testing"

	"wayhop/internal/model"
)

// Reality with no valid public key is refused at save; a stored one stays editable.
func TestRealityKeyCheckedAtSave(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	ep := func(tls *model.TLS) model.Endpoint {
		return model.Endpoint{ID: "v", Protocol: model.ProtoVLESS, Server: "203.0.113.1", Port: 443, TLS: tls}
	}
	for _, c := range []struct {
		tls  *model.TLS
		want string
	}{
		{nil, ""},
		{&model.TLS{Enabled: true, Type: "tls"}, ""},
		{&model.TLS{Enabled: true, Type: "reality", PublicKey: key}, ""},
		{&model.TLS{Enabled: true, Type: "reality"}, "is missing"},
		{&model.TLS{Enabled: true, Type: "reality", PublicKey: "short"}, "not a valid key"},
	} {
		got := realityKeyProblem(nil, ep(c.tls))
		if (c.want == "") != (got == "") || (c.want != "" && !strings.Contains(got, c.want)) {
			t.Errorf("%+v: got %q, want %q", c.tls, got, c.want)
		}
	}
	// The bulk paths ask the model's twin of the same rule.
	if model.RealityKeyProblem(&model.Endpoint{TLS: &model.TLS{Type: "reality"}}) == "" ||
		model.RealityKeyProblem(&model.Endpoint{TLS: &model.TLS{Type: "reality", PublicKey: key}}) != "" ||
		model.RealityKeyProblem(&model.Endpoint{TLS: &model.TLS{Type: "tls"}}) != "" {
		t.Error("model.RealityKeyProblem disagrees with realityKeyProblem")
	}
	stored := ep(&model.TLS{Enabled: true, Type: "reality"})
	edit := ep(&model.TLS{Enabled: true, Type: "reality"})
	edit.Name = "renamed"
	if got := realityKeyProblem(&stored, edit); got != "" {
		t.Errorf("an unchanged stored Reality config was refused: %q", got)
	}
}

// The list's switch is a PATCH that sends only "enabled". It must not turn on a Reality connection
// the import stored switched off for its key; switching one off, or on with a good key, still works.
func TestRealityWithoutAKeyCannotBeSwitchedOn(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	p := feedProfile()
	p.Endpoints = append(p.Endpoints,
		model.Endpoint{ID: "nokey", Name: "No key", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "203.0.113.1", Port: 443,
			Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000001"}, TLS: &model.TLS{Enabled: true, Type: "reality", SNI: "example.com"}},
		model.Endpoint{ID: "good", Name: "Good", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "203.0.113.2", Port: 443,
			Params: map[string]any{"uuid": "00000000-0000-4000-8000-000000000002"}, TLS: &model.TLS{Enabled: true, Type: "reality", SNI: "example.com", PublicKey: key}})
	s := bindTestServer(t, p, "")
	if w := tgDo(t, s, http.MethodPatch, "/api/endpoints/nokey", `{"enabled":true}`); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "Reality public key") {
		t.Errorf("switching on a Reality connection without a key: %d %s", w.Code, w.Body.String())
	}
	after := s.store.Profile()
	if e := after.EndpointByID("nokey"); e == nil || e.Enabled {
		t.Errorf("it was switched on: %+v", e)
	}
	if w := tgDo(t, s, http.MethodPatch, "/api/endpoints/good", `{"enabled":true}`); w.Code == http.StatusBadRequest &&
		strings.Contains(w.Body.String(), "Reality public key") {
		t.Errorf("a Reality connection with a good key was refused for its key: %s", w.Body.String())
	}
}
