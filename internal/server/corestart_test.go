package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/platform"
	"wayhop/internal/updater"
)

// brokenCore configures s with a sing-box file of the given content and returns the real probe's cause.
func brokenCore(t *testing.T, s *Server, content string, mode os.FileMode) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	s.cfg.Demo = false
	s.coreVersion(s.config())
	return s.coreStartError()
}

// A sing-box that cannot start on the router was answered with "still checking what this router can
// run, try again in a minute" for ever, while Components called it up to date. What the kernel says
// about such a file is certain, and is said.
func TestCoreThatCannotStartIsNamed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the causes are the Linux kernel's")
	}
	for _, c := range []struct{ name, content, want string }{
		{"another libc: the loader is missing", "#!/nonexistent/ld-musl.so.1\n", coreCauseLibc},
		{"another processor", "\x7fELF not a program", coreCauseCPU},
		{"stops at once", "#!/bin/sh\necho first\necho symbol not found >&2\nexit 127\n", "symbol not found"},
		{"works", "#!/bin/sh\necho sing-box version 1.14.3\n", ""},
		{"killed for memory", "#!/bin/sh\nkill -9 $$\n", ""},
	} {
		s, _ := sharehandlers_server(t)
		if got := brokenCore(t, s, c.content, 0o755); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestCoreStartCauseIsOnlyWhatIsCertain(t *testing.T) {
	for _, err := range []error{nil, context.DeadlineExceeded, errors.New("text file busy"), fmt.Errorf("x: %w", context.Canceled)} {
		if got := coreStartCause("", err); got != "" {
			t.Errorf("%v: %q, want no verdict", err, got)
		}
	}
	if got := coreStartCause("", fmt.Errorf("run: %w", os.ErrPermission)); got != coreCauseMode {
		t.Errorf("no permission: %q", got)
	}
}

// The save that turns a connection on, the component list and the public health answer agree about it,
// and the public one does not carry the cause.
func TestCoreThatCannotStartIsSaidWhereItMatters(t *testing.T) {
	s, _ := sharehandlers_server(t)
	s.updater = updater.New(t.TempDir(), "amd64", nil)
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	s.cfg.Demo = false
	why := coreCauseLibc
	s.coreVer.startErr.Store(&why)

	set := platform.Evaluate(platform.Capabilities{Platform: "openwrt", SingboxPresent: true}, platform.RuntimeFacts{SingboxStartError: why})
	e := model.Endpoint{ID: "v", Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Enabled: true}
	req, err := endpointCapabilityRequirements(e)
	if err != nil {
		t.Fatal(err)
	}
	code, msg := s.gateCapabilities(e, req, set)
	if code != http.StatusUnprocessableEntity || !strings.HasPrefix(msg, platform.CoreDoesNotStart+": "+why) {
		t.Errorf("switching it on: %d %q", code, msg)
	}
	// Not certain yet: still a question of waiting.
	set = platform.Evaluate(platform.Capabilities{Platform: "openwrt", SingboxPresent: true}, platform.RuntimeFacts{})
	if code, _ = s.gateCapabilities(e, req, set); code != http.StatusServiceUnavailable {
		t.Errorf("an unanswered core: %d, want 503", code)
	}

	w := httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var h healthResp
	if err := json.Unmarshal(w.Body.Bytes(), &h); err != nil {
		t.Fatal(err)
	}
	if h.SingBox.Available && !h.SingBox.StartFailed {
		t.Errorf("health: %s", w.Body)
	}
	if strings.Contains(w.Body.String(), why) {
		t.Errorf("the public answer names the cause: %s", w.Body)
	}
}
