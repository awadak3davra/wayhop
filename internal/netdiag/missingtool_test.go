package netdiag

import (
	"context"
	"strings"
	"testing"
)

// U-C5: a tool the router does not have answered with the raw exec error.
func TestMissingToolIsSaidInASentence(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if got := MissingTool("traceroute"); !strings.Contains(got, "is not installed on this router") {
		t.Errorf("MissingTool(traceroute) = %q", got)
	}
	if got := MissingTool("dns"); got != "" {
		t.Errorf("MissingTool(dns) = %q, want \"\" (no program)", got)
	}
	var lines []string
	streamCmd(context.Background(), func(s string) { lines = append(lines, s) }, "wayhop-no-such-tool")
	if len(lines) != 1 || lines[0] != "error: wayhop-no-such-tool is not installed on this router" {
		t.Errorf("streamed %q", lines)
	}
}
