package pbr

import (
	"slices"
	"strings"
	"testing"
)

// The staging chain is the bridge a fallback run keeps in the hook while it flushes and refills the
// live chain rule by rule. Since d01ee4c0 a run whose restore SUCCEEDED also deletes that jump and
// chain. The fallback is taken precisely when the table changed under the restore (EAGAIN): another
// writer was active, e.g. NDM's rebuild calling the hook while the daemon's Apply runs the same
// program. The succeeding run then removes the stage while the failing run's live chain is
// still being refilled, and packets in that gap go unmarked to the WAN. The success path must not
// touch a stage it did not create (cleanup inside the fallback, or a leftover check before it).
func TestOpusD10SuccessPathLeavesConcurrentStageAlone(t *testing.T) {
	script := mangleTestPlan(t).RenderIptablesScript(IpsetOptions{WanIface: "eth0"})
	lines := strings.Split(script, "\n")
	start := slices.Index(lines, "iptables_restore --noflush <<'WR_MANGLE' || {")
	if start < 0 {
		t.Fatal("no mangle restore commit")
	}
	end := start + slices.Index(lines[start:], "}")
	for _, l := range lines[end+1 : end+4] {
		if strings.Contains(l, MangleStageSuffix) && (strings.Contains(l, " -D ") || strings.Contains(l, " -X ") || strings.Contains(l, " -F ")) {
			t.Fatalf("stage teardown runs after the fallback block, on the success path too: %q", l)
		}
	}
}
