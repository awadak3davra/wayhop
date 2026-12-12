package server

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestRuntimeFactsReadsTheSharedCoreProbe: the capability facts take the core's runnability from
// coreVersion, the probe the generator reads, and not from a shorter probe of their own. A cold
// `sing-box version` that outran a separate 4 s budget read as "core not runnable" for five
// minutes, so every connection save was stored disabled and Apply refused, while the same binary
// answered the generator. A failing probe of a binary that answered before still counts as runnable.
func TestRuntimeFactsReadsTheSharedCoreProbe(t *testing.T) {
	s, _ := sharehandlers_server(t)
	bin := filepath.Join(t.TempDir(), "sing-box")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.cfg.SingBox.Bin = bin
	answer, probes := "sing-box version 1.14.3-extended-2.7.3\n", 0
	var probeErr error
	s.coreVersionOf = func(context.Context, string) (string, error) {
		probes++
		return answer, probeErr
	}

	rt := s.runtimeFacts(context.Background())
	if !rt.SingboxRunnable || rt.SingboxVersion == "" {
		t.Fatalf("an answering core is not runnable: %+v", rt)
	}
	if probes != 1 {
		t.Fatalf("probes = %d, want 1", probes)
	}
	// The generator's read is the same cached answer, not a second run of the binary.
	if v := s.coreVersion(s.config()); v != rt.SingboxVersion || probes != 1 {
		t.Fatalf("coreVersion = %q after %d probes, want the facts' %q from one probe", v, probes, rt.SingboxVersion)
	}

	// The binary changes (new size): its first probe times out. The last good answer belongs to the
	// old binary, so the new one is not runnable yet.
	if err := os.WriteFile(bin, []byte("v2-longer"), 0o755); err != nil {
		t.Fatal(err)
	}
	answer, probeErr = "", errors.New("signal: killed")
	if rt := s.runtimeFacts(context.Background()); rt.SingboxRunnable {
		t.Fatalf("a changed binary whose probe failed counted as runnable: %+v", rt)
	}
}
