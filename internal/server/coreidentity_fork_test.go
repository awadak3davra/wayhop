package server

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"wayhop/internal/updater"
)

// Public issue #1 (14.12, Keenetic): 1.14.9-extended-2.7.5 was reported with no version while
// 1.14.3-extended-2.7.3 was read. The version text is not why: both, alone or in the full output of
// `sing-box version` with its Environment/Tags/Revision/CGO lines, and after a warning line, are a
// valid identity here and the same build to the updater.
var forkVersionOutputs = map[string]string{
	"sing-box version 1.14.9-extended-2.7.5": "1.14.9-extended-2.7.5",
	"sing-box version 1.14.3-extended-2.7.3": "1.14.3-extended-2.7.3",
	"sing-box version 1.14.9-extended-2.7.5\n\nEnvironment: go1.25.5 linux/arm64\nTags: with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api\nRevision: 0123456789abcdef\nCGO: disabled\n": "1.14.9-extended-2.7.5",
	"sing-box version 1.14.3-extended-2.7.3\n\nEnvironment: go1.25.3 linux/arm64\nCGO: disabled\n":                                                                                                                      "1.14.3-extended-2.7.3",
	"WARN some notice 2.0.1\nsing-box version 1.14.9-extended-2.7.5\nEnvironment: go1.25.5 linux/arm64":                                                                                                                 "1.14.9-extended-2.7.5",
}

func TestForkVersionOutputIsAValidIdentity(t *testing.T) {
	for out, raw := range forkVersionOutputs {
		if !validSingBoxVersionOutput(out) {
			t.Errorf("validSingBoxVersionOutput(%q) = false", out)
		}
		v := updater.ParseVariant(out)
		if v.Kind != updater.VariantExtended || v.Raw() != raw {
			t.Errorf("ParseVariant(%q) = %+v (raw %q), want the fork %s", out, v, v.Raw(), raw)
		}
		// ParseVersion reads the first x.y.z anywhere, so only outputs that open with the version line.
		if got := updater.ParseVersion(out); strings.HasPrefix(out, "sing-box version") && got != raw[:6] {
			t.Errorf("ParseVersion(%q) = %q, want the upstream base %s", out, got, raw[:6])
		}
	}
	for _, out := range []string{"", "sing-box version", "sing-box version extended-2.7.5", "version 1.14.9-extended-2.7.5"} {
		if validSingBoxVersionOutput(out) {
			t.Errorf("validSingBoxVersionOutput(%q) = true", out)
		}
	}
}

// The identity probe runs the binary and reads its whole output: a fork build printing the full
// multi-line answer is Ready with that answer as its version.
func TestProbeConfiguredCoreReadsForkBuilds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("test uses a POSIX executable script")
	}
	for _, line := range []string{"sing-box version 1.14.9-extended-2.7.5", "sing-box version 1.14.3-extended-2.7.3"} {
		path := t.TempDir() + "/sing-box"
		body := "#!/bin/sh\necho '" + line + "'\necho\necho 'Environment: go1.25.5 linux/arm64'\necho 'CGO: disabled'\n"
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		id, err := probeConfiguredCore(context.Background(), path)
		if err != nil {
			t.Fatal(err)
		}
		if id.State != coreStateReady || !id.Runnable || updater.ParseVariant(id.Version).Raw() != line[len("sing-box version "):] {
			t.Errorf("%s: identity = %+v", line, id)
		}
	}
}

// The Components page and the daemon read the same binary within the same budget.
func TestVersionProbeBudgetsAgree(t *testing.T) {
	if coreVersionProbeTimeout != updater.VersionProbeTimeout || coreIdentityProbeTimeout != updater.VersionProbeTimeout {
		t.Errorf("core %s, identity %s, updater %s: one binary, one budget",
			coreVersionProbeTimeout, coreIdentityProbeTimeout, updater.VersionProbeTimeout)
	}
}
