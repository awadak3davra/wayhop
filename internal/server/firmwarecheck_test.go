package server

import (
	"strings"
	"testing"
)

// TestFirmwareVerdict: the web server's hole is judged by its package, which may be newer than the release.
func TestFirmwareVerdict(t *testing.T) {
	const fixed, old = "2026.11.05~93b05e0b-r1", "2026.06.02~1f9ae8c0-r1"
	for _, c := range []struct{ release, uhttpd, status, says string }{
		{"25.12.7", fixed, "pass", "has the security fixes"},
		{"25.12.10", "", "pass", "has the security fixes"},
		{"26.02.0", fixed, "pass", "has the security fixes"},
		{"25.12.6", fixed, "warn", "lacks security fixes"},
		{"25.12.6", "", "warn", "lacks security fixes"},
		{"25.12.6", old, "warn", "can take over"},
		{"25.12.0-rc3", old, "warn", "can take over"},
		{"24.10.8", old, "warn", "can take over"},
		{"24.10.8", "", "warn", "gets no more"},
		{"23.05.5", fixed, "warn", "gets no more"},
		{"SNAPSHOT", old, "na", "not recognised"},
		{"25.12-SNAPSHOT", old, "na", "not recognised"},
		{"", "", "na", "not recognised"},
	} {
		status, says, fix := firmwareVerdict(c.release, c.uhttpd)
		if status != c.status || !strings.Contains(says, c.says) || (fix != "") != (status == "warn") {
			t.Errorf("%q with uhttpd %q: %s, %q, %q", c.release, c.uhttpd, status, says, fix)
		}
	}
}
