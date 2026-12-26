package server

// firmwarecheck.go: the Diagnostics row about the router's own firmware. A hole in OpenWrt undoes whatever
// WayHop protects, and OpenWrt itself says nothing about a newer release. Nothing is asked over the
// network: the releases known when this WayHop was built are compared.

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"wayhop/internal/platform"
	"wayhop/internal/pm"
)

const (
	// openWrtSupported is the one release series that gets security fixes (OpenWrt keeps only the newest
	// since September 2026), openWrtFixed its first release with every fix known here (21.12.2026).
	openWrtSupported = "25.12"
	openWrtFixed     = "25.12.7"
	// uhttpdFixed is the first uhttpd without GHSA-788h-w5m4-j5xv: a request to /ubus without a password
	// runs commands as root. The package may be newer than the release it was installed over.
	uhttpdFixed = "2026.11.05"
)

const firmwareFix = "Update the router to OpenWrt " + openWrtFixed + " or newer. First switch routing off here and save a backup (Settings); afterwards install sing-box again if it is missing (Components)."

func (s *Server) firmwareCheck(ctx context.Context) healthRow {
	row := healthRow{ID: "firmware", Label: "Router firmware"}
	rel, ok := platform.DetectOpenWrtRelease()
	if !ok || s.config().Demo {
		row.Status, row.Summary = "na", "checked on OpenWrt only"
		return row
	}
	uhttpd := ""
	if m := pm.Detect(); m.Kind != pm.None {
		uhttpd, _ = m.InstalledPackageVersion(ctx, "uhttpd-mod-ubus")
	}
	row.Status, row.Summary, row.Fix = firmwareVerdict(rel.Release, uhttpd)
	if uhttpd != "" {
		row.Detail = "uhttpd-mod-ubus " + uhttpd
	}
	return row
}

var releaseRe = regexp.MustCompile(`^\d+\.\d+(\.\d+)?`)

// firmwareVerdict judges the release and the version of the web server's ubus module ("" without one).
// A release that is not a number, a snapshot, is not judged.
func firmwareVerdict(release, uhttpd string) (status, summary, fix string) {
	num := releaseRe.FindString(release)
	if num == "" || strings.Contains(release, "SNAPSHOT") {
		return "na", "the firmware version was not recognised", ""
	}
	day, _, _ := strings.Cut(uhttpd, "~")
	switch {
	case uhttpd != "" && numbersBelow(day, uhttpdFixed):
		return "warn", "OpenWrt " + release + ": any device in the home network can take over this router through its own web page (LuCI)", firmwareFix
	case numbersBelow(num, openWrtSupported):
		return "warn", "OpenWrt " + release + " gets no more security fixes", firmwareFix
	case numbersBelow(num, openWrtFixed):
		return "warn", "OpenWrt " + release + " lacks security fixes that are already out", firmwareFix
	}
	return "pass", "OpenWrt " + release + " has the security fixes known to this WayHop", ""
}

var numbersRe = regexp.MustCompile(`\d+`)

// numbersBelow compares two dotted numbers part by part; a missing part is 0.
func numbersBelow(a, b string) bool {
	x, y := numbersRe.FindAllString(a, -1), numbersRe.FindAllString(b, -1)
	for i := 0; i < len(x) || i < len(y); i++ {
		var m, n int
		if i < len(x) {
			m, _ = strconv.Atoi(x[i])
		}
		if i < len(y) {
			n, _ = strconv.Atoi(y[i])
		}
		if m != n {
			return m < n
		}
	}
	return false
}
