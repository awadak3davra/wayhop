package changeset

import (
	"fmt"
	"strings"
	"time"

	"wayhop/internal/model"
)

// candidatesWord is a list's tunnel set for a review row.
func candidatesWord(c []string) string {
	if len(c) == 0 {
		return "its outbound only"
	}
	return strings.Join(c, ", ")
}

// FastestWord renders a list's fastest-tunnel setting for a review row: every field that changes the
// runtime choice appears, so any edit to it shows as a difference.
func FastestWord(f *model.FastestPolicy) string {
	if f == nil {
		return "off"
	}
	var b strings.Builder
	if f.Enabled {
		b.WriteString("on")
	} else {
		b.WriteString("off")
	}
	// Only what is not the default: one tick read as a line of terms nobody had touched.
	var d model.FastestPolicy
	if f.Mode != "" {
		b.WriteString("; mode " + string(f.Mode))
	}
	if f.Interval() != d.Interval() {
		fmt.Fprintf(&b, "; every %d s", f.Interval())
	}
	if f.DeltaMs() != d.DeltaMs() || f.DeltaPct() != d.DeltaPct() {
		fmt.Fprintf(&b, "; switch when %d ms and %d %% faster", f.DeltaMs(), f.DeltaPct())
	}
	if f.Dwell() != d.Dwell() {
		fmt.Fprintf(&b, "; at least %d s on a tunnel", f.Dwell())
	}
	if f.AllDown() != d.AllDown() {
		b.WriteString("; all down: " + f.AllDown())
	}
	if len(f.Targets) > 0 {
		b.WriteString("; targets " + strings.Join(f.Targets, ", "))
	}
	if f.Pinned != "" {
		b.WriteString("; pinned to " + f.Pinned)
		if f.PinnedUntil > 0 {
			b.WriteString(" until " + time.Unix(f.PinnedUntil, 0).UTC().Format("2006-01-02 15:04 UTC"))
		}
	}
	if len(f.Excluded) > 0 {
		b.WriteString("; excluded " + strings.Join(f.Excluded, ", "))
	}
	if f.ResetOnSwitch {
		b.WriteString("; resets connections")
	}
	if f.Notify {
		b.WriteString("; tells Telegram")
	}
	return b.String()
}
