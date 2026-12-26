package core

import (
	"bytes"
	"strings"
	"testing"
)

// TestCoreLogIsBounded: names a client chose cannot fill the router's memory through the core's log. A long
// line keeps its start, the lines together stay under the limit, and the newest are the ones kept.
func TestCoreLogIsBounded(t *testing.T) {
	ring := newRingLog(500)
	var copyOut bytes.Buffer
	w := &ansiStripWriter{w: ring}
	c := &ansiStripWriter{w: &copyOut}
	long := "ERROR lookup " + strings.Repeat("l", 3<<20) + ": NXDOMAIN\n"
	for part := long; part != ""; { // as os/exec hands it over
		n := min(len(part), 32<<10)
		_, _ = w.Write([]byte(part[:n]))
		_, _ = c.Write([]byte(part[:n]))
		part = part[n:]
	}
	if got := ring.Lines(); len(got) != 1 || len(got[0]) > coreLineMax+8 || !strings.HasPrefix(got[0], "ERROR lookup lll") || !strings.HasSuffix(got[0], "l …") {
		t.Fatalf("%d lines, the first of %d bytes", len(got), len(got[0]))
	}
	if copyOut.Len() > coreLineMax+8 {
		t.Errorf("%d bytes went on to the system log", copyOut.Len())
	}
	for range 400 {
		_, _ = w.Write([]byte(strings.Repeat("x", 10_000) + "\n"))
	}
	_, _ = w.Write([]byte("the last\rone\x07\n"))
	got, total := ring.Lines(), 0
	for _, l := range got {
		total += len(l)
	}
	if total > ringLogMaxBytes || total < ringLogMaxBytes/2 || total != ring.bytes || got[len(got)-1] != "the lastone" {
		t.Errorf("%d bytes in %d lines (counted %d), the last %.40q", total, len(got), ring.bytes, got[len(got)-1])
	}
	for range 1200 {
		_, _ = w.Write([]byte("short\n"))
	}
	if got := ring.Lines(); len(got) < 500 || len(got) > 1000 || ring.bytes != len(got)*5 && got[0] == "short" {
		t.Errorf("%d lines, %d bytes counted", len(got), ring.bytes)
	}
}
