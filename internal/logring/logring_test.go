package logring

import (
	"fmt"
	"strings"
	"testing"
)

func TestRingKeepsTheLastCompleteLines(t *testing.T) {
	r := New(3)
	for i := 1; i <= 5; i++ {
		fmt.Fprintf(r, "line %d\n", i)
	}
	if got := strings.Join(r.Lines(), "|"); got != "line 3|line 4|line 5" {
		t.Fatalf("lines = %q", got)
	}
	_, _ = r.Write([]byte("par"))
	_, _ = r.Write([]byte("tial\r\nnext"))
	if got := r.Lines(); got[len(got)-1] != "partial" || len(got) != 3 {
		t.Fatalf("a line written in pieces = %q", got)
	}
	_, _ = r.Write([]byte(strings.Repeat("x", 5000) + "\n"))
	last := r.Lines()[2]
	if len(last) > maxLine+8 || !strings.HasSuffix(last, " …") {
		t.Fatalf("a long line is %d bytes, ends %q", len(last), last[len(last)-6:])
	}
}
