package logring

import (
	"bytes"
	"log"
	"testing"
)

// TestEntries: whatever a message carries, only its first line starts where a log line starts, and no
// control character but the tab reaches the log.
func TestEntries(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                          "plain\n",
		"имя «Сервер» é":                 "имя «Сервер» é\n",
		"bad server: a\nPOST /login 200": "bad server: a\n\tPOST /login 200\n",
		"trace:\n\tat x":                 "trace:\n\tat x\n",
		"a\r\nb":                         "a\n\tb\n",
		"x\x1b[2Jy\x07\x7f\u009bz":       "x[2Jyz\n",
		"\u202eexe.\u2066a":              "exe.a\n",
		"one\u2028two":                   "one two\n",
		"raw \x9b byte":                  "raw ? byte\n",
	} {
		var out bytes.Buffer
		log.New(Entries(&out), "", 0).Print(in)
		if out.String() != want {
			t.Errorf("%q gave %q, want %q", in, out.String(), want)
		}
	}
	if n, err := Entries(&bytes.Buffer{}).Write([]byte("a\x1bb\n")); n != 4 || err != nil {
		t.Errorf("Write reported %d, %v: want the caller's own length", n, err)
	}
}
