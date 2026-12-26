package logring

import (
	"bytes"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Entries is where the standard logger writes. The logger hands over one message per call, and messages
// carry words from outside: a server's error, a name from a subscription, a program's output. A line
// break inside a message goes on with a tab in front, so no part of it can pass for a line of its own,
// and what steers a terminal or turns the text's direction is left out.
func Entries(w io.Writer) io.Writer { return entryWriter{w} }

type entryWriter struct{ w io.Writer }

func (e entryWriter) Write(p []byte) (int, error) {
	if _, err := e.w.Write(cleanEntry(p)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func cleanEntry(p []byte) []byte {
	body, end := bytes.CutSuffix(p, []byte("\n"))
	plain := true
	for _, b := range body {
		if b < ' ' && b != '\t' || b >= 0x7f {
			plain = false
			break
		}
	}
	if plain {
		return p
	}
	var out strings.Builder
	out.Grow(len(p) + 16)
	for s := string(body); s != ""; {
		r, n := utf8.DecodeRuneInString(s)
		s = s[n:]
		switch {
		case r == '\n':
			out.WriteString("\n")
			if !strings.HasPrefix(s, "\t") {
				out.WriteByte('\t')
			}
		case r == '\t':
			out.WriteByte('\t')
		case r == 0x2028 || r == 0x2029:
			out.WriteByte(' ')
		case r == utf8.RuneError && n == 1:
			out.WriteByte('?')
		case unicode.IsControl(r), r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
		default:
			out.WriteRune(r)
		}
	}
	if end {
		out.WriteByte('\n')
	}
	return []byte(out.String())
}
