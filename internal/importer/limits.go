package importer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"iter"
	"strings"
	"unicode"
)

// What one pasted or fetched document may cost to read. The download cap (8 MiB) bounds the text, not
// what comes of it: lines of one letter became four million error strings (643 MB of heap), which on
// a router with 256 MB kills the daemon, and a scheduled refresh does it with nobody present.
const (
	// maxEntries is how many entries (servers, and lines or proxies that cannot be read) one document
	// may hold. Past it nothing is imported: a part of the list would read as the whole.
	maxEntries = 10000
	// maxDocLines bounds its lines, whatever they hold: a Clash or sing-box config also has rules.
	maxDocLines = 400000
	// maxEntrySize bounds the text of one entry; with inline certificates it is some 10 KiB.
	maxEntrySize = 64 << 10
	// maxListField bounds a list written one item a line (alpn), joined by appending.
	maxListField = 4 << 10
	// maxNameRunes bounds a name as it is stored.
	maxNameRunes = 200
)

var (
	errTooManyEntries = fmt.Errorf("the list has more than %d entries, so nothing was imported", maxEntries)
	errEntryTooLong   = fmt.Errorf("longer than %d KiB, more than a connection can be", maxEntrySize>>10)
)

// docTooLong is the reason a document is not read at all, or "".
func docTooLong(text string) string {
	if strings.Count(text, "\n") >= maxDocLines {
		return fmt.Sprintf("the text has more than %d lines, so nothing was imported", maxDocLines)
	}
	return ""
}

// cleanName is a connection's name as every format stores it. Control characters become one space: a
// line break in a name broke the lines it is written into (the log, a Telegram message). The marks that
// turn the direction of the text after them are dropped: with one, a name showed as another. The
// joiners emoji and Persian need stay.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 {
			return -1
		}
		return r
	}, s)
	brk := func(r rune) bool { return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 }
	if strings.IndexFunc(s, brk) >= 0 {
		s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return brk(r) || unicode.IsSpace(r) }), " ")
	}
	return clipName(s)
}

// clipName cuts a name to maxNameRunes.
func clipName(s string) string {
	if len(s) <= maxNameRunes {
		return s
	}
	if r := []rune(s); len(r) > maxNameRunes {
		return string(r[:maxNameRunes])
	}
	return s
}

// singboxEntries walks a JSON array of outbounds or endpoints one entry at a time: decoded whole, 8 MiB
// of "{}" took 506 MB. n counts the entries of the document; the walk ends once it passes maxEntries.
// An entry that is no object, or one too long that is not a builtin or a group (their member lists may
// be), comes with its error.
func singboxEntries(raw json.RawMessage, n *int) iter.Seq2[map[string]any, error] {
	return func(yield func(map[string]any, error) bool) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return
		}
		for dec.More() {
			var one json.RawMessage
			if dec.Decode(&one) != nil {
				return
			}
			if *n++; *n > maxEntries {
				return
			}
			var ob map[string]any
			var err error
			if len(one) > maxEntrySize {
				var head struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(one, &head) == nil && builtinOutboundTypes[head.Type] {
					ob = map[string]any{"type": head.Type}
				} else {
					err = errEntryTooLong
				}
			} else if json.Unmarshal(one, &ob) != nil {
				err = fmt.Errorf("not a JSON object")
			}
			if !yield(ob, err) {
				return
			}
		}
	}
}
