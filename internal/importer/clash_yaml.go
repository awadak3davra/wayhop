package importer

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// The part of YAML a list of proxies is written in, whatever wrote it: the same servers come as one line
// each, as blocks with or without an indent, as JSON, and with long values broken over several lines (a
// library that keeps to 80 columns does that to every long name and password).

// yamlScan walks YAML text byte by byte and knows what is inside quotes. A quote opens a quoted scalar
// only where a scalar starts: the one in "Bob's server" is a letter like any other.
type yamlScan struct {
	flow  bool // inside a {...} or [...] whose brackets are not part of the text
	depth int  // brackets open in the text
	quote byte // the quote the text is inside of, 0 outside one
	began bool // a scalar has begun
	ended bool // the byte before closed a quoted scalar
}

// next takes the byte at i. It returns how many bytes were taken (an escape is taken whole) and whether
// they are outside quotes.
func (y *yamlScan) next(s string, i int) (n int, plain bool) {
	c := s[i]
	if y.quote != 0 {
		switch {
		case c == '\\' && y.quote == '"':
			return 2, false
		case c != y.quote:
			return 1, false
		case c == '\'' && i+1 < len(s) && s[i+1] == '\'':
			return 2, false // the quote itself
		}
		y.quote, y.ended = 0, true
		return 1, false
	}
	ended := y.ended
	y.ended = false
	inFlow := y.flow || y.depth > 0
	switch {
	case c == ' ' || c == '\t' || c == '\n':
	case (c == '"' || c == '\'') && !y.began:
		y.quote, y.began = c, true
		return 1, false
	case (c == '{' || c == '[') && (inFlow || !y.began):
		y.depth++
		y.began = false
	case (c == '}' || c == ']') && y.depth > 0:
		y.depth--
		y.began = true
	case c == ',' && inFlow:
		y.began = false
	case c == ':' && (ended || i+1 >= len(s) || s[i+1] == ' ' || s[i+1] == '\t'):
		y.began = false
	default:
		y.began = true
	}
	return 1, true
}

// closed reports whether every bracket and quote opened so far is closed.
func (y *yamlScan) closed() bool { return y.depth == 0 && y.quote == 0 }

// foldYAML returns first with the lines that continue it, those up to where its brackets and quotes are
// closed, and how many of rest it took. ok is false when they never close.
func foldYAML(first string, rest []string) (text string, used int, ok bool) {
	var y yamlScan
	for i := 0; i < len(first); {
		n, _ := y.next(first, i)
		i += n
	}
	if y.closed() {
		return first, 0, true
	}
	y = yamlScan{}
	var b strings.Builder
	blank, glued := 0, true
	for k := -1; k < len(rest); k++ {
		ln := first
		if k >= 0 {
			ln = rest[k]
		}
		ln = strings.TrimSpace(ln)
		if ln == "" {
			blank++
			continue
		}
		switch {
		case blank > 0 && y.quote != 0:
			b.WriteString(strings.Repeat("\n", blank))
		case !glued:
			b.WriteByte(' ')
		}
		blank, glued = 0, false
		end := len(ln)
		for i := 0; i < len(ln); {
			if y.quote == 0 && ln[i] == '#' && (i == 0 || ln[i-1] == ' ' || ln[i-1] == '\t') {
				end = i // a comment, up to the end of its line
				break
			}
			n, _ := y.next(ln, i)
			if i += n; i > len(ln) {
				end, glued = len(ln)-1, true // a backslash that ends the line joins the next to it as it is
			}
		}
		b.WriteString(ln[:end])
		if y.closed() {
			return b.String(), k + 1, true
		}
	}
	return "", 0, false
}

// foldPlain returns an unquoted value with the lines that continue it: those further in than its key that
// are not a field of their own.
func foldPlain(first string, rest []string, indent int) (text string, used int) {
	var b strings.Builder
	b.WriteString(first)
	blank := 0
	for k, raw := range rest {
		ln := strings.TrimSpace(raw)
		if ln == "" {
			blank++
			continue
		}
		if indentOf(raw) <= indent || ln[0] == '#' {
			break
		}
		if _, _, field := splitYAMLKV(ln); field {
			break
		}
		sep := " "
		if blank > 0 {
			sep = strings.Repeat("\n", blank)
		}
		b.WriteString(sep + strings.TrimSpace(stripInlineComment(ln)))
		blank, used = 0, k+1
	}
	return b.String(), used
}

var errClashAlias = errors.New("a value refers to another place of the file (a YAML alias), which is not read here")

// yamlValue is a value without its tag and anchor: subconverter writes a password of digits as
// "!<str> 123456". alias is set for one that only names another place of the file.
func yamlValue(v string) (value string, tagged, alias bool) {
	v = strings.TrimSpace(v)
	for v != "" && (v[0] == '!' || v[0] == '&') {
		mark, rest, _ := strings.Cut(v, " ")
		if v[0] == '!' {
			tagged = true
		} else if !yamlName(mark[1:]) {
			break
		}
		v = strings.TrimSpace(rest)
	}
	return v, tagged, len(v) > 1 && v[0] == '*' && yamlName(v[1:])
}

// yamlName reports whether s can be the name of an anchor.
func yamlName(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '_' && c != '-' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') {
			return false
		}
	}
	return s != ""
}

// yamlNull reports whether an unquoted value says "none".
func yamlNull(v string) bool {
	return v == "~" || v == "null" || v == "Null" || v == "NULL"
}

// setYAML stores a value under its key: nothing for one that says "none", an error for an alias.
func (pm proxyMap) setYAML(key, val string) error {
	v, tagged, alias := yamlValue(val)
	switch {
	case alias:
		return errClashAlias
	case !tagged && yamlNull(v):
	default:
		pm[key] = unquote(v)
	}
	return nil
}

// yamlEscapes are the one-letter escapes of a double-quoted scalar.
var yamlEscapes = map[byte]string{
	'n': "\n", 't': "\t", 'r': "\r", '0': "\x00", 'a': "\a", 'b': "\b", 'e': "\x1b", 'f': "\f", 'v': "\v",
	'"': `"`, '\\': `\`, '/': "/", ' ': " ", 'N': "\u0085", '_': "\u00a0", 'L': "\u2028", 'P': "\u2029",
}

// yamlEscape decodes the escape whose letter is at s[i]; n is how many bytes from i it takes, 0 for one
// that is not an escape. JSON writes a letter past U+FFFF, every flag among them, as two \u.
func yamlEscape(s string, i int) (text string, n int) {
	if t, ok := yamlEscapes[s[i]]; ok {
		return t, 1
	}
	digits := map[byte]int{'x': 2, 'u': 4, 'U': 8}[s[i]]
	r, ok := hexRune(s, i+1, digits)
	if !ok {
		return "", 0
	}
	if digits == 4 && utf16.IsSurrogate(r) && strings.HasPrefix(s[i+1+digits:], `\u`) {
		if low, ok := hexRune(s, i+7, 4); ok {
			if whole := utf16.DecodeRune(r, low); whole != utf8.RuneError {
				return string(whole), 11
			}
		}
	}
	return string(r), 1 + digits
}

// hexRune reads n hexadecimal digits of s from i on.
func hexRune(s string, i, n int) (rune, bool) {
	if n == 0 || i+n > len(s) {
		return 0, false
	}
	v, err := strconv.ParseUint(s[i:i+n], 16, 32)
	if err != nil || v > utf8.MaxRune {
		return 0, false
	}
	return rune(v), true
}
