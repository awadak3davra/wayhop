package server

import "testing"

// QA-242: "/de/i" (a JavaScript literal's flags) is a regular expression, not the literal text "/de/i"
// that matched no server and, as an include, dropped them all.
func TestSubMatcherTakesJSFlags(t *testing.T) {
	m, err := parseSubMatcher("/^de/i", "include")
	if err != nil || m.re == nil || !m.match("DE Frankfurt") || m.match("NL Amsterdam") {
		t.Fatalf("/^de/i: err %v, re %v", err, m.re)
	}
	if m, err := parseSubMatcher("/a.b/s", "include"); err != nil || !m.match("a\nb") {
		t.Fatalf("/a.b/s: err %v", err)
	}
	if m, err := parseSubMatcher("/^nl/m", "include"); err != nil || !m.match("DE\nNL") {
		t.Fatalf("/^nl/m: err %v", err)
	}
	// Still a regular expression without flags, still case-insensitive.
	if m, err := parseSubMatcher("/^(de|nl)/", "include"); err != nil || !m.match("nl-1") || m.match("ru-1") {
		t.Fatalf("/^(de|nl)/: err %v", err)
	}
	// Letters that are not flags keep the words a words filter.
	if m, err := parseSubMatcher("/vip/premium", "include"); err != nil || m.re != nil || !m.match("x /VIP/premium y") {
		t.Fatalf("/vip/premium: err %v, re %v", err, m.re)
	}
	// RE2 still refuses what it cannot do, flags or not.
	if _, err := parseSubMatcher("/^(?!ru)/i", "exclude"); err == nil {
		t.Fatal("a lookahead was accepted")
	}
}
