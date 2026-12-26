package srs

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

// The number of rules, names and trie nodes is bounded as the bytes are: an empty rule is three bytes
// that compress to nothing, so a 9 KB file held three million of them, 1.3 GB of heap.
func TestCountsAreBounded(t *testing.T) {
	empty := []byte{0, itemFinal, 0}
	many := func(n int) []byte { return bytes.Repeat(empty, n) }
	flat := func(n int) []byte { return append(uv(uint64(n)), many(n)...) }
	logical := func(n int) []byte {
		return append(append(append(uv(1), 1, 0), uv(uint64(n))...), append(many(n), 0)...)
	}
	for name, body := range map[string][]byte{"rules": flat(64<<10 + 1), "rules of a logical one": logical(64 << 10)} {
		if _, err := Decode(bytes.NewReader(srsOf(3, body))); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%s: err %v, want ErrTooLarge", name, err)
		}
	}
	if rs, err := Decode(bytes.NewReader(srsOf(3, flat(64<<10)))); err != nil || len(rs.Rules) != 64<<10 {
		t.Errorf("a rule-set at the limit: err %v", err)
	}
	// Two names, "ab" and "ac": the trie has one node more than labels.
	trie := bytes.Join([][]byte{uv(1), {0, itemDomain, 0}, uv(1), u64be(0b1100), uv(1), u64be(0b1110010), uv(3), []byte("abc"), {itemFinal, 0}}, nil)
	rs, err := Decode(bytes.NewReader(srsOf(3, trie)))
	if err != nil || fmt.Sprint(rs.Rules[0].Domain) != "[ba ca]" {
		t.Fatalf("trie: err %v, %+v", err, rs)
	}
	for _, lim := range []Limits{{MaxNames: 1}, {MaxNameBytes: 2}} {
		if _, err := DecodeLimits(bytes.NewReader(srsOf(3, trie)), lim); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%+v: err %v, want ErrTooLarge", lim, err)
		}
	}
}
