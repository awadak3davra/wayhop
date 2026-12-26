package srs

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// Shape sees the same matchers as a full read of every rule-set in testdata.
func TestShapeAgreesWithAFullRead(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.srs")
	if len(files) == 0 {
		t.Fatal("no testdata")
	}
	type shape struct {
		names, addrs, logical, invert bool
		others                        []string
	}
	var of func(rules []Rule) []shape
	of = func(rules []Rule) (out []shape) {
		for _, r := range rules {
			out = append(out, shape{len(r.Domain)+len(r.DomainSuffix) > 0, len(r.IPCIDR) > 0, r.Logical, r.Invert, r.Others})
			out = append(out, of(r.Rules)...)
		}
		return out
	}
	for _, f := range files {
		r, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeLimits(r, Limits{Shape: true, MaxNames: 1, MaxPrefixes: 1, MaxNameBytes: 1})
		r.Close()
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if want := of(decodeFile(t, f).Rules); !reflect.DeepEqual(of(got.Rules), want) {
			t.Errorf("%s: shape %+v, want %+v", f, of(got.Rules), want)
		}
	}
}
