package version

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every module go.mod requires is named in the notice, with the license text of the Go authors.
func TestThirdPartyNamesEveryModule(t *testing.T) {
	mod, err := os.ReadFile("../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	// Any module path that a version follows: a single require, a block's line, a replace's target.
	found := regexp.MustCompile(`(?m)([a-z0-9.-]+\.[a-z]+/\S+) v\d`).FindAllStringSubmatch(string(mod), -1)
	if len(found) < 2 {
		t.Fatalf("only %d modules found in go.mod", len(found))
	}
	for _, m := range found {
		if !strings.Contains(ThirdParty, m[1]) {
			t.Errorf("%s is in the binary and not in third_party.txt", m[1])
		}
	}
	for _, want := range []string{"Copyright 2009 The Go Authors.", "Redistributions in binary form must reproduce the above", "MIT License"} {
		if !strings.Contains(ThirdParty, want) {
			t.Errorf("third_party.txt lost %q", want)
		}
	}
}
