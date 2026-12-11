package changeset

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

func TestKimiD14NativeResolverAppearsInReview(t *testing.T) {
	before := *config.Default()
	after := *config.Default()
	off := false
	after.NativeResolver = &off
	cs := Diff("before", "after", model.Profile{}, model.Profile{}, before, after)
	if cs.Count() == 0 {
		t.Fatal("Review shows no change for a setting that replaces the DNS listener")
	}
}
