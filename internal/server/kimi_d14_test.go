package server

import (
	"testing"

	"wayhop/internal/config"
	"wayhop/internal/model"
)

func TestKimiD14NativeResolverChangesDesiredRevision(t *testing.T) {
	cfg := *config.Default()
	before, err := newDesiredSnapshot(cfg, model.Profile{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	off := false
	cfg.NativeResolver = &off
	after, err := newDesiredSnapshot(cfg, model.Profile{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if before.DesiredRev == after.DesiredRev {
		t.Fatal("disabling the native resolver left the reviewed revision unchanged")
	}
	// The default spelled out is the default: a router upgraded with it unset keeps its revision.
	on := true
	cfg.NativeResolver = &on
	same, err := newDesiredSnapshot(cfg, model.Profile{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if same.DesiredRev != before.DesiredRev {
		t.Fatal("native_resolver=true moved the revision away from the unset default")
	}
}
