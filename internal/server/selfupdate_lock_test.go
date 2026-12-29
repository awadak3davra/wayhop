package server

import (
	"context"
	"path/filepath"
	"testing"
)

// An Apply, and a failover that needs one, does not wait for the archive of an update; the swap itself
// still has the router's configuration to itself.
func TestAnUpdateLocksApplyOnlyForTheSwap(t *testing.T) {
	s, _ := txServer(t)
	free := func() bool {
		if !s.applyMu.TryLock() {
			return false
		}
		s.applyMu.Unlock()
		return true
	}
	var coming, swapping bool
	s.selfSwap = func(_ context.Context, _, tag, _ string, before func(string) error) (string, error) {
		coming = free()
		if err := before("wayhop " + tag + " (abc)"); err != nil {
			return "", err
		}
		swapping = free()
		return tag, nil
	}
	if _, _, _, err := s.selfSwapAndJudge(context.Background(), "", "v0.5.9", filepath.Join(t.TempDir(), "wayhop"), "panel"); err != nil {
		t.Fatal(err)
	}
	if !coming || swapping || !free() {
		t.Errorf("Apply was free while the archive came: %v, during the swap: %v, afterwards: %v; want true, false, true", coming, swapping, free())
	}
}
