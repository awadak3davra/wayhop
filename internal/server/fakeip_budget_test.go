package server

import (
	"testing"
	"time"
)

// New FakeIP mappings are budgeted: a burst, then the sustained rate; a known name never waits.
func TestFakeIPNewMappingBudget(t *testing.T) {
	var r fakeIPRuntime
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < fakeIPNewBurst; i++ {
		if !r.takeNewMappingLocked(now) {
			t.Fatalf("token %d refused inside the burst", i)
		}
	}
	if r.takeNewMappingLocked(now) {
		t.Fatal("a new name past the burst was allowed at once")
	}
	if !r.takeNewMappingLocked(now.Add(time.Second / fakeIPNewPerSecond)) {
		t.Fatal("the refill did not allow one more after its interval")
	}
}
