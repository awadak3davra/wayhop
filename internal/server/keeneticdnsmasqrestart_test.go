package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A restart cut short between its stop and its start leaves dnsmasq down and the LAN without DNS. The
// caller's context ends while it runs (the daemon is stopped for an update, or a sync's time is up), or
// has ended before the restart that puts the previous file back.
func TestKeeneticDnsmasqRestartIsNotCutShort(t *testing.T) {
	dir := t.TempDir()
	script, up := filepath.Join(dir, "S56dnsmasq"), filepath.Join(dir, "up")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nrm -f "+up+"\nsleep 1\n: > "+up+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, after := range map[string]time.Duration{"while it runs": 200 * time.Millisecond, "before it": 0} {
		if err := os.WriteFile(up, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), after)
		err := restartKeeneticService(ctx, script)
		cancel()
		if _, statErr := os.Stat(up); err != nil || statErr != nil {
			t.Errorf("the context ended %s: %v, dnsmasq: %v", name, err, statErr)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	present := keeneticDnsmasqServicePresent
	keeneticDnsmasqServicePresent = func() bool { return true }
	defer func() { keeneticDnsmasqServicePresent = present }()
	if err := reloadKeeneticDnsmasqWith(ctx, func(ctx context.Context, _, _ string, _ ...string) (string, error) {
		return "", ctx.Err()
	}); err != nil {
		t.Errorf("an Apply's restart: %v", err)
	}
}
