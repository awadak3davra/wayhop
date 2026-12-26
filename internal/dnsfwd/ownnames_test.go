package dnsfwd

import (
	"context"
	"errors"
	"testing"
)

// An upstream with Names is asked for those names only and first; the others serve everything, those
// names included when it fails.
func TestUpstreamNames(t *testing.T) {
	direct, tunnel := &fakeExchanger{}, &fakeExchanger{}
	cfg := coreConfig(2)
	cfg.Upstreams[0].Names = []string{"vpn.example.com"}
	s := newCoreServer(t, cfg, direct, tunnel)
	ask := func(name string) {
		t.Helper()
		if _, err := s.Resolve(context.Background(), testQuery(1, name, 1, 1)); err != nil {
			t.Fatal(err)
		}
	}
	ask("VPN.example.com")
	if direct.callCount() != 1 || tunnel.callCount() != 0 {
		t.Fatalf("the tunnel's own name: direct %d, tunnel %d", direct.callCount(), tunnel.callCount())
	}
	for _, other := range []string{"example.com", "a.vpn.example.com", "secret.example.org"} {
		ask(other)
	}
	if direct.callCount() != 1 || tunnel.callCount() != 3 {
		t.Fatalf("other names: direct %d, tunnel %d", direct.callCount(), tunnel.callCount())
	}
	direct.handler = func(context.Context, []byte, int) ([]byte, error) { return nil, errors.New("refused") }
	ask("vpn.example.com")
	if tunnel.callCount() != 4 {
		t.Fatal("with the direct connection refused, the tunnel that is up was not asked")
	}
}
