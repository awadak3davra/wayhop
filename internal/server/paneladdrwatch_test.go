package server

import (
	"context"
	"net"
	"testing"
	"time"
)

// The panel's name follows the LAN's address within a couple of looks, not at the next hourly round;
// an address that is away for one look starts none.
func TestPanelACMERoundFollowsTheLANAddress(t *testing.T) {
	old := systemPanelIfaces
	t.Cleanup(func() { systemPanelIfaces = old })
	looks := 0
	var seen []string // the address of each look, the last one repeated
	enough := func() {}
	systemPanelIfaces = func() []panelIface {
		a := seen[min(looks, len(seen)-1)]
		if looks++; looks == 6 {
			enough()
		}
		return []panelIface{{name: "br0", up: true, addrs: []net.IP{net.ParseIP(a)}}}
	}
	p := &panelACME{kick: make(chan bool, 1)}
	seen = []string{"10.77.0.1"}
	at := panelAddrsNow()

	looks, seen = 0, []string{"10.77.0.1", "10.77.5.1", "10.77.5.1"}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if force, ok := p.waitRound(ctx, at, time.Millisecond); force || !ok || looks != 3 {
		t.Fatalf("a new address: force=%v ok=%v after %d looks", force, ok, looks)
	}
	looks, seen = 0, []string{"10.77.0.1", "10.77.5.1", "10.77.0.1"}
	six, stop := context.WithCancel(ctx) // ended by the sixth look: a time to look for is too short on a busy machine
	defer stop()
	enough = stop
	if _, ok := p.waitRound(six, at, time.Millisecond); ok || looks < 6 {
		t.Fatalf("a blink started a round (ok=%v, %d looks)", ok, looks)
	}
	p.kick <- true
	if force, ok := p.waitRound(ctx, at, time.Hour); !force || !ok {
		t.Fatalf("a kick: force=%v ok=%v", force, ok)
	}
}
