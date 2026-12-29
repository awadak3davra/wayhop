package health

import (
	"testing"
	"time"
)

// Every tunnel stopped on the router at once was held alive as a lost uplink, and the panel spoke of missing
// internet while the lists went out through the provider.
func TestTunnelsStoppedAtOnceAreDownAndNotALostUplink(t *testing.T) {
	tgs := []target{{id: "a", name: "A", kind: "endpoint", iface: "wr_a"}, {id: "b", name: "B", kind: "endpoint", iface: "wr_b"}, {id: "c", name: "C", kind: "endpoint"}}
	for _, c := range []struct {
		name  string
		off   map[string]bool
		fault bool
		down  string
	}{
		{"the uplink is lost", nil, true, ""},
		{"both tunnels stopped, and the third silent", map[string]bool{"wr_a": true, "wr_b": true}, false, "a b c"},
		{"one stopped, the others silent", map[string]bool{"wr_a": true}, true, "a"},
	} {
		m := &Monitor{stats: map[string]*stat{}}
		m.SetTunnelOff(func(iface string) bool {
			if iface == "" {
				t.Error("asked about an exit without a device")
			}
			return c.off[iface]
		})
		now := time.Now().UnixMilli()
		alive, dead, fault := []State{Alive, Alive, Alive}, []State{Down, Down, Down}, false
		for i := range 8 {
			states := dead
			if i < 3 {
				states = alive
			}
			now += 10_000
			m.applyResultsWithGroups(tgs, nil, states, make([]int, 3), now)
			fault = fault || m.LocalFault()
		}
		got := ""
		for _, tg := range tgs {
			if m.stats[tg.id].state == Down {
				if got != "" {
					got += " "
				}
				got += tg.id
			}
		}
		if fault != c.fault || got != c.down {
			t.Errorf("%s: local fault %v, down %q; want %v, %q", c.name, fault, got, c.fault, c.down)
		}
	}
}
