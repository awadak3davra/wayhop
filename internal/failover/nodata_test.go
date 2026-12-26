package failover

import "testing"

// A member that answers handshakes and carries no data is dead at once, unless it is all there is.
func TestNoDataMembers(t *testing.T) {
	key := UnitKey{Owner: "group:g", Table: 151}
	u := TableUnit{Key: key, Policy: PolicyOrdered, Candidates: []string{"a", "b"},
		Iface: map[string]string{"a": "awg1", "b": "awg2"}, Targets: []string{"t:80"}}
	answer := func(a, b bool) map[ProbeKey]ProbeResult {
		out := map[ProbeKey]ProbeResult{}
		for link, ok := range map[string]bool{"awg1": a, "awg2": b} {
			r := ProbeResult{Ran: true, Attempts: 3}
			if ok {
				r.Successes, r.MedianMs = 3, 40
			}
			out[ProbeKey{link, "t:80"}] = r
		}
		return out
	}
	for what, c := range map[string]struct {
		a, b           bool
		noData         []string
		aliveA, aliveB bool
	}{
		"one carries no data":           {true, true, []string{"a"}, false, true},
		"both carry none":               {true, true, []string{"a", "b"}, true, true},
		"the other one does not answer": {true, false, []string{"a"}, true, false},
	} {
		u.NoData = map[string]bool{}
		for _, id := range c.noData {
			u.NoData[id] = true
		}
		h, ms := HealthFor(u, answer(c.a, c.b), nil, 1)
		if h[0].Alive != c.aliveA || h[1].Alive != c.aliveB || ms["a"].NoData == c.aliveA {
			t.Errorf("%s: %+v %+v", what, h, ms)
		}
	}
	// No hold for it: the table moves on the first tick, and back when the mark is gone.
	u.NoData = nil
	routes := &fakeTables{held: map[int]string{151: "awg1"}}
	e := NewTableElector()
	e.Tick([]TableUnit{u}, answer(true, true), nil, routes, 1000)
	u.NoData = map[string]bool{"a": true}
	e.Tick([]TableUnit{u}, answer(true, true), nil, routes, 2000)
	if now, _ := routes.Current(151); now != "awg2" {
		t.Fatalf("still on %s", now)
	}
}
