package failover

import (
	"reflect"
	"testing"
)

// A check address that is down says nothing about the tunnels: whoever answers a backup is alive, and
// only the members the first address left open are asked.
func TestBackupTargets(t *testing.T) {
	u := TableUnit{Candidates: []string{"a", "b", "c", "x"}, Iface: map[string]string{"a": "awg1", "b": "awg2", "c": "awg3"},
		Targets: []string{"main:80"}, Backup: []string{"second:80", "1.1.1.1:443"}}
	yes := func(ms int) ProbeResult { return ProbeResult{Ran: true, Attempts: 3, Successes: 3, MedianMs: ms} }
	no := ProbeResult{Ran: true, Attempts: 3}
	probes := map[ProbeKey]ProbeResult{{"awg1", "main:80"}: yes(50), {"awg2", "main:80"}: no} // awg3: the name did not resolve
	want := []ProbeKey{{"awg2", "1.1.1.1:443"}, {"awg3", "1.1.1.1:443"}, {"awg2", "second:80"}, {"awg3", "second:80"}}
	if got := BackupKeys([]TableUnit{u}, probes); !reflect.DeepEqual(got, want) {
		t.Fatalf("asked %v, want %v", got, want)
	}
	probes[ProbeKey{"awg2", "second:80"}] = no
	probes[ProbeKey{"awg2", "1.1.1.1:443"}] = yes(70)
	probes[ProbeKey{"awg3", "second:80"}], probes[ProbeKey{"awg3", "1.1.1.1:443"}] = no, no
	if m, ok := measure(u, "a", probes, 1); !ok || !m.Alive || m.Backup || m.ScoreMs != 50 {
		t.Errorf("a: %+v %v", m, ok)
	}
	if m, ok := measure(u, "b", probes, 1); !ok || !m.Alive || !m.Backup || m.MedianMs != 70 {
		t.Errorf("b: %+v %v", m, ok)
	}
	// Nothing of its own was measured and no backup answered: the monitor's word, as before.
	if m, ok := measure(u, "c", probes, 1); ok {
		t.Errorf("c: %+v, want nothing measured", m)
	}
	probes[ProbeKey{"awg3", "main:80"}] = no
	if m, ok := measure(u, "c", probes, 1); !ok || m.Alive {
		t.Errorf("c, with its own target silent: %+v %v", m, ok)
	}
	u.Backup = nil
	if len(BackupKeys([]TableUnit{u}, probes)) != 0 {
		t.Error("a unit without backups asked one")
	}
}
