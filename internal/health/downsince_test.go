package health

import "testing"

// TestToViewDownSince: a down endpoint carries when it went down, so the panel can say "not working
// since 14:38" instead of the uptime of an exit that does not work (UI review cycle 3, C3-01); an
// alive one carries an uptime and no down time.
func TestToViewDownSince(t *testing.T) {
	down := toView("a", &stat{state: Down, lastChange: 1000}, 61000)
	if down.DownSinceMs != 1000 || down.UptimeS != 0 {
		t.Fatalf("down view: since %d uptime %d", down.DownSinceMs, down.UptimeS)
	}
	up := toView("b", &stat{state: Alive, lastChange: 1000}, 61000)
	if up.DownSinceMs != 0 || up.UptimeS != 60 {
		t.Fatalf("alive view: since %d uptime %d", up.DownSinceMs, up.UptimeS)
	}
}
