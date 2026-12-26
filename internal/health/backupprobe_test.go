package health

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/clash"
	"wayhop/internal/model"
)

// One operator's page being down is one failed probe, not a dead exit; an address the operator chose
// is asked alone. Never more than one question per probe.
func TestTheDefaultAddressHasABackup(t *testing.T) {
	var asked []string
	mainUp, dead := false, false
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		asked = append(asked, u)
		if !dead && (strings.Contains(u, "gstatic") || mainUp && u == model.DefaultHealthURL) {
			_, _ = w.Write([]byte(`{"delay":42}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"message":"An error occurred in the delay test"}`))
	}))
	defer core.Close()
	c, err := clash.New(strings.TrimPrefix(core.URL, "http://"), "")
	if err != nil {
		t.Fatal(err)
	}
	old := pingViaIface
	t.Cleanup(func() { pingViaIface = old })
	pingViaIface = func(_ context.Context, _, host string, _ int) (bool, int, bool) {
		asked = append(asked, host)
		return !dead && (host == backupIfaceProbeHost || mainUp && host == defaultIfaceProbeHost), 7, true
	}
	for what, tg := range map[string]target{
		"core, no address": {id: "a"}, "core, the default": {id: "b", testURL: model.DefaultHealthURL}, "link": {id: "c", iface: "awg1"},
	} {
		m := NewMonitor(c, health_newStore(t, model.Profile{}), nil, false)
		asked, mainUp = nil, false
		// The first failure alone counts: with "failed checks before switching" at 1, one more every
		// backupStay probes would move a group off a working exit again and again.
		downs, unknown := 0, 0
		for range 3 * (backupStay + 1) {
			switch st, _ := m.probeTarget(context.Background(), tg); st {
			case Down:
				downs++
			case Unknown:
				unknown++
			}
		}
		if downs != 1 || unknown != 2 || len(asked) != 3*(backupStay+1) {
			t.Errorf("%s: %d failures, %d unknown over %d questions", what, downs, unknown, len(asked))
		}
		mainUp = true
		for range backupStay {
			_, _ = m.probeTarget(context.Background(), tg)
		}
		if st, _ := m.probeTarget(context.Background(), tg); st != Alive || len(m.onBackup) != 0 {
			t.Errorf("%s: the default address is back, %v, %v", what, st, m.onBackup)
		}
		// The exit dies while the backup answers for it: down after flapThreshold probes, not later.
		mainUp = false
		for range 5 {
			_, _ = m.probeTarget(context.Background(), tg)
		}
		dead = true
		for i := range flapThreshold {
			if st, _ := m.probeTarget(context.Background(), tg); st != Down {
				t.Errorf("%s: probe %d of a dead exit is %v", what, i, st)
			}
		}
		dead = false
	}
	mainUp = false
	m := NewMonitor(c, health_newStore(t, model.Profile{}), nil, false)
	for _, tg := range []target{{id: "own", testURL: "http://my.example/ok"}, {id: "gw", testURL: "10.8.0.1", iface: "awg1"}} {
		for range 4 {
			if st, _ := m.probeTarget(context.Background(), tg); st != Down {
				t.Errorf("%s: %v, want down: its own address is asked alone", tg.id, st)
			}
		}
	}
}
