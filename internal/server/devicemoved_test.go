package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"wayhop/internal/model"
)

func movedProfile() model.Profile {
	return model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "px", Name: "px", Enabled: true, Engine: model.EngineSingBox, Protocol: model.ProtoVLESS, Server: "203.0.113.9", Port: 443},
			{ID: "awg", Name: "awg", Enabled: true, Engine: model.EngineExternal, Params: map[string]any{"interface": "awg0"}},
		},
		DeviceGroups: []model.DeviceGroup{
			{ID: "tv", Name: "TV", Members: []model.DeviceMember{{MAC: "02:00:00:00:00:01", IP: "10.77.0.10"}}},
			{ID: "all", Name: "All", Members: []model.DeviceMember{{IP: "10.77.0.0/24"}, {MAC: "02:00:00:00:00:01", IP: "10.77.0.10"}}},
		},
		RoutingLists: []model.RoutingList{
			{ID: "proxy", Name: "proxy", Enabled: true, Outbound: "px", Manual: []string{"198.51.100.0/24"}, ScopeMode: "only", ScopeGroups: []string{"tv"}},
			{ID: "tunnel", Name: "tunnel", Enabled: true, Outbound: "awg", Manual: []string{"192.0.2.0/24"}, ScopeMode: "only", ScopeGroups: []string{"tv"}},
			{ID: "names", Name: "names", Enabled: true, Outbound: "awg", Manual: []string{"example.com"}, ScopeMode: "except", ScopeGroups: []string{"tv"}},
			{ID: "off", Name: "off", Outbound: "px", Manual: []string{"198.51.100.0/24"}, ScopeMode: "only", ScopeGroups: []string{"tv"}},
			{ID: "everyone", Name: "everyone", Enabled: true, Outbound: "px", Manual: []string{"198.51.100.0/24"}},
			{ID: "network", Name: "network", Enabled: true, Outbound: "px", Manual: []string{"198.51.100.0/24"}, ScopeMode: "only", ScopeGroups: []string{"all"}},
		},
	}
}

func TestMovedDevicesAreTheOnesTheCoreNoLongerFinds(t *testing.T) {
	prof := movedProfile()
	now := deviceInfo{IP: "10.77.0.55", MAC: "02:00:00:00:00:01", Hostname: "living-room"}
	for _, tc := range []struct {
		name, mode, lists string
		seen              []deviceInfo
	}{
		{"hybrid: the core's lists, and the names of a tunnel's list", "hybrid", "proxy,names", []deviceInfo{now}},
		{"fast: the kernel knows names too", "fast", "proxy", []deviceInfo{now}},
		{"tun: the core carries everything", "tun", "proxy,tunnel,names", []deviceInfo{now}},
		{"the address it is stored with", "hybrid", "", []deviceInfo{{IP: "10.77.0.10", MAC: "02:00:00:00:00:01"}}},
		{"both addresses for a while", "hybrid", "", []deviceInfo{now, {IP: "10.77.0.10", MAC: "02:00:00:00:00:01"}}},
		{"the device is off", "hybrid", "", []deviceInfo{{IP: "10.77.0.10", MAC: "00:00:5e:00:53:40"}}},
		{"nothing could be read", "hybrid", "", nil},
	} {
		got := movedDevices(&prof, tc.mode, tc.seen)
		lists := ""
		if len(got) > 0 {
			lists = strings.Join(got[0].lists, ",")
			if len(got) != 1 || got[0].name != "living-room" || got[0].old != "10.77.0.10" || got[0].now != "10.77.0.55" {
				t.Errorf("%s: %+v", tc.name, got)
			}
		}
		if lists != tc.lists {
			t.Errorf("%s: lists %q, want %q", tc.name, lists, tc.lists)
		}
	}
	f := movedDeviceFindings(movedDevices(&prof, "hybrid", []deviceInfo{now}))
	if len(f) != 1 || f[0].Item != "living-room: 10.77.0.10 → 10.77.0.55" {
		t.Fatalf("Review: %+v", f)
	}
}

func TestRoutingStatusNamesADeviceThatMoved(t *testing.T) {
	old := systemLANPairs
	systemLANPairs = func() []deviceInfo { return []deviceInfo{{IP: "10.77.0.55", MAC: "02:00:00:00:00:01"}} }
	t.Cleanup(func() { systemLANPairs = old })
	s, _ := sharehandlers_server(t)
	prof := movedProfile()
	if err := s.store.Replace(prof); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.handleRoutingStatus(rec, httptest.NewRequest("GET", "/api/routing/status", nil))
	var got []struct{ ID, Note string }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	said := false
	for _, l := range got {
		if want := "TV now has the address 10.77.0.55, and this list knows it at 10.77.0.10"; l.ID == "proxy" {
			said = l.Note == want
		} else if (l.ID == "everyone" || l.ID == "network") && l.Note != "" {
			t.Errorf("%s: %q", l.ID, l.Note)
		}
	}
	if !said {
		t.Fatalf("the list says nothing of the device: %s", rec.Body)
	}
}
