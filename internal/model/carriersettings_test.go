package model

import (
	"strings"
	"testing"
)

// What of a carrier can be judged from the endpoint alone is refused at Save, with validateCarriers's
// own words; blank timers are the defaults.
func TestCarrierSettingsProblem(t *testing.T) {
	e := Endpoint{ID: "t", Engine: EngineAmneziaWG}
	for _, c := range []*Carrier{nil, {Paths: []string{"wan:wan"}}, {Probe: "10.0.0.1", Retry: 1800, Quarantine: 900},
		{Probe: "fd00::1", Retry: 60, Quarantine: 30}, {Retry: 86400}} {
		e.Carrier = c
		if err := CarrierSettingsProblem(e); err != nil {
			t.Errorf("%+v refused: %v", c, err)
		}
	}
	for want, c := range map[string]*Carrier{
		`carrier probe "abc" is not an IP address`:                    {Probe: "abc"},
		"carrier retry 10 out of range":                               {Retry: 10},
		"carrier retry 100000 out of range":                           {Retry: 100000},
		"carrier quarantine 10 out of range":                          {Quarantine: 10},
		"carrier retry (60 s) is shorter than the quarantine (900 s)": {Retry: 60},
	} {
		e.Carrier = c
		if err := CarrierSettingsProblem(e); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: %v, want %q", c, err, want)
		}
	}
}
