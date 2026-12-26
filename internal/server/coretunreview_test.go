package server

import (
	"strings"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// What Review says on KeeneticOS, where nothing lies under the kernel plane.
func TestKeeneticReviewOfWhatIsNotRouted(t *testing.T) {
	p := model.Profile{
		Endpoints: []model.Endpoint{keeneticVLESS("nl"), opusD22WireGuardEndpoint("wg")},
		Groups:    []model.Group{{ID: "mix", Name: "mix", Type: model.GroupFallback, Members: []string{"wg", "nl"}}},
		RoutingLists: []model.RoutingList{
			{ID: "px", Name: "Proxy", Enabled: true, Outbound: "nl", Manual: []string{"198.51.100.0/24"}},
			{ID: "mx", Name: "Mixed", Enabled: true, Outbound: "mix", Manual: []string{"203.0.113.0/24"}},
			{ID: "srs", Name: "Remote", Enabled: true, Outbound: "nl", Source: "https://lists.example/a.srs"}},
		Rules: []model.Rule{{ID: "names", GeoSite: []string{"example"}, Outbound: "nl"}, {ID: "rest", Default: true, Outbound: "nl"}},
	}
	for mode, dropped := range map[string]string{"hybrid": platform.BlocksNothing, "fast": platform.BlocksFeature} {
		plan, warns, err := pbr.Compile(&p, pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true, Devices: map[string]string{"wg": "nwg3"}})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range keeneticPlaneFindings(mode, &p, plan, warns, map[string]string{"wg": "nwg3"}) {
			got[f.ID+" "+f.Item] = f.Blocks
			if _, title, detail, remedy := findingTemplate(f); title == "" || remedy == "" || strings.Contains(detail, "still carries") {
				t.Errorf("%s: %q %q %q", f.ID, title, detail, remedy)
			}
		}
		want := map[string]string{
			findingKeeneticUncarried + " Remote": dropped, findingKeeneticUncarried + " names": dropped,
			findingKeeneticMixed + " Mixed": platform.BlocksNothing, findingKeeneticDefault + " rest": platform.BlocksNothing}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %q, want %q", mode, k, got[k], v)
			}
			delete(got, k)
		}
		if len(got) != 0 {
			t.Errorf("%s: also %v", mode, got)
		}
	}
}

// A ninth proxy exit has no TUN: said, and under a kill switch blocked by the plane.
func TestKeeneticReviewOfTooManyProxies(t *testing.T) {
	p := model.Profile{}
	for i := 0; i <= pbr.MaxCoreTuns; i++ {
		id := "p" + itoa(i)
		p.Endpoints = append(p.Endpoints, keeneticVLESS(id))
		p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "l" + itoa(i), Name: "L" + itoa(i), Enabled: true, Outbound: id, Manual: []string{"198.51.100." + itoa(i)}})
	}
	plan, warns, err := pbr.Compile(&p, pbr.Options{CollectDomainZones: true, ListEgresses: true, CoreTuns: true})
	if err != nil {
		t.Fatal(err)
	}
	fs := keeneticPlaneFindings("hybrid", &p, plan, warns, nil)
	if len(fs) != 1 || fs[0].ID != findingKeeneticProxyLimit || fs[0].Item != "L8" {
		t.Errorf("findings %+v", fs)
	}
}

// Hybrid mode has no fallback there: the note that the proxy core still carries the traffic was false.
func TestKeeneticHybridPromisesNoFallback(t *testing.T) {
	s := dnsSeed(t)
	s.platformOf = func() platform.Platform { return platform.Keenetic }
	prof := kernelPlaneProfile()
	got := s.kernelPlaneFindings(modeCfg("hybrid"), &prof, nil)
	if len(got) == 0 {
		t.Fatal("nothing is said of the rules the plane leaves out")
	}
	for _, f := range got {
		if !strings.HasPrefix(f.ID, "kernel_plane.keenetic_") {
			t.Errorf("%+v", f)
		}
	}
}
