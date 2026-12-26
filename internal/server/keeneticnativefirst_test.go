package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"wayhop/internal/awg"
	"wayhop/internal/config"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

func nativefirst_caps(release string, component bool) platform.CapabilitySet {
	c := platform.Capabilities{Platform: string(platform.Keenetic), FirmwareRelease: release, Native: map[string]bool{}, Installable: map[string]string{}}
	if component {
		c.Native["wireguard"], c.Native["amneziawg"] = true, true
	} else {
		c.Installable["wireguard"], c.Installable["amneziawg"] = "wireguard", "wireguard"
	}
	return platform.Evaluate(c, platform.RuntimeFacts{NativeOperations: keeneticProductionNativeOperations()})
}

// KeeneticOS runs AmneziaWG itself: what is missing for that is named first, and the plugin only as the
// way out of a router with no such update.
func TestKeeneticNamesItsOwnAmneziaWGFirst(t *testing.T) {
	set := func(params map[string]any) model.Endpoint {
		e := executionAWGEndpoint("c")
		for k, v := range params {
			e.Params[k] = v
		}
		return e
	}
	gen1, gen2, gen3 := set(nil), set(map[string]any{"s3": 10, "s4": 11}), awg3Endpoint("c")
	chosen := set(nil)
	chosen.AWGUserspace = true
	for _, c := range []struct {
		name      string
		e         model.Endpoint
		release   string
		component bool
		// what the remedy without the plugin starts with, whether it names the plugin, and whether the
		// Components page has a row for the plugin
		want   string
		plugin bool
	}{
		{"AmneziaWG 1 before 4.2", gen1, "4.01.C.7.0-0", true, "Update KeeneticOS to 4.2 ", true},
		{"AmneziaWG 2 before 4.2", gen2, "4.01.C.7.0-0", true, "Update KeeneticOS to 5.1 ", true},
		{"AmneziaWG 2 on 5.0", gen2, "5.00.C.8.0-0", true, "Update KeeneticOS to 5.1 ", true},
		{"AmneziaWG 3 on 5.0", gen3, "5.00.C.8.0-0", true, "Update KeeneticOS to 5.2 ", true},
		{"AmneziaWG 3 on 5.1", gen3, "5.01.C.9.0-0", true, "Update KeeneticOS to 5.2 ", true},
		{"no component", gen1, "5.01.C.9.0-0", false, "Install the WireGuard component in KeeneticOS ", false},
		{"no component, AmneziaWG 3 on 5.2", gen3, "5.02.C.1.0-0", false, "Install the WireGuard component in KeeneticOS ", false},
		{"the engine chosen", chosen, "5.02.C.1.0-0", true, "Install AmneziaWG 3 (amneziawg-go) through the Updater, or set the connection's engine back to Automatic.", true},
		{"AmneziaWG 1 on 4.2", gen1, "4.02.C.1.0-0", true, "", false},
		{"AmneziaWG 2 on 5.1", gen2, "5.01.C.9.0-0", true, "", false},
	} {
		capset := nativefirst_caps(c.release, c.component)
		for _, installed := range []bool{false, true} {
			cfg := *config.Default()
			s := &Server{cfg: &cfg, platformOf: func() platform.Platform { return platform.Keenetic },
				binaryPresentOf: func(name string) bool { return installed && name == "amneziawg-go" }}
			s.applyState.loaded = true
			var got *PlanFinding
			for _, f := range s.endpointFindings(model.Profile{Endpoints: []model.Endpoint{c.e}}, capset) {
				if f.ID == "endpoint.engine.amneziawg_go" || f.ID == "endpoint.amneziawg.userspace" {
					got = &f
				}
			}
			switch {
			case c.want == "":
				if got != nil {
					t.Errorf("%s: %+v, want the router's own to run it", c.name, got)
				}
			case got == nil:
				t.Errorf("%s, plugin %v: nothing is said", c.name, installed)
			case !installed && (!strings.HasPrefix(got.Remedy, c.want) || strings.Contains(got.Remedy, "amneziawg-go") != c.plugin):
				t.Errorf("%s: remedy %q", c.name, got.Remedy)
			case installed && (got.ID != "endpoint.amneziawg.userspace" || strings.Contains(got.Remedy, "nstall amneziawg-go")):
				t.Errorf("%s, with the plugin: %+v", c.name, got)
			}
		}
		s := awgComponentServer(platform.Keenetic, capset, awg.Probe{Kernel: awg.Gen2, TUN: true}, false)
		s.binaryPresentOf = func(string) bool { return false }
		st := s.awgComponent(context.Background(), model.Profile{Endpoints: []model.Endpoint{c.e}})
		if st.Optional || st.Needed != c.plugin {
			t.Errorf("%s: the plugin's row: needed %v, optional %v", c.name, st.Needed, st.Optional)
		}
		if release, ok := strings.CutPrefix(c.want, "Update KeeneticOS to "); ok && st.Release != strings.TrimSpace(release) {
			t.Errorf("%s: the row names KeeneticOS %q", c.name, st.Release)
		}
	}
	// Still on the plugin after the update: said, and the next Apply moves it.
	s := awgComponentServer(platform.Keenetic, nativefirst_caps("5.02.C.1.0-0", true), awg.Probe{Kernel: awg.Gen2, TUN: true}, false)
	s.awgUserspaceRunningOf = func() []string { return []string{"c"} }
	if st := s.awgComponent(context.Background(), model.Profile{Endpoints: []model.Endpoint{gen1}}); !strings.Contains(st.Switching, "the next Apply moves them") || strings.Contains(st.Switching, "OpenWrt") {
		t.Errorf("switching: %q", st.Switching)
	}
}

// After the KeeneticOS update the review asked for nothing was edited, so nothing was pending: the start
// that follows offers the Apply that moves the connection, and only while there is one to move.
func TestKeeneticUpdateOffersTheApply(t *testing.T) {
	for _, c := range []struct {
		name    string
		release string
		probe   string // an error of the capability probe
		path    nativeplan.Path
		want    bool
	}{
		{"updated", "5.02.C.1.0-0", "", nativeplan.PathEnginePlugin, true},
		{"still too old", "5.00.C.8.0-0", "", nativeplan.PathEnginePlugin, false},
		{"the router did not answer", "5.02.C.1.0-0", "ndm did not answer", nativeplan.PathEnginePlugin, false},
		{"already the router's own", "5.02.C.1.0-0", "", nativeplan.PathNativeCreate, false},
	} {
		s := engine_server(t, nil)
		s.platformOf = func() platform.Platform { return platform.Keenetic }
		s.caps.set = nativefirst_caps(c.release, true)
		if c.probe != "" {
			s.caps.set = platform.Evaluate(platform.Capabilities{Platform: string(platform.Keenetic), Native: map[string]bool{"amneziawg": true}, Installable: map[string]string{}},
				platform.RuntimeFacts{NativeOperations: keeneticProductionNativeOperations(), ProbeError: c.probe})
		}
		s.caps.set.ProbedAt = time.Now()
		s.engineUpd.compute = func(context.Context, *appliedRevision) ([]string, error) {
			return []string{enginePlanePlugins, enginePlaneNative}, nil
		}
		e := executionAWGEndpoint("c")
		e.Params["s3"], e.Params["s4"] = 10, 11
		set := func(path nativeplan.Path) {
			s.applyState.mu.Lock()
			defer s.applyState.mu.Unlock()
			rec := *s.stateLocked().Committed
			rec.Build = "new"
			rec.Desired = &appliedDesired{Config: rec.Desired.Config, Profile: model.Profile{Endpoints: []model.Endpoint{e}}}
			rec.Materialization.Native = &executionNativeMaterializationV1{Delta: executionNativeDeltaV1{Reconcile: nativeplan.Reconciliation{
				Platform: platform.Keenetic, Target: &nativeplan.Plan{Platform: platform.Keenetic,
					Decisions: []nativeplan.EndpointDecision{{EndpointID: "c", Protocol: model.ProtoAmneziaWG, Path: path}}}}}}
			s.stateLocked().Committed = &rec
		}
		set(c.path)
		if s.engineCheck(context.Background()) {
			t.Fatalf("%s: asked for a retry", c.name)
		}
		v := s.engineUpdate()
		if (v != nil) != c.want {
			t.Fatalf("%s: %+v", c.name, v)
		}
		if v == nil {
			continue
		}
		if row := engineChange(v); row.ObjectName != "KeeneticOS" || row.Impact != keeneticTakeoverImpact || row.Restarts != "tunnel" {
			t.Errorf("%s: %+v", c.name, row)
		}
		set(nativeplan.PathNativeCreate) // the Apply
		if v := s.engineUpdate(); v != nil {
			t.Errorf("%s: still offered after the Apply: %+v", c.name, v)
		}
	}
}
