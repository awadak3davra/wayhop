package server

import (
	"wayhop/internal/awg"
	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
	"wayhop/internal/plugin"
)

// awgpluginsave.go is the save check's half of WayHop's AmneziaWG engine. Where the router's
// own AmneziaWG cannot create a connection - KeeneticOS before 4.2 has no `wireguard asc` -
// the planner runs it on the engine plugin, and a save asking only for the native operations refused
// a connection the next Apply would have run. Each answer here is one the rest of the daemon acts on:
// the lane is nativeplan's (what Compile decides), and the engine's path is plugin.AWGDecision (what the
// plugin runs).

// enginePluginLane is nativeplan.UserspaceLane for e on this router: whether Compile runs it on WayHop's
// AmneziaWG engine, and why, asked with the kernel module generation the Apply compiles with (as the
// review asks it). Only a connection of WayHop's own AmneziaWG can be in the lane, so no other asks the
// host for that generation. The demo never takes the native plan, so nothing there is in the lane.
func (s *Server) enginePluginLane(e model.Endpoint, set platform.CapabilitySet) (nativeplan.UserspaceEndpoint, bool) {
	if s.config().Demo || e.Engine != model.EngineAmneziaWG {
		return nativeplan.UserspaceEndpoint{}, false
	}
	if s.detectedPlatform() == platform.OpenWrt && !s.routerMakesTunnels() {
		return nativeplan.UserspaceEndpoint{Reason: "on OpenWrt WayHop runs AmneziaWG connections itself"}, true
	}
	return nativeplan.UserspaceLane(e, s.detectedPlatform(), set, s.awgKernelGeneration())
}

// awgPluginCannotRun says why WayHop's AmneziaWG engine could not run e on this router, or "" when it
// can: the path the plugin would take (plugin.AWGDecision - amneziawg-go needs /dev/net/tun, and
// KeeneticOS's module is the firmware's). amneziawg-go not yet installed is no refusal: the Apply review
// asks for it (endpoint.engine.amneziawg_go), and the Components page installs it.
func (s *Server) awgPluginCannotRun(e model.Endpoint) string {
	firmwareOwned := s.detectedPlatform() == platform.Keenetic && !s.config().Demo
	if decision := plugin.AWGDecision(s.awgHostProbe(), firmwareOwned, e); decision.Path == awg.PathUnavailable {
		return decision.Reason
	}
	return ""
}

// enginePluginOffer is the save check's answer for a new connection of one protocol that the router's
// own cannot create but the planner hands to WayHop's AmneziaWG engine - what the connection form says
// under its protocol selector.
type enginePluginOffer struct {
	// Carried: a save of it switched on is accepted, and the engine runs it.
	Carried bool `json:"carried"`
	// Core: sing-box runs it (a WireGuard connection on OpenWrt), not the AmneziaWG engine. Not Carried
	// then says sing-box is not there to run it.
	Core bool `json:"core,omitempty"`
	// Reason is why the router's own does not run it, and Remedy what would let it (the lane's words).
	Reason string `json:"reason"`
	Remedy string `json:"remedy,omitempty"`
	// Component and Release: on KeeneticOS, what puts it on the router's own (nativeplan.UserspaceEndpoint).
	Component bool   `json:"component,omitempty"`
	Release   string `json:"release,omitempty"`
	// Installed: amneziawg-go is on the router now. Carried without it, the Components page installs it.
	Installed bool `json:"installed"`
	// Blocked is why the engine cannot run it here either, when Carried is false.
	Blocked string `json:"blocked,omitempty"`
	// Router: on OpenWrt, the router could run it itself and Settings does not say so (tunnelzone.go).
	Router bool `json:"router,omitempty"`
}

// enginePluginOffers answers, against set, for a new AmneziaWG connection with the engine on
// Automatic - what the form creates and a pasted config is. Empty where the router's own takes it or
// the planner keeps no lane (the demo). /api/native/capabilities asks on every request, and an
// AmneziaWG answer probes the kernel module (which may load it), so on OpenWrt it is asked for only where
// no AmneziaWG packages are: with them the form offers the connection anyway, and the review names what
// runs it.
func (s *Server) enginePluginOffers(set platform.CapabilitySet) map[string]enginePluginOffer {
	if s.config().Demo {
		return nil
	}
	if s.detectedPlatform() != platform.OpenWrt {
		return s.amneziaWGOffer(set)
	}
	creatable := func(p model.Protocol) bool { return routerCouldRun(set, p) }
	var offers map[string]enginePluginOffer
	if !s.routerMakesTunnels() && !creatable(model.ProtoAmneziaWG) {
		offers = s.amneziaWGOffer(set)
	}
	if s.coreCarriesWireGuard(set) && !(s.routerMakesTunnels() && creatable(model.ProtoWireGuard)) {
		if offers == nil {
			offers = map[string]enginePluginOffer{}
		}
		offers[string(model.ProtoWireGuard)] = enginePluginOffer{Carried: true, Core: true, Installed: true}
	} else if !s.routerMakesTunnels() {
		if offers == nil {
			offers = map[string]enginePluginOffer{}
		}
		offers[string(model.ProtoWireGuard)] = enginePluginOffer{Core: true, Router: s.letRouterRun(set) != ""}
	}
	return offers
}

func (s *Server) amneziaWGOffer(set platform.CapabilitySet) map[string]enginePluginOffer {
	if p := s.detectedPlatform(); p != platform.Keenetic && p != platform.OpenWrt {
		return nil
	}
	e := model.Endpoint{ID: "new-amneziawg", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Enabled: true}
	lane, onPlugin := s.enginePluginLane(e, set)
	if !onPlugin {
		return nil
	}
	requirements, err := endpointCapabilityRequirements(e)
	if err != nil {
		return nil
	}
	code, _ := s.gateCapabilities(e, requirements, set)
	offer := enginePluginOffer{Carried: code == 0, Reason: lane.Reason, Remedy: lane.Remedy,
		Component: lane.Component, Release: lane.Release, Installed: s.awgUserspaceInstalled()}
	if !offer.Carried {
		offer.Blocked = s.awgPluginCannotRun(e)
	}
	return map[string]enginePluginOffer{string(model.ProtoAmneziaWG): offer}
}
