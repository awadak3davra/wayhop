package server

import (
	"fmt"

	"wayhop/internal/model"
	"wayhop/internal/nativeplan"
	"wayhop/internal/pbr"
	"wayhop/internal/platform"
)

// nativeKernelDevices maps each endpoint a KeeneticOS native plan has NDM create to the kernel device
// that carries it. NDM names the interface WireguardN and the kernel calls it nwgN; the wr_* name pbr
// derives from the endpoint id is a device only WayHop's own AmneziaWG engine creates. Everything
// that names the tunnel to the kernel needs the device: the kernel policy plane routes by it (`ip
// route add default dev <device> table N`; seeded with the derived name its table stays empty and
// the marked list falls through to the main table), the health monitor pings through it and reads
// its counters, and the compatibility core binds its outbound to it.
//
// Only NDM-created endpoints are listed. An adopted endpoint already carries its captured kernel link
// in params["interface"], and an engine-plugin endpoint runs on exactly the wr_* device pbr derives, so
// for both pbr's own answer is the device.
//
// OpenWrt's native interfaces carry the wr_* name pbr derives for an AmneziaWG connection. For a plain
// WireGuard one (engine sing-box) pbr derives none and took it for a proxy: its lists got no zone, while
// the core's config, made from the profile bound to that interface, left them to the kernel. Neither
// carried them, and their traffic left by the provider.
//
// Read from the native plan, never from the router: Apply compiles that plan from the captured facts
// it authenticates, so the device cannot drift from what was reviewed, and boot replays the same one.
func nativeKernelDevices(plan *nativeplan.Plan) (map[string]string, error) {
	if plan == nil || (plan.Platform != platform.Keenetic && plan.Platform != platform.OpenWrt) {
		return nil, nil
	}
	var devices map[string]string
	for _, decision := range plan.Decisions {
		switch decision.Path {
		case nativeplan.PathNativeCreate, nativeplan.PathNativeManage, nativeplan.PathNativeUpdate:
		default:
			continue
		}
		device := decision.Interface
		if plan.Platform == platform.Keenetic {
			device = keeneticKernelName(decision.Interface)
		}
		if device == "" {
			return nil, fmt.Errorf("endpoint %q: native interface %q has no kernel device name", decision.EndpointID, decision.Interface)
		}
		if devices == nil {
			devices = make(map[string]string)
		}
		devices[decision.EndpointID] = device
	}
	return devices, nil
}

// appliedKernelDevices is nativeKernelDevices for the native plan the router runs now: the open Test
// window's, else the committed one. nil when no native plan is applied, which leaves
// every device as pbr derives it. A recorded plan that cannot name a device names none: Apply refuses
// to materialize such a plan, so only a damaged record can hold one.
func (s *Server) appliedKernelDevices() map[string]string {
	base := s.runningBaseline()
	if base == nil {
		return nil
	}
	devices, err := nativeKernelDevices(base.Materialization.nativeTarget())
	if err != nil {
		return nil
	}
	return devices
}

// runningBaseline is the record of the plane the router runs: supervisedBaseline (after a rollback that
// failed past its kernel step that is the committed plan, while the record's Live still names the tested
// one), else appliedBaseline when the supervised plane is unknown. Readers that bind, elect or flush by
// what the router runs use it; Review and the changeset describe the applied record and keep theirs.
func (s *Server) runningBaseline() *appliedRevision {
	if base := s.supervisedBaseline(); base != nil {
		return base
	}
	return s.appliedBaseline()
}

// kernelDeviceOf is the device a single endpoint's traffic leaves through on this router now: the
// same answer kernelIfaceByEndpoint gives for it.
func (s *Server) kernelDeviceOf(e *model.Endpoint) string {
	return pbr.KernelDevice(e, s.appliedKernelDevices())
}
