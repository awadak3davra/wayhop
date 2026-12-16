package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/underlay"
)

// underlay_openwrt.go is Multi-WAN (PLAN 4.1): a WireGuard / AmneziaWG tunnel whose carrier lists
// provider channels ("wan:wan", "wan:wwan") instead of other tunnels. The machine in internal/underlay
// decides as it does for carried tunnels; this file is its OpenWrt hands. Moving the tunnel onto a
// channel is one host route to its server through that channel's gateway; the direct path is the
// router's own default route, reached by removing it. The route lives in the kernel only: nothing is
// written to flash, and after a restart the controller sets it again.

const (
	// wanRouteProto marks the host routes this file installs, so Current reads back only ours and a
	// route someone else set to the same server is never taken for one.
	wanRouteProto  = "77"
	wanRouteMetric = "1"
	wanCmdWait     = 5 * time.Second
)

// wanUplink is one provider channel as netifd reports it.
type wanUplink struct {
	ID      string `json:"id"`   // "wan:" + Name
	Name    string `json:"name"` // the logical interface: wan, wwan, lte
	Device  string `json:"device"`
	Proto   string `json:"proto"`
	Up      bool   `json:"up"`
	Gateway string `json:"gateway,omitempty"`
	Metric  int    `json:"metric"`
}

// tunnelProtos are netifd protocols that are tunnels, never a provider channel.
var tunnelProtos = map[string]bool{
	"wireguard": true, "amneziawg": true, "openvpn": true, "gre": true, "gretap": true, "ipip": true,
	"vti": true, "6in4": true, "6to4": true, "6rd": true, "xfrm": true, "vxlan": true, "relay": true,
}

// parseWANUplinks reads `ubus call network.interface dump`: every interface with an IPv4 default
// route through a gateway, that is not a tunnel and not one of WayHop's devices.
func parseWANUplinks(raw []byte) ([]wanUplink, error) {
	var dump struct {
		Interface []struct {
			Interface string `json:"interface"`
			Up        bool   `json:"up"`
			Proto     string `json:"proto"`
			L3Device  string `json:"l3_device"`
			Device    string `json:"device"`
			Route     []struct {
				Target  string `json:"target"`
				Mask    int    `json:"mask"`
				Nexthop string `json:"nexthop"`
				Metric  int    `json:"metric"`
			} `json:"route"`
		} `json:"interface"`
	}
	if err := json.Unmarshal(raw, &dump); err != nil {
		return nil, err
	}
	var out []wanUplink
	for _, i := range dump.Interface {
		dev := i.L3Device
		if dev == "" {
			dev = i.Device
		}
		if tunnelProtos[i.Proto] || i.Interface == "loopback" || strings.HasPrefix(dev, "wr_") || strings.HasPrefix(i.Interface, "wr_") {
			continue
		}
		for _, r := range i.Route {
			gw, err := netip.ParseAddr(r.Nexthop)
			if r.Target != "0.0.0.0" || r.Mask != 0 || err != nil || !gw.Is4() || gw.IsUnspecified() {
				continue
			}
			if !wanNameOK(i.Interface) || !validWANInterfaceName(dev) {
				break
			}
			out = append(out, wanUplink{ID: model.WANPathPrefix + i.Interface, Name: i.Interface, Device: dev,
				Proto: i.Proto, Up: i.Up, Gateway: gw.String(), Metric: r.Metric})
			break
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Metric < out[b].Metric })
	return out, nil
}

func wanNameOK(s string) bool {
	return len(s) > 0 && len(s) <= 32 && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-") == ""
}

// wanCommand runs a router command for this file; a test seam.
type wanCommand func(ctx context.Context, name string, args ...string) (string, error)

func runWANCommand(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wanCmdWait)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), err
}

// mwan3Active: mwan3 marks the router's own packets and routes them by its tables, past any host
// route in main. Two managers of one thing is worse than one, so WayHop leaves the channels to it.
func mwan3Active() bool {
	if _, err := os.Stat("/etc/config/mwan3"); err != nil {
		return false
	}
	out, _ := runWANCommand(context.Background(), "ip", "rule", "show")
	return strings.Contains(out, "mwan3") || strings.Contains(out, "lookup 1001") || strings.Contains(out, "lookup 1002")
}

func (s *Server) wanUplinks(ctx context.Context) ([]wanUplink, error) {
	run := s.wanRun
	if run == nil {
		run = runWANCommand
	}
	out, err := run(ctx, "ubus", "call", "network.interface", "dump")
	if err != nil {
		return nil, fmt.Errorf("netifd did not answer: %v", err)
	}
	return parseWANUplinks([]byte(out))
}

// handleWAN: GET /api/wan, the provider channels a tunnel can be pinned to.
func (s *Server) handleWAN(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{"supported": false, "uplinks": []wanUplink{}}
	switch {
	case s.config().Demo:
		resp["supported"] = true
		resp["uplinks"] = []wanUplink{
			{ID: "wan:wan", Name: "wan", Device: "eth1", Proto: "dhcp", Up: true, Gateway: "192.0.2.1"},
			{ID: "wan:wwan", Name: "wwan", Device: "wwan0", Proto: "qmi", Up: true, Gateway: "198.51.100.1", Metric: 10},
		}
	case !s.wanLive():
		resp["reason"] = "provider channels are chosen by WayHop on OpenWrt only"
	case mwan3Active():
		resp["reason"] = "mwan3 manages the provider channels on this router; WayHop leaves them to it"
	default:
		ups, err := s.wanUplinks(r.Context())
		if err != nil {
			resp["reason"] = err.Error()
			break
		}
		resp["supported"] = true
		resp["uplinks"] = ups
	}
	writeJSON(w, http.StatusOK, resp)
}

// openwrtWAN is the machine's Env and Actuator for one tunnel on OpenWrt.
type openwrtWAN struct {
	s      *Server
	tunnel string
	run    wanCommand
	ups    func(ctx context.Context) ([]wanUplink, error)
}

func (o *openwrtWAN) endpoint() (model.Endpoint, bool) {
	if o.s.store == nil {
		return model.Endpoint{}, false
	}
	p := o.s.store.Profile()
	e := p.EndpointByID(o.tunnel)
	if e == nil {
		return model.Endpoint{}, false
	}
	return *e, true
}

// server is the tunnel's IPv4 server address; Validate refuses a carried tunnel without one.
func (o *openwrtWAN) server() (string, error) {
	e, ok := o.endpoint()
	if !ok {
		return "", errors.New("the tunnel is gone")
	}
	a, err := netip.ParseAddr(strings.Trim(e.CarrierServer(), "[]"))
	if err != nil || !a.Is4() {
		return "", errors.New("the tunnel has no IPv4 server address")
	}
	return a.String(), nil
}

func (o *openwrtWAN) uplink(ctx context.Context, id string) (wanUplink, error) {
	ups, err := o.ups(ctx)
	if err != nil {
		return wanUplink{}, err
	}
	for _, u := range ups {
		if u.ID == id {
			return u, nil
		}
	}
	return wanUplink{}, fmt.Errorf("channel %s has no default route now", strings.TrimPrefix(id, model.WANPathPrefix))
}

func (o *openwrtWAN) ProbeTunnel(ctx context.Context) underlay.Probe {
	e, ok := o.endpoint()
	if !ok {
		return underlay.Probe{Ran: true, Reason: "the tunnel is gone"}
	}
	target := ""
	if e.Carrier != nil && e.Carrier.Probe != "" {
		target = e.Carrier.Probe
	} else {
		target = keenetic.ProbeAddress(firstLocalAddress(&e))
	}
	dev := o.s.kernelDeviceOf(&e)
	if target == "" || dev == "" {
		return underlay.Probe{Ran: false, Reason: "no address inside the tunnel to ping; set the probe address"}
	}
	return o.ping(ctx, dev, target)
}

func (o *openwrtWAN) ping(ctx context.Context, dev, target string) underlay.Probe {
	start := time.Now()
	out, err := o.run(ctx, "ping", "-c", "2", "-W", "2", "-I", dev, target)
	if err != nil {
		if strings.Contains(out, "not found") || errors.Is(err, exec.ErrNotFound) {
			return underlay.Probe{Ran: false, Reason: "ping not found"}
		}
		return underlay.Probe{Ran: true, Reason: "no reply through " + dev}
	}
	return underlay.Probe{OK: true, Ran: true, RTTms: int(time.Since(start).Milliseconds() / 2)}
}

// ProbePath: the channel is up and has an IPv4 gateway. Whether the tunnel passes through it is
// proven after the switch, by ProbeTunnel, which is the machine's job.
func (o *openwrtWAN) ProbePath(ctx context.Context, id string) underlay.Probe {
	u, err := o.uplink(ctx, id)
	if err != nil {
		return underlay.Probe{Ran: true, Reason: err.Error()}
	}
	if !u.Up {
		return underlay.Probe{Ran: true, Reason: "channel " + u.Name + " is down"}
	}
	return underlay.Probe{OK: true, Ran: true}
}

func (o *openwrtWAN) Carry(ctx context.Context, id string) error {
	srv, err := o.server()
	if err != nil {
		return err
	}
	u, err := o.uplink(ctx, id)
	if err != nil {
		return err
	}
	if out, err := o.run(ctx, "ip", "route", "replace", srv+"/32", "via", u.Gateway, "dev", u.Device,
		"proto", wanRouteProto, "metric", wanRouteMetric); err != nil {
		return fmt.Errorf("ip route replace: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

func (o *openwrtWAN) Direct(ctx context.Context) error {
	srv, err := o.server()
	if err != nil {
		return err
	}
	out, err := o.run(ctx, "ip", "route", "del", srv+"/32", "proto", wanRouteProto, "metric", wanRouteMetric)
	if err != nil && !strings.Contains(out, "No such process") {
		return fmt.Errorf("ip route del: %v: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// sweepWANRoutes removes the host routes Carry installed (proto 77) to servers keep does not name: a
// tunnel whose path went back to direct, one deleted or moved to another server, and every one when
// mwan3 takes the channels over or WayHop stops. A stopping controller cannot do it itself: by then the
// tunnel, and with it the server's address, may be gone from the profile.
func (s *Server) sweepWANRoutes(ctx context.Context, keep map[string]bool) {
	run := s.wanRun
	if run == nil {
		run = runWANCommand
	}
	out, err := run(ctx, "ip", "-4", "route", "show", "proto", wanRouteProto)
	if err != nil {
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		a, err := netip.ParseAddr(strings.TrimSuffix(f[0], "/32"))
		if err != nil || !a.Is4() || keep[a.String()] {
			continue
		}
		if o, err := run(ctx, "ip", "route", "del", a.String()+"/32", "proto", wanRouteProto); err != nil && !strings.Contains(o, "No such process") {
			log.Printf("multi-wan: the route to %s could not be removed: %v", a, err)
		}
	}
}

// wanKeep is the server addresses of the tunnels a WAN controller runs for.
func wanKeep(p *model.Profile, want map[string]underlay.Config) map[string]bool {
	keep := map[string]bool{}
	for id := range want {
		e := p.EndpointByID(id)
		if e == nil || e.Carrier == nil || !e.Carrier.IsWANCarrier() {
			continue
		}
		if a, err := netip.ParseAddr(strings.Trim(e.CarrierServer(), "[]")); err == nil && a.Is4() {
			keep[a.String()] = true
		}
	}
	return keep
}

// HoldWAN and ReleaseWAN: nothing to hold. A WireGuard server follows its client to the new source
// address by itself, so there is no reply on the old channel to drop.
func (o *openwrtWAN) HoldWAN(context.Context, string) error { return nil }
func (o *openwrtWAN) ReleaseWAN(context.Context) error      { return nil }

func (o *openwrtWAN) Align(ctx context.Context, carrier string) error {
	if cur, ok := o.Current(ctx); ok && cur == carrier {
		return nil
	}
	if carrier == underlay.Direct {
		return o.Direct(ctx)
	}
	if model.IsWANPath(carrier) {
		return o.Carry(ctx, carrier)
	}
	return nil
}

// Current reads our host route back: the channel whose device it leaves by, or Direct without one.
func (o *openwrtWAN) Current(ctx context.Context) (string, bool) {
	srv, err := o.server()
	if err != nil {
		return "", false
	}
	out, err := o.run(ctx, "ip", "-4", "route", "show", srv+"/32", "proto", wanRouteProto)
	if err != nil {
		return "", false
	}
	dev := ""
	if f := strings.Fields(out); len(f) > 0 {
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "dev" {
				dev = f[i+1]
			}
		}
	}
	if dev == "" {
		return underlay.Direct, true
	}
	ups, err := o.ups(ctx)
	if err != nil {
		return "", false
	}
	for _, u := range ups {
		if u.Device == dev {
			return u.ID, true
		}
	}
	return dev, true // another interface: the machine realigns it
}
