package server

import (
	"log"
	"net"
	"net/netip"

	"wayhop/internal/generator"
	"wayhop/internal/platform"
)

// tunaddress.go moves the capture interface out of the way of the router's own networks.
//
// The core's TUN takes generator.DefaultTunAddr unless config.json names another address. Docker hands its
// networks 172.17.0.0/16 to 172.31.0.0/16 in turn, so on a router that runs containers one of them can be the
// TUN's own: a tunnel whose server, a WAN whose gateway or a container that lies there is cut off by the Apply
// that starts the TUN. The panel has no field for the address, and its owner should not have to know there is
// one.

// spareTunAddrs are tried in turn when the default is taken: outside the ranges Docker hands out and the
// networks home routers and VPN providers use most.
var spareTunAddrs = []string{"10.213.47.1/30", "10.87.193.1/30", "192.168.213.1/30", "172.16.213.1/30"}

// tunNeighbours are the addresses this router's interfaces hold; a test seam.
var tunNeighbours = net.InterfaceAddrs

// usableTunAddress reports whether the core can start on addr: a private IPv4 address whose next one, which
// its stack takes too, is a host of the same network, and no network of this router lies there. now is the
// address set so far, which the running TUN holds.
func usableTunAddress(addr, now string) bool {
	if addr == "" {
		return true
	}
	p, err := netip.ParsePrefix(addr)
	if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() || p.Bits() < 8 || p.Addr() == p.Masked().Addr() || !p.Contains(p.Addr().Next().Next()) {
		return false
	}
	have, _ := tunNeighbours()
	for _, a := range have {
		if s := a.String(); s != now && s != generator.DefaultTunAddr {
			if n, err := netip.ParsePrefix(s); err == nil && n.Overlaps(p) {
				return false
			}
		}
	}
	return true
}

// settleTunAddress names another address for the capture interface in config.json when the default one lies
// in a network of this router. It is a setting like any other from then on: Review shows it, Apply puts it on
// the router, and it stays when that network goes, so nothing changes back and forth with a container.
func (s *Server) settleTunAddress() {
	if s.detectedPlatform() != platform.OpenWrt {
		return
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		s.settleTunAddressAmong(addrs)
	}
}

// settleTunAddressAmong is settleTunAddress for the addresses the router's interfaces hold.
func (s *Server) settleTunAddressAmong(addrs []net.Addr) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if mode := desiredRoutingMode(*s.cfg); s.cfg.Demo || s.cfg.GatewayAddr != "" || (mode != "tun" && mode != "hybrid") {
		return
	}
	next := freeTunAddress(addrs)
	if next == "" {
		return
	}
	s.cfg.GatewayAddr = next
	if err := s.cfg.Save(); err != nil {
		s.cfg.GatewayAddr = "" // memory says what the disk does
		log.Printf("wayhop: the capture interface's address %s is in a network of this router, and another could not be saved: %v", generator.DefaultTunAddr, err)
		return
	}
	log.Printf("wayhop: the capture interface takes %s: its default %s is in a network of this router", next, generator.DefaultTunAddr)
}

// freeTunAddress is the address to take instead of the default one, "" when the default is free or every
// spare is taken too. The TUN itself, which holds exactly the default prefix while it runs, takes nothing.
func freeTunAddress(addrs []net.Addr) string {
	own := netip.MustParsePrefix(generator.DefaultTunAddr)
	var nets []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() && p != own {
			nets = append(nets, p.Masked())
		}
	}
	free := func(addr string) bool {
		p := netip.MustParsePrefix(addr).Masked()
		for _, n := range nets {
			if n.Overlaps(p) {
				return false
			}
		}
		return true
	}
	if free(generator.DefaultTunAddr) {
		return ""
	}
	for _, addr := range spareTunAddrs {
		if free(addr) {
			return addr
		}
	}
	return ""
}
