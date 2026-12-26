package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// panelhosts.go answers the panel's names from the router's own DNS, so a device on the LAN reaches
// the panel's HTTPS name at the router's LAN address without anything published on the internet.
//
// OpenWrt's dnsmasq reads every file in /tmp/hosts as a hosts file (--addn-hosts=/tmp/hosts on 23.05
// and 24.10; --hostsdir on newer builds, which notices a changed file by itself) and reads them again
// on SIGHUP, so one small file in RAM is the whole record: no flash write and no dnsmasq restart.
// dnsmasq answers a name listed with several addresses with the one on the interface the question
// came in on (localise-queries, on by default), so a guest network gets the guest address.
//
// This record is also why the name works at all on a default OpenWrt: its dnsmasq drops answers from
// upstream that point into private ranges (rebind protection), and a local record is no such answer.
//
// Keenetic's own resolver (NDM) has no such directory; its static records (ip host) are
// panelndmhost.go. Here the file is written only where the directory exists.

// panelHostsDir is OpenWrt's directory of extra hosts files.
var panelHostsDir = "/tmp/hosts"

const panelHostsFile = "wayhop-panel"

// panelHosts writes the record and tells dnsmasq; reload is a variable for tests.
type panelHosts struct {
	dir    string
	reload func() error
	last   string
}

func newPanelHosts() *panelHosts {
	return &panelHosts{dir: panelHostsDir, reload: reloadDnsmasqHosts}
}

// panelHostEntry is one line of the hosts file: an address and the names that answer with it.
type panelHostEntry struct {
	ip    net.IP
	names []string
}

// panelHostsContent is the file for entries, sorted so an unchanged set writes nothing.
func panelHostsContent(entries []panelHostEntry) string {
	var lines []string
	for _, e := range entries {
		if e.ip != nil && len(e.names) > 0 {
			lines = append(lines, e.ip.String()+" "+strings.Join(e.names, " "))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	sort.Strings(lines)
	return "# WayHop: the panel's names (written in RAM, gone at reboot or when HTTPS is switched off)\n" +
		strings.Join(lines, "\n") + "\n"
}

// sync makes the record say every one of names at each of addrs, or removes it when names is empty.
func (h *panelHosts) sync(names []string, addrs []net.IP) (changed bool, err error) {
	var entries []panelHostEntry
	for _, ip := range addrs {
		entries = append(entries, panelHostEntry{ip: ip, names: names})
	}
	return h.syncEntries(entries)
}

// syncEntries makes the record say entries, or removes it when there are none. It does nothing where
// the directory does not exist (not OpenWrt). changed reports a write or a removal.
func (h *panelHosts) syncEntries(entries []panelHostEntry) (changed bool, err error) {
	if h == nil {
		return false, nil
	}
	if fi, err := os.Stat(h.dir); err != nil || !fi.IsDir() {
		return false, nil
	}
	path := filepath.Join(h.dir, panelHostsFile)
	want := panelHostsContent(entries)
	if want == "" {
		if err := os.Remove(path); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				h.last = ""
				return false, nil
			}
			return false, fmt.Errorf("panel DNS record: %w", err)
		}
		h.last = ""
		return true, h.reloadQuietly()
	}
	if want == h.last {
		if cur, err := os.ReadFile(path); err == nil && string(cur) == want {
			return false, nil
		}
	}
	tmp := path + ".tmp"
	err = os.WriteFile(tmp, []byte(want), 0o644)
	if err == nil {
		// The daemon's umask makes that 0600, and dnsmasq reads this directory as a user of its own.
		err = os.Chmod(tmp, 0o644)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return false, fmt.Errorf("panel DNS record: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, fmt.Errorf("panel DNS record: %w", err)
	}
	h.last = want
	return true, h.reloadQuietly()
}

func (h *panelHosts) reloadQuietly() error {
	if h.reload == nil {
		return nil
	}
	if err := h.reload(); err != nil {
		return fmt.Errorf("panel DNS record written, but dnsmasq was not told: %w", err)
	}
	return nil
}

// panelLANAddrs is the router's addresses a device on its own networks reaches it at: the private
// addresses on its bridges (br-lan, br-guest on OpenWrt; br0 and the like on Keenetic). Where there is
// no bridge with one, every private address that is neither a tunnel's nor on the way to the provider;
// a router with a single network, its provider's too, has that one. Never a public address.
func panelLANAddrs(ifaces []panelIface) []net.IP {
	bridge := func(i panelIface) bool { return strings.HasPrefix(i.name, "br") }
	pick := func(home func(panelIface) bool) []net.IP {
		var out []net.IP
		for _, i := range ifaces {
			if !i.up || i.loopback || i.p2p || panelTunnelIface(i.name) || !home(i) {
				continue
			}
			for _, ip := range i.addrs {
				if v4 := ip.To4(); v4 != nil && v4.IsPrivate() {
					out = append(out, v4)
				}
			}
		}
		return out
	}
	if out := pick(bridge); len(out) > 0 {
		return out
	}
	if out := pick(func(i panelIface) bool { return !i.uplink }); len(out) > 0 {
		return out
	}
	// A bridge that waits for its address: the provider's side is not the home meanwhile.
	if slices.ContainsFunc(ifaces, func(i panelIface) bool { return bridge(i) && !panelTunnelIface(i.name) }) {
		return nil
	}
	return pick(func(panelIface) bool { return true })
}

// dockerBridge is the name Docker gives the bridge of a network somebody made.
var dockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// panelTunnelIface reports an interface that carries a tunnel or a container, not a network of devices.
func panelTunnelIface(name string) bool {
	if dockerBridge.MatchString(name) {
		return true
	}
	for _, p := range []string{"whtun", "wg", "awg", "nwg", "tun", "tap", "ppp", "l2tp", "ipsec", "ovpn", "opkgtun", "docker", "veth", "sing", "warp", "ip6tnl", "gre"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// panelIface is what panelLANAddrs needs of an interface.
type panelIface struct {
	name         string
	up, loopback bool
	p2p          bool // a point-to-point link: WireGuard, a TUN device, PPP, whatever its name
	uplink       bool // it carries a default route
	addrs        []net.IP
}

// systemPanelIfaces reads the router's interfaces; a variable so tests supply their own.
var systemPanelIfaces = func() []panelIface {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	uplinks := defaultRouteIfaces()
	var out []panelIface
	for _, i := range ifs {
		pi := panelIface{name: i.Name, up: i.Flags&net.FlagUp != 0, loopback: i.Flags&net.FlagLoopback != 0,
			p2p: i.Flags&net.FlagPointToPoint != 0, uplink: uplinks[i.Name]}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				pi.addrs = append(pi.addrs, n.IP)
			}
		}
		out = append(out, pi)
	}
	return out
}
