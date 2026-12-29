package nativedns

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// openwrt_aside.go sets OpenWrt's dnsmasq forward to WayHop's own resolver aside while routing is
// switched off, and puts it back when routing comes on. This is a forward the operator typed in LuCI
// (127.0.0.1#<ports.dns>, with the resolv file ignored); WayHop's own is a file in RAM that uci does not
// show (server/routerdns.go). With routing off nothing answers on that port (the core is stopped and the
// native resolver runs only with routing on), so every lookup of the household failed. Off now means
// the router resolves on its own: the forward is removed and, when nothing else is left to forward to,
// the resolv file is read again; the record keeps what was changed so switching on restores it.

// OpenWrtForward is what was set aside: the first dnsmasq section as `uci show` names it, its server
// list as it was (Before, in order), the entries that pointed at WayHop's resolver (Servers), and
// whether noresolv was on and had to be switched off (NoResolv).
type OpenWrtForward struct {
	Section  string   `json:"section"`
	Port     int      `json:"port"`
	Servers  []string `json:"servers"`
	Before   []string `json:"before,omitempty"`
	NoResolv bool     `json:"noresolv,omitempty"`
}

// uciSectionName is what a section token read back from `uci show` may be before it is handed to uci
// again: a named section or the anonymous @dnsmasq[N] form.
var uciSectionName = regexp.MustCompile(`^(@dnsmasq\[[0-9]+\]|[A-Za-z0-9_]+)$`)

// openWrtDnsmasq is the first dnsmasq section of a `uci show dhcp` dump: its name, server list and
// noresolv, read the way ReadUCI reads them.
func openWrtDnsmasq(dhcp string) (section string, servers []string, noresolv, ok bool) {
	main := ""
	for _, ln := range strings.Split(dhcp, "\n") {
		key, vals := parseUCILine(ln)
		parts := strings.SplitN(key, ".", 3)
		if len(parts) == 2 && main == "" && len(vals) > 0 && vals[0] == "dnsmasq" {
			main = parts[1]
		}
	}
	section = main
	if section == "" {
		section = "@dnsmasq[0]"
	}
	for _, ln := range strings.Split(dhcp, "\n") {
		key, vals := parseUCILine(ln)
		parts := strings.SplitN(key, ".", 3)
		if len(parts) < 3 || parts[0] != "dhcp" || (parts[1] != main && parts[1] != "@dnsmasq[0]") {
			continue
		}
		ok = true
		switch parts[2] {
		case "server":
			for _, v := range vals {
				if v = strings.TrimSpace(v); v != "" {
					servers = append(servers, v)
				}
			}
		case "noresolv":
			noresolv = len(vals) > 0 && uciTrue(vals[0])
		}
	}
	return section, servers, noresolv, ok || main != ""
}

// RebindDomains reads dnsmasq's rebind protection from a `uci show dhcp` dump: whether it is on, as it is
// unless switched off, and the domains (rebind_domain) that may answer with private addresses all the same.
func RebindDomains(dhcp string) (domains []string, on bool) {
	section, _, _, _ := openWrtDnsmasq(dhcp)
	on = true
	for _, ln := range strings.Split(dhcp, "\n") {
		key, vals := parseUCILine(ln)
		parts := strings.SplitN(key, ".", 3)
		if len(parts) < 3 || parts[0] != "dhcp" || (parts[1] != section && parts[1] != "@dnsmasq[0]") || len(vals) == 0 {
			continue
		}
		switch parts[2] {
		case "rebind_protection":
			on = uciTrue(vals[0])
		case "rebind_domain":
			for _, v := range vals {
				for _, d := range strings.Split(v, "/") {
					if d = strings.ToLower(strings.Trim(strings.TrimSpace(d), ".")); d != "" {
						domains = append(domains, d)
					}
				}
			}
		}
	}
	return domains, on
}

// forwardsToLoopbackPort reports a dnsmasq server value that sends every name to the loopback
// resolver on port: "127.0.0.1#5354", "::1#5354". A split-DNS entry ("/domain/...") or a bound one
// ("...@iface") is the operator's routing, not the forward the remedy asks for, and stays.
func forwardsToLoopbackPort(v string, port int) bool {
	if strings.HasPrefix(v, "/") || strings.Contains(v, "@") {
		return false
	}
	host, p := splitServerRef(v)
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback() && p == strconv.Itoa(port)
}

// ReadOpenWrtForward reports whether dnsmasq forwards to WayHop's resolver on port and, if so, what
// setting it aside changes. Pure: dhcp is `uci show dhcp`.
func ReadOpenWrtForward(dhcp string, port int) (OpenWrtForward, bool) {
	if port <= 0 {
		return OpenWrtForward{}, false
	}
	section, servers, noresolv, ok := openWrtDnsmasq(dhcp)
	if !ok || !uciSectionName.MatchString(section) {
		return OpenWrtForward{}, false
	}
	f := OpenWrtForward{Section: section, Port: port, Before: servers}
	others := false
	for _, v := range servers {
		switch {
		case forwardsToLoopbackPort(v, port):
			f.Servers = append(f.Servers, v)
		case !strings.HasPrefix(v, "/"):
			others = true
		}
	}
	if len(f.Servers) == 0 {
		return OpenWrtForward{}, false
	}
	// With another upstream left the router still resolves, so noresolv is the operator's choice and
	// stays; with none it is what keeps the router from its WAN resolvers.
	f.NoResolv = noresolv && !others
	return f, true
}

// valid checks a kept forward before any of it reaches uci: it comes back from the state file.
func (f OpenWrtForward) valid() error {
	if !uciSectionName.MatchString(f.Section) || f.Port <= 0 || f.Port > 65535 || len(f.Servers) == 0 {
		return errors.New("the kept dnsmasq forward is malformed")
	}
	for _, v := range append(slices.Clone(f.Servers), f.Before...) {
		if v == "" || strings.ContainsAny(v, "'\n\r") {
			return fmt.Errorf("the kept dnsmasq server %q is malformed", v)
		}
	}
	for _, v := range f.Servers {
		if !forwardsToLoopbackPort(v, f.Port) {
			return fmt.Errorf("the kept dnsmasq server %q is not WayHop's resolver", v)
		}
	}
	return nil
}

// SetAsideCmds are the uci argument lists that remove the forward (and switch noresolv off when
// it was the only upstream), commit the dhcp config and restart dnsmasq. Each is run as `uci ...` or,
// for the last, the init script.
func (f OpenWrtForward) SetAsideCmds() ([][]string, error) {
	if err := f.valid(); err != nil {
		return nil, err
	}
	var cmds [][]string
	for _, v := range f.Servers {
		cmds = append(cmds, []string{"uci", "-q", "del_list", "dhcp." + f.Section + ".server=" + v})
	}
	if f.NoResolv {
		cmds = append(cmds, []string{"uci", "set", "dhcp." + f.Section + ".noresolv=0"})
	}
	return append(cmds, []string{"uci", "commit", "dhcp"}, []string{"/etc/init.d/dnsmasq", "restart"}), nil
}

// PutBackCmds restore what SetAsideCmds changed. current is dnsmasq's server list now: when it is
// what setting aside left (the operator changed nothing meanwhile), the list is written back whole,
// in its old order, so a forward that came first under strictorder comes first again; otherwise the
// forward is appended to whatever the operator has now. An entry already present is not added twice.
func (f OpenWrtForward) PutBackCmds(current []string) ([][]string, error) {
	if err := f.valid(); err != nil {
		return nil, err
	}
	opt := "dhcp." + f.Section + ".server"
	var cmds [][]string
	var left []string
	for _, v := range f.Before {
		if !slices.Contains(f.Servers, v) {
			left = append(left, v)
		}
	}
	if len(f.Before) > 0 && slices.Equal(current, left) {
		cmds = append(cmds, []string{"uci", "-q", "delete", opt})
		for _, v := range f.Before {
			cmds = append(cmds, []string{"uci", "add_list", opt + "=" + v})
		}
	} else {
		for _, v := range f.Servers {
			if !slices.Contains(current, v) {
				cmds = append(cmds, []string{"uci", "add_list", opt + "=" + v})
			}
		}
	}
	if f.NoResolv {
		cmds = append(cmds, []string{"uci", "set", "dhcp." + f.Section + ".noresolv=1"})
	}
	return append(cmds, []string{"uci", "commit", "dhcp"}, []string{"/etc/init.d/dnsmasq", "restart"}), nil
}

// WithOpenWrtForward is `uci show dhcp` as it would read with dnsmasq forwarding to 127.0.0.1#port and
// ignoring the resolv file: what a file of WayHop's in dnsmasq's conf-dir does, which uci does not show.
// alone, asked when dnsmasq has general servers of its own, says that they are not asked meanwhile.
func WithOpenWrtForward(dhcp string, port int, alone func() bool) string {
	section, _, _, _ := openWrtDnsmasq(dhcp)
	pre := "dhcp." + section
	ours := pre + ".server='127.0.0.1#" + strconv.Itoa(port) + "'\n" + pre + ".noresolv='1'"
	var out []string
	put := false
	for _, ln := range strings.Split(dhcp, "\n") {
		if strings.HasPrefix(ln, pre+".noresolv=") {
			continue
		}
		if key, vals := parseUCILine(ln); key == pre+".server" {
			scoped := slices.DeleteFunc(slices.Clone(vals), func(v string) bool { return !strings.HasPrefix(strings.TrimSpace(v), "/") })
			if len(scoped) < len(vals) && alone() {
				if len(scoped) == 0 {
					continue
				}
				ln = key + "='" + strings.Join(scoped, "' '") + "'"
			}
		}
		out = append(out, ln)
		if !put && ln == pre+"=dnsmasq" {
			out, put = append(out, ours), true
		}
	}
	if !put {
		out = append([]string{ours}, out...)
	}
	return strings.Join(out, "\n")
}

// OpenWrtServers is dnsmasq's server list now, for PutBackCmds.
func OpenWrtServers(dhcp string) []string {
	_, servers, _, _ := openWrtDnsmasq(dhcp)
	return servers
}
