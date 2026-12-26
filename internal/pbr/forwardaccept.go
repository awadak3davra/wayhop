package pbr

import (
	"fmt"
	"regexp"
	"strings"
)

// KeeneticOS drops what it does not know: its filter FORWARD chain has the policy DROP and lets the LAN
// out only to the firmware's own interfaces (_NDM_SL_FORWARD: `-o ppp0 --state NEW -j _NDM_SL_PROTECT`,
// one rule per interface). A device WayHop opens is none of these: every packet a list's mark routed
// into the core's TUN or the AmneziaWG engine's tunnel died there, and the site behind the list did not
// open at all.
//
// The rules are appended, not inserted: the firmware's own refusals (a device without internet access, a
// user's firewall rule) and WayHop's refusals of encrypted DNS stand ahead of them and keep deciding.
// Answers need none: the chain accepts established flows first.

// forwardAccept is one rule: new flows from in to a device of WayHop's.
type forwardAccept struct {
	v6      bool
	in, dev string
}

func (a forwardAccept) rule() dnsRule {
	return dnsRule{v6: a.v6, table: "filter", chain: "FORWARD", add: "-A",
		spec: "-i " + a.in + " -o " + a.dev + " -j ACCEPT"}
}

// forwardDevices are the devices of the plane the firmware does not know, stable order. IPv6 goes only
// into the AmneziaWG engine's: the core's TUNs and the hand-off carry IPv4.
func (pl *Plan) forwardDevices(io IpsetOptions) (v4, v6 []string) {
	v6 = io.masqDevices()
	v4 = append(v4, v6...)
	for _, t := range pl.CoreTuns {
		v4 = append(v4, t.Iface)
	}
	if pl.handoffOn(io) {
		v4 = append(v4, io.HandoffIface)
	}
	if len(pl.BypassV6) == 0 && !pl.hasV6Zone() {
		v6 = nil
	}
	return sortedUnique(v4), v6
}

// forwardAccepts are the rules known when the program is written. KeeneticOS segments are bridges, so the
// wildcard covers one made later; where the uplink itself is a bridge only the home one is let in.
func (pl *Plan) forwardAccepts(io IpsetOptions) []forwardAccept {
	in := "br+"
	if strings.HasPrefix(io.WanIface, "br") {
		if in = io.DNSInterceptLAN; in == "" || in == io.WanIface {
			return nil
		}
	}
	v4, v6 := pl.forwardDevices(io)
	var out []forwardAccept
	for _, d := range v4 {
		out = append(out, forwardAccept{in: in, dev: d})
	}
	for _, d := range v6 {
		out = append(out, forwardAccept{v6: true, in: in, dev: d})
	}
	return out
}

// CheckRepliesByMark is the program line that has the kernel's reverse-path check judge what comes out of
// dev by the mark its connection carries. Judged without it, an answer from a listed address belongs to
// the provider's route or, under a kill switch, to no route at all, and a router with rp_filter on drops
// it: requests went out and no page opened.
func CheckRepliesByMark(dev string) string {
	f := "/proc/sys/net/ipv4/conf/" + dev + "/src_valid_mark"
	return "[ ! -e " + f + " ] || echo 1 > " + f + " 2>/dev/null || true\n"
}

// ndmLetOut names the firmware's chains whose `-i X ... -j ACCEPT` rules say which interfaces it lets out
// to the internet: the segments, and the clients of its own VPN servers.
const ndmLetOut = "_NDM_SL_PROTECT _NDM_SL_PRIVATE"

func (pl *Plan) renderForwardAccepts(b *strings.Builder, io IpsetOptions) {
	accepts := pl.forwardAccepts(io)
	if len(accepts) == 0 {
		return
	}
	b.WriteString("# filter: KeeneticOS forwards only to its own interfaces; let the LAN into WayHop's tunnels too.\n")
	devs := map[string][]string{}
	for _, a := range accepts {
		a.rule().writeAdd(b)
		devs[a.rule().tool()] = append(devs[a.rule().tool()], a.dev)
	}
	// The clients of the router's VPN servers come on interfaces of their own, which appear and go with
	// the client. The firmware's list of what it lets out is read on every run: it rebuilds the table, and
	// so runs this, whenever that list changes.
	for _, tool := range []string{"iptables", "ip6tables"} {
		if len(devs[tool]) == 0 {
			continue
		}
		fmt.Fprintf(b, "for c in %s; do %s -S $c 2>/dev/null || true; done | while read -r a c o i r; do\n", ndmLetOut, tool)
		b.WriteString("  case \"$a $o $r\" in \"-A -i -j ACCEPT\"|\"-A -i -m state --state NEW -j ACCEPT\"|\"-A -i -m conntrack --ctstate NEW -j ACCEPT\") ;; *) continue ;; esac\n")
		fmt.Fprintf(b, "  case \"$i\" in br*|%s) continue ;; esac\n", wanPattern(io.WanIface))
		fmt.Fprintf(b, "  for d in %s; do %s -C FORWARD -i \"$i\" -o $d -j ACCEPT 2>/dev/null || %s -A FORWARD -i \"$i\" -o $d -j ACCEPT; done\n",
			strings.Join(devs[tool], " "), tool, tool)
		b.WriteString("done\n")
	}
}

// wanPattern is the uplink's name as a case pattern; "" matches only an empty name.
func wanPattern(wan string) string {
	if !validOffloadDev.MatchString(wan) {
		return "\"\""
	}
	return wan
}

// renderForwardAcceptTeardown removes every rule into these devices, those read from the firmware too.
func (pl *Plan) renderForwardAcceptTeardown(b *strings.Builder, io IpsetOptions) {
	for _, a := range pl.forwardAccepts(io) {
		r := a.rule()
		b.WriteString(r.deleteEveryCopy())
		// One line, because the retirement of a replaced plane keeps or drops whole lines.
		fmt.Fprintf(b, "%s -S FORWARD 2>/dev/null | while read -r a c o i p v r; do [ \"$a $o $p $v $r\" != \"-A -i -o %s -j ACCEPT\" ] || %s -D FORWARD -i \"$i\" -o %s -j ACCEPT 2>/dev/null || true; done\n",
			r.tool(), a.dev, r.tool(), a.dev)
	}
}

// reRetireForward is the second line above. A next program that lets the LAN into the same device has
// just read the firmware's list anew: its rules stay.
var reRetireForward = regexp.MustCompile(`^(ip6?tables) -S FORWARD .* -D FORWARD -i "\$i" -o (\S+) -j ACCEPT `)

func retireSparesForward(tool, dev, next string) bool {
	return strings.Contains(next, "|| "+tool+" -A FORWARD -i ") && strings.Contains(next, " -o "+dev+" -j ACCEPT 2>/dev/null || "+tool+" -A FORWARD ")
}
