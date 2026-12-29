package server

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/nativedns"
)

// dnsForwardCheck is the self-check row for OpenWrt's dnsmasq forwarding to WayHop's resolver. With
// noresolv set that forward is the house's only way to a name, and it survives what the resolver
// behind it does not: a firmware upgrade keeps /etc/config/dhcp and drops the sing-box package, so
// every device loses DNS, the router included, and Components cannot download the core back. The row
// names the way out: routing off sets the forward aside (removeDNSForward).
func (s *Server) dnsForwardCheck(ctx context.Context) healthRow {
	return s.dnsForwardCheckOf(ctx, nativedns.ProbeResolver)
}

func (s *Server) dnsForwardCheckOf(ctx context.Context, probe func(context.Context, string) error) healthRow {
	row := healthRow{ID: "dns_forward", Label: "The router's DNS through WayHop"}
	if ctx.Err() != nil {
		row.Status, row.Summary = "na", "cancelled before it ran"
		return row
	}
	const none = "the router does not pass its DNS to WayHop"
	if !s.dnsForwardHere() {
		row.Status, row.Summary = "na", none
		return row
	}
	st := s.routerDNSStatus()
	if st.Wanted && !st.On && st.Error != "" {
		row.Status, row.Summary = "warn", "the router's DNS is not connected to WayHop's resolver"
		row.Detail = st.Error
		row.Fix = "WayHop tries again by itself. Until then the router asks its own DNS servers, and the provider can read the names."
		return row
	}
	dhcp, err := s.dnsReadRunner()("uci", "show", "dhcp")
	if err != nil {
		row.Status, row.Summary = "na", "dnsmasq's configuration could not be read"
		if errors.Is(err, exec.ErrNotFound) {
			row.Summary = none
		}
		return row
	}
	port := s.config().Ports.DNS
	f, ok := nativedns.ReadOpenWrtForward(dhcp, port)
	if !ok || !f.NoResolv {
		// Another upstream, or the resolv file, still answers without WayHop.
		row.Status, row.Summary = "na", none
		return row
	}
	if listening, _ := s.dnsPortListener(ctx, port, probe); listening {
		if st.On {
			if err := routerDNSAsk(ctx, port); err != nil && ctx.Err() == nil {
				row.Status, row.Summary = "fail", "WayHop's resolver gets no answer from its DNS servers"
				row.Detail = "No device at home can open a site by name until they answer: " + err.Error()
				row.Fix = "Check the tunnel these servers are asked through, or choose other servers on the DNS page."
				return row
			}
		}
		row.Status, row.Summary = "pass", "WayHop's resolver answers the router's DNS"
		return row
	}
	row.Status = "fail"
	row.Summary = "the router's DNS goes to WayHop's resolver, and that resolver is not running"
	row.Detail = fmt.Sprintf("dnsmasq sends every name to 127.0.0.1:%d and to no other resolver, so no device at home, and not the router itself, can open a site by name.", port)
	row.Fix = "Switch WayHop's routing off: the router goes back to its own resolvers, and kill-switched lists stay blocked. Then install sing-box in Components if it is missing, and switch routing back on."
	return row
}

// dnsPortListener reports whether WayHop's resolver (the core's DNS inbound, or WayHop's own forwarder
// on a plan without a core) holds this port, and the program that holds it instead. Without a readable
// socket list the port is asked.
func (s *Server) dnsPortListener(ctx context.Context, port int, probe func(context.Context, string) error) (listening bool, heldBy string) {
	if run := s.dnsRunner(); run != nil {
		if out, err := run("netstat", "-lnup"); err == nil {
			targetPort := ":" + strconv.Itoa(port)
			for _, ln := range strings.Split(out, "\n") {
				f := strings.Fields(ln)
				if len(f) < 4 || !strings.HasPrefix(strings.ToLower(f[0]), "udp") {
					continue
				}
				var hasPort bool
				var proc string
				for _, tok := range f {
					if strings.HasSuffix(tok, targetPort) {
						hasPort = true
					}
					if i := strings.Index(tok, "/"); i > 0 && proc == "" {
						proc = tok[i+1:]
					}
				}
				if hasPort && proc != "" {
					// Ours and listening, even if its resolver cannot be reached this moment: a probe
					// would call that "not running" and tell the person to Apply again.
					if strings.HasPrefix(proc, "sing-box") || strings.HasPrefix(proc, "wayhop") {
						return true, ""
					}
					return false, proc
				}
			}
		}
	}
	if probe == nil {
		probe = nativedns.ProbeResolver
	}
	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	return probe(probeCtx, "127.0.0.1:"+strconv.Itoa(port)) == nil, ""
}
