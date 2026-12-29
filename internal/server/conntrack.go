package server

import (
	"container/heap"
	"context"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// Conn is one kernel connection-tracking entry, parsed from /proc/net/nf_conntrack. Unlike
// the Clash /connections view (sing-box only), this sees EVERY connection — including the
// kernel fast-path that bypasses sing-box in "fast" mode. nf_conntrack_acct=1 on the
// target gives per-connection byte counters in both directions.
type Conn struct {
	Proto     string `json:"proto"`           // tcp / udp / icmp …
	Src       string `json:"src"`             // original src (the LAN client)
	Dst       string `json:"dst"`             // original dst (the remote)
	Dport     int    `json:"dport"`           // remote service port
	Sport     int    `json:"-"`               // client port: with the rest, one flow's identity
	State     string `json:"state,omitempty"` // TCP state ("" for udp/icmp)
	UpBytes   int64  `json:"up_bytes"`        // original-direction bytes (client → remote)
	DownBytes int64  `json:"down_bytes"`      // reply-direction bytes (remote → client)
	Mark      uint32 `json:"mark"`            // connmark = egress fwmark once pbr saves it (0 = general/WAN)
	Exit      string `json:"exit,omitempty"`  // resolved egress tag (server-side, via the pbr plan)
	// CoreID is the core's id for a flow it terminates (its Clash connection), so the panel can
	// close it; "" for a flow the kernel carries alone, which nothing here can close.
	CoreID string `json:"core_id,omitempty"`
	// Lists is the routing list that sent the flow to its exit; several when the plan cannot tell which
	// of them it was (flowLists). Host is the name asked for, known for a flow the core carries.
	Lists []string `json:"lists,omitempty"`
	Host  string   `json:"host,omitempty"`
	// Offloaded: the flow runs on a flowtable fast path ([OFFLOAD] or [HW_OFFLOAD]). Its byte counts
	// keep moving only when the flowtable counts, which WayHop's own does not.
	Offloaded bool `json:"-"`
	// ReplySrc is the reply tuple's source: the far side on an ordinary flow, the LAN host on one
	// forwarded in from outside.
	ReplySrc string `json:"-"`
	// ReplySport is the reply tuple's source port: the original destination port unless a NAT moved
	// it (the core's redirect does; a redirect to the router's own DNS on :53 does not).
	ReplySport int `json:"-"`
	// replyDst and replyDport are where the reply goes: the client's own unless a NAT changed them.
	replyDst   string
	replyDport int
	// tunnelMark is the mark of the exit exitOf found by the tunnel's address (traceLabels.tunnelOf).
	tunnelMark uint32
}

// coreClient is the client's "ip:port" as the core knows the flow. The kill switch guard gives some UDP a
// port of its own on the way into the core's TUN (pbr: chain ks_ports); the reply tuple tells it.
func (c *Conn) coreClient() string {
	port := c.Sport
	if c.replyDport != 0 && c.replyDst == c.Src {
		port = c.replyDport
	}
	return flowKey(c.Src, strconv.Itoa(port))
}

var tcpStates = map[string]bool{
	"ESTABLISHED": true, "SYN_SENT": true, "SYN_RECV": true, "FIN_WAIT": true,
	"TIME_WAIT": true, "CLOSE": true, "CLOSE_WAIT": true, "LAST_ACK": true,
	"LISTEN": true, "CLOSING": true, "UNREPLIED": false,
}

// parseConntrackInto parses /proc/net/nf_conntrack and calls yield for each usable connection
// WITHOUT retaining them all, so handleConntrack can aggregate + keep only a bounded top-N even
// when the kernel table holds thousands of flows on a busy router. Pure (file-I/O-free). Each
// line lists the ORIGINAL tuple then the REPLY tuple; the first src/dst/dport and the first
// bytes= are the original (upstream) direction, the second bytes= is the reply (download).
// mark= is the connmark.
func parseConntrackInto(s string, yield func(Conn)) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		c := Conn{Proto: f[2]}
		seenBytes := 0
		for _, tok := range f {
			k, v, ok := strings.Cut(tok, "=")
			if !ok {
				switch {
				case tok == "[OFFLOAD]" || tok == "[HW_OFFLOAD]":
					c.Offloaded = true
				case c.State == "" && tcpStates[tok]:
					c.State = tok
				}
				continue
			}
			switch k {
			case "src":
				if c.Src == "" {
					c.Src = v
				} else if c.ReplySrc == "" {
					c.ReplySrc = v
				}
			case "dst":
				if c.Dst == "" {
					c.Dst = v
				} else if c.replyDst == "" {
					c.replyDst = v
				}
			case "dport":
				if c.Dport == 0 {
					c.Dport, _ = strconv.Atoi(v)
				} else if c.replyDport == 0 {
					c.replyDport, _ = strconv.Atoi(v)
				}
			case "sport":
				if c.Sport == 0 {
					c.Sport, _ = strconv.Atoi(v)
				} else if c.ReplySport == 0 {
					c.ReplySport, _ = strconv.Atoi(v)
				}
			case "bytes":
				n, _ := strconv.ParseInt(v, 10, 64)
				switch seenBytes {
				case 0:
					c.UpBytes = n
				case 1:
					c.DownBytes = n
				}
				seenBytes++
			case "mark":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					c.Mark = uint32(n)
				}
			}
		}
		if c.Src == "" || c.Dst == "" {
			continue // not a usable tuple
		}
		yield(c)
	}
}

// parseConntrack collects every usable connection into a slice — used by the unit tests with
// captured samples. handleConntrack streams via parseConntrackInto instead, to bound memory.
func parseConntrack(s string) []Conn {
	out := []Conn{}
	parseConntrackInto(s, func(c Conn) { out = append(out, c) })
	return out
}

// connHeap is a min-heap of connections ordered by total bytes. handleConntrack keeps the N
// heaviest flows for the response by pushing while the heap is under N, then replacing the
// lightest whenever a heavier flow arrives — O(total·log N) and O(N) memory instead of
// retaining and fully sorting the whole (potentially multi-thousand-entry) table.
type connHeap []Conn

func (h connHeap) Len() int { return len(h) }
func (h connHeap) Less(i, j int) bool {
	return h[i].UpBytes+h[i].DownBytes < h[j].UpBytes+h[j].DownBytes
}
func (h connHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *connHeap) Push(x any)   { *h = append(*h, x.(Conn)) }
func (h *connHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

// clientAgg is per-LAN-client aggregated traffic (Dashboard "connected devices").
type clientAgg struct {
	IP        string `json:"ip"`
	Name      string `json:"name,omitempty"`
	UpBytes   int64  `json:"up_bytes"`
	DownBytes int64  `json:"down_bytes"`
	Conns     int    `json:"conns"`
	// Router: the address is one of the router's own. Most of such traffic is the tunnels' own packets,
	// whose content is counted for the device that sent it as well.
	Router bool `json:"router,omitempty"`
}

// handleConntrack reports the REAL connection table for the Dashboard: top connections by
// bytes, per-exit totals (WAN vs each tunnel, via the connmark→pbr-egress map), and
// per-client aggregates (joined to DHCP-lease hostnames). Degrades to empty off-Linux.
func (s *Server) handleConntrack(w http.ResponseWriter, r *http.Request) {
	lists := s.store.Profile().RoutingLists
	if s.config().Demo {
		conns, clients, exits := demoFlows(lists)
		writeJSON(w, http.StatusOK, map[string]any{"available": true, "total": len(conns), "max": 16384,
			"conns": conns, "exits": exits, "clients": clients})
		return
	}
	data, err := os.ReadFile("/proc/net/nf_conntrack")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	// A flow the core terminates carries no mark that says where it went: the core's own route, as
	// the trace reads it (connLabels), asked only when such a flow is in the table.
	var core map[string]coreFlow // what the core says of its flows, once fetched
	labels := s.connLabels(func() map[string]string {
		if s.clash == nil {
			return map[string]string{}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		cs, err := s.clash.Connections(ctx)
		if err != nil {
			return map[string]string{}
		}
		core = coreFlows(cs.Connections)
		return coreRoutes(cs.Connections)
	})
	conns, total, exits, cl := conntrackSummary(string(data), labels, readLeases(), 80)
	nameFlows(conns, core, labels.lists)
	writeJSON(w, http.StatusOK, map[string]any{
		"available": true,
		"total":     total, // pre-cap connection count
		"max":       readConntrackMax(),
		"conns":     conns,
		"exits":     exits,
		"clients":   cl,
	})
}

// conntrackSummary streams the parsed conntrack table into: the maxRows heaviest flows (bytes-
// descending), the total flow count, per-egress byte totals, and per-LAN-client aggregates
// (bytes-descending, joined to DHCP hostnames via leases). Pure + bounded — it retains only
// maxRows connections regardless of table size, via a min-heap, so a busy router with thousands
// of flows doesn't allocate and fully sort the whole table on every ~5s Dashboard poll. The
// per-exit and per-client totals still reflect EVERY flow (they're accumulated in the stream).
func conntrackSummary(data string, labels traceLabels, leases map[string]string, maxRows int) (conns []Conn, total int, exits map[string]int64, clients []*clientAgg) {
	exits = map[string]int64{} // egress tag -> total bytes
	clientsM := map[string]*clientAgg{}
	top := make(connHeap, 0, maxRows+1)
	parseConntrackInto(data, func(c Conn) {
		total++
		c.Exit = labels.exitOf(&c)
		_, own := labels.local(c.Src)
		if own && c.Exit == model.OutboundDirect {
			// A tunnel's packets to its server, the core's own legs, a download: counted as "direct" they
			// made the devices' VPN traffic read as traffic past the VPN.
			exits[traceExitRouter] += c.UpBytes + c.DownBytes
		} else {
			exits[c.Exit] += c.UpBytes + c.DownBytes
		}
		who, up, down := c.Src, c.UpBytes, c.DownBytes
		if !own && c.ReplySrc != "" && internetHost(c.Src) {
			// Opened from the internet: its owner here is the router (a tunnel's server that called back)
			// or the device a forwarded port leads to.
			if _, own = labels.local(c.ReplySrc); own || !internetHost(c.ReplySrc) {
				who, up, down = c.ReplySrc, down, up
			}
		}
		ca := clientsM[who]
		if ca == nil {
			ca = &clientAgg{IP: who, Name: leases[who], Router: own}
			clientsM[who] = ca
		}
		ca.UpBytes += up
		ca.DownBytes += down
		ca.Conns++
		// Retain only the maxRows heaviest flows: push until full, then replace the lightest
		// (heap root) whenever a heavier flow arrives.
		if top.Len() < maxRows {
			heap.Push(&top, c)
		} else if c.UpBytes+c.DownBytes > top[0].UpBytes+top[0].DownBytes {
			top[0] = c
			heap.Fix(&top, 0)
		}
	})

	// The heap holds the heaviest maxRows in heap order; present them bytes-descending.
	conns = []Conn(top)
	sort.Slice(conns, func(i, j int) bool {
		return conns[i].UpBytes+conns[i].DownBytes > conns[j].UpBytes+conns[j].DownBytes
	})
	clients = make([]*clientAgg, 0, len(clientsM))
	for _, c := range clientsM {
		clients = append(clients, c)
	}
	sort.Slice(clients, func(i, j int) bool {
		return clients[i].UpBytes+clients[i].DownBytes > clients[j].UpBytes+clients[j].DownBytes
	})
	return conns, total, exits, clients
}

// internetHost: an address of the internet, so no device of this network. IPv4 only: devices have public
// IPv6 addresses of their own.
func internetHost(addr string) bool {
	a, err := netip.ParseAddr(addr)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !cgnat4.Contains(a)
}

var cgnat4 = netip.MustParsePrefix("100.64.0.0/10")

// exitResolverTTL bounds how stale the cached connmark→exit-tag map may be. The map only
// changes on Apply, so a few seconds is invisible; this turns a per-poll Profile()+Compile()
// into at most one recompute per TTL while the Dashboard is polling /api/conntrack.
const exitResolverTTL = 15 * time.Second

// markExitResolver returns a cached func mapping a connmark to a human egress tag (built by
// computeMarkExitResolver). It is recomputed at most once per exitResolverTTL instead of on
// every /api/conntrack poll. The returned closure is read-only, so concurrent callers may
// share it safely. (Marks: 0 / WAN-bypass → "direct"; a tunnel mark → its endpoint tag.)
func (s *Server) markExitResolver() func(uint32) string {
	now := time.Now().UnixMilli()
	s.exitResolverMu.Lock()
	defer s.exitResolverMu.Unlock()
	if s.exitResolver != nil && now < s.exitResolverExp {
		return s.exitResolver
	}
	r := s.computeMarkExitResolver()
	s.exitResolver = r
	s.exitResolverExp = now + exitResolverTTL.Milliseconds()
	return r
}

// computeMarkExitResolver builds the connmark->exit lookup from the kernel plan the router HOLDS, not
// from a recompile of the saved profile: marks are numbered by egress order, so an edit made after the
// last Apply (or a recompile under different options) numbers them differently, and a flow marked by
// the installed plan was labelled with another egress. Observed on KeeneticOS: Telegram flows
// carrying 0x30000 (installed: grp-awg31, table 152, out nwg5) read as "grp-list-cascade". A compile of
// the saved profile is used only when no plan is installed.
//
// A table the runtime elector owns (a group's, or a fastest list's own) is labelled with the member it
// holds now, "grp-awg31 (nwg5)", because the tag alone does not say which tunnel the flow leaves by.
func (s *Server) computeMarkExitResolver() func(uint32) string {
	plan := s.installedKernelPlan()
	if plan == nil {
		p := s.store.Profile()
		var err error
		plan, _, err = pbr.Compile(&p, pbr.Options{})
		if err != nil || plan == nil {
			return func(uint32) string { return "direct" }
		}
	}
	return markExitResolverFrom(plan, s.electedIfaceByTable())
}

// electedIfaceByTable is, per table the kernel elector owns, the link it holds now ("" unknown).
func (s *Server) electedIfaceByTable() map[int]string {
	if !s.kernelElectionPlatform() {
		return nil
	}
	out := map[int]string{}
	for _, u := range s.kernelElector().States() {
		if u.CurrentIface != "" {
			out[u.Table] = u.CurrentIface
		}
	}
	return out
}

// markExitResolverFrom is the lookup over one plan, apart from the server so it can be asserted.
func markExitResolverFrom(plan *pbr.Plan, elected map[int]string) func(uint32) string {
	byMark := map[uint32]string{}
	for _, e := range plan.Egresses {
		label := e.Tag
		if iface := elected[e.Table]; iface != "" && e.Kind == pbr.EgressInterface {
			label += " (" + iface + ")"
		}
		byMark[e.Mark] = label
	}
	// A KeeneticOS access policy's slot names the policy (gap 6 review).
	for _, ps := range plan.NDMPolicySlots() {
		byMark[ps.Slot] = model.NDMPolicyPrefix + ps.Name
	}
	for _, z := range plan.Zones {
		if z.NDMPolicy != "" {
			byMark[z.Mark] = z.EgressTag
		}
	}
	mask := plan.Mask
	return func(m uint32) string {
		owned := m & mask
		if owned == 0 {
			return "direct"
		}
		if tag, ok := byMark[owned]; ok && tag != model.OutboundDirect {
			return tag
		}
		return "direct"
	}
}

func readConntrackMax() int {
	b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_max")
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}
