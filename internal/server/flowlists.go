package server

import (
	"net/netip"
	"sort"
	"strconv"

	"wayhop/internal/clash"
	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// flowLists tells which routing list sent a live flow to its exit, for the Dashboard's connection table.
//
// A flow the core carries names its list itself (the rule that matched, coreLists). A flow the kernel
// carries only has a mark, which is an exit and not a list, so the answer is read from the installed
// plan: a list whose own addresses hold the destination is the one; when none does, every list of that
// exit whose names or downloaded content could have held it is a candidate, and the panel says "one of".
type flowLists struct {
	mask   uint32
	byMark map[uint32][]flowZone
	// routed is the large lists, which mark nothing: by exit (traceLabels.routed).
	routed map[string][]flowZone
	direct []flowZone // the zones of the provider's exit
}

type flowZone struct {
	id     string
	v4, v6 []string // as the plan keeps them: sorted by address and disjoint (pbr classifyCIDRs)
	open   bool     // it also holds names or downloaded content the plan does not list
	src    []netip.Prefix
	except bool // src names the devices it does NOT apply to
}

// zoneLists maps the plan's zones to their routing lists. A stored plan does not say whose a zone is, so
// this goes by the names Compile gives, a second list of the same name in nft's alphabet included ("_2").
func zoneLists(plan *pbr.Plan, lists []model.RoutingList) map[string]string {
	have := make(map[string]bool, len(plan.Zones))
	for i := range plan.Zones {
		have[plan.Zones[i].Name] = true
	}
	out := map[string]string{}
	for n := range pbr.ListZoneNames("") { // every list's own name first: a list may be called "tv_di"
		for i := range lists {
			name := pbr.ListZoneNames(lists[i].ID)[n]
			for k := 2; out[name] != ""; k++ {
				name = pbr.ListZoneNames(lists[i].ID)[n] + "_" + strconv.Itoa(k)
			}
			if have[name] {
				out[name] = lists[i].ID
			}
		}
	}
	return out
}

func newFlowLists(plan *pbr.Plan, lists []model.RoutingList) *flowLists {
	if plan == nil || len(lists) == 0 {
		return nil
	}
	ids := zoneLists(plan, lists)
	f := &flowLists{mask: plan.Mask, byMark: map[uint32][]flowZone{}, routed: map[string][]flowZone{}}
	zone := func(z *pbr.Zone) (flowZone, bool) {
		id := ids[z.Name]
		if id == "" {
			return flowZone{}, false
		}
		fz := flowZone{id: id, v4: z.V4, v6: z.V6, open: len(z.Domains) > 0 || z.RemoteList != "", except: z.SrcNegate}
		for _, s := range append(append([]string(nil), z.SrcV4...), z.SrcV6...) {
			if p, err := netip.ParsePrefix(s); err == nil {
				fz.src = append(fz.src, p)
			} else if a, err := netip.ParseAddr(s); err == nil {
				fz.src = append(fz.src, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		// Devices, whatever they open: no destination of its own to compare.
		if len(z.V4)+len(z.V6) == 0 {
			fz.open = true
		}
		return fz, true
	}
	for i := range plan.Zones {
		if fz, ok := zone(&plan.Zones[i]); ok {
			f.byMark[plan.Zones[i].Mark] = append(f.byMark[plan.Zones[i].Mark], fz)
			if plan.Zones[i].EgressTag == model.OutboundDirect {
				f.direct = append(f.direct, fz)
			}
		}
	}
	for _, r := range plan.RoutedZones(pbr.Options{}) {
		if fz, ok := zone(&r.Zone); ok {
			f.routed[r.Zone.EgressTag] = append(f.routed[r.Zone.EgressTag], fz)
		}
	}
	return f
}

// of is the list a kernel-carried flow belongs to, or the candidates when the plan alone cannot tell.
func (f *flowLists) of(c *Conn) []string {
	if f == nil {
		return nil
	}
	dst, err := netip.ParseAddr(c.Dst)
	if err != nil {
		return nil
	}
	dst = dst.Unmap()
	src, _ := netip.ParseAddr(c.Src)
	var zones []flowZone
	if mark := c.Mark & f.mask; mark != 0 {
		zones = f.byMark[mark]
	} else if c.tunnelMark != 0 {
		zones = f.byMark[c.tunnelMark]
	} else if id := holder(f.direct, src, dst); id != "" && c.Exit == model.OutboundDirect {
		return []string{id} // its mark replaced by the core's (tunnelOf)
	} else {
		zones = f.routed[c.Exit]
	}
	if id := holder(zones, src, dst); id != "" {
		return []string{id}
	}
	var maybe []string
	for i := range zones {
		if zones[i].open && zones[i].appliesTo(src) {
			maybe = append(maybe, zones[i].id)
		}
	}
	return maybe
}

// holder is the list whose own addresses hold dst: the last of the zones, as the kernel's rules run in
// this order and each match replaces the mark.
func holder(zones []flowZone, src, dst netip.Addr) string {
	for i := len(zones) - 1; i >= 0; i-- {
		z := &zones[i]
		in := z.v4
		if dst.Is6() {
			in = z.v6
		}
		if z.appliesTo(src) && prefixListHas(in, dst) {
			return z.id
		}
	}
	return ""
}

// holds reports that a list routed with this mark names the flow's destination.
func (f *flowLists) holds(mark uint32, c *Conn) bool {
	if f == nil {
		return false
	}
	dst, err := netip.ParseAddr(c.Dst)
	if err != nil {
		return false
	}
	src, _ := netip.ParseAddr(c.Src)
	return holder(f.byMark[mark], src, dst.Unmap()) != ""
}

func (z *flowZone) appliesTo(src netip.Addr) bool {
	if len(z.src) == 0 || !src.IsValid() {
		return true
	}
	for _, p := range z.src {
		if p.Contains(src.Unmap()) {
			return !z.except
		}
	}
	return z.except
}

// prefixListHas looks an address up in a list sorted by address whose prefixes do not overlap: only the
// last one that starts at or before it can hold it.
func prefixListHas(list []string, a netip.Addr) bool {
	parse := func(s string) (netip.Prefix, bool) {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p, true
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(ip, ip.BitLen()), true
	}
	i := sort.Search(len(list), func(i int) bool {
		p, ok := parse(list[i])
		return ok && a.Less(p.Addr())
	})
	if i == 0 {
		return false
	}
	p, ok := parse(list[i-1])
	return ok && p.Contains(a)
}

// coreFlow is what the core says of one flow it carries.
type coreFlow struct {
	id   string // its connection id, to close it by
	list string // the routing list whose rule matched, "" for another rule
	host string // the name the device asked for
}

// coreFlows indexes the core's connections by client "ip:port" (flowKey).
func coreFlows(conns []clash.Conn) map[string]coreFlow {
	out := make(map[string]coreFlow, len(conns))
	for i := range conns {
		m := conns[i].Metadata
		if m.SourceIP == "" || m.SourcePort == "" {
			continue
		}
		out[flowKey(m.SourceIP, m.SourcePort)] = coreFlow{id: conns[i].ID, list: listOfCoreConn(&conns[i]), host: m.Host}
	}
	return out
}

// nameFlows adds to each row what only the core or the installed plan knows: the list, the name and
// the core's id.
func nameFlows(conns []Conn, core map[string]coreFlow, kernel *flowLists) {
	for i := range conns {
		c := &conns[i]
		if c.Sport > 0 {
			if fl, ok := core[c.coreClient()]; ok {
				c.CoreID, c.Host = fl.id, fl.host
				if fl.list != "" {
					c.Lists = []string{fl.list}
				}
				continue
			}
		}
		// Carried by the core, which does not know it any more: its mark names no list.
		if c.Exit == traceExitCore || c.Exit == traceExitRouter {
			continue
		}
		c.Lists = kernel.of(c)
	}
}

// demoFlows is a small made-up connection table over the demo's own lists, so the Dashboard's live
// connections can be seen without a router.
func demoFlows(lists []model.RoutingList) (conns []Conn, clients []*clientAgg, exits map[string]int64) {
	exits = map[string]int64{}
	devices := []*clientAgg{{IP: "192.168.77.23", Name: "laptop"}, {IP: "192.168.77.31", Name: "phone"}}
	add := func(c Conn, dev int) {
		c.Proto, c.State, c.Dport, c.Src = "tcp", "ESTABLISHED", 443, devices[dev].IP
		conns = append(conns, c)
		exits[c.Exit] += c.UpBytes + c.DownBytes
		devices[dev].UpBytes += c.UpBytes
		devices[dev].DownBytes += c.DownBytes
		devices[dev].Conns++
	}
	n := 0
	for i := range lists {
		l := &lists[i]
		if !l.Enabled || l.Outbound == model.OutboundBlock || n == 4 {
			continue
		}
		n++
		add(Conn{Dst: "203.0.113." + string(rune('4'+n)) + "0", Host: "site" + string(rune('0'+n)) + ".example", Exit: l.Outbound,
			Lists: []string{l.ID}, UpBytes: int64(n) * 310_000, DownBytes: int64(9-n) * 7_400_000}, n%2)
	}
	add(Conn{Dst: "198.51.100.77", Exit: model.OutboundDirect, UpBytes: 120_000, DownBytes: 2_900_000}, 0)
	sort.Slice(devices, func(i, j int) bool { return devices[i].DownBytes > devices[j].DownBytes })
	return conns, devices, exits
}
