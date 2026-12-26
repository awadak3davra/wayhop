package pbr

import (
	"net/netip"
	"slices"

	"wayhop/internal/model"
)

// yieldMax bounds the prefixes a direct list may grow by for lists without a kill switch: a single address
// taken out of a wide range leaves up to thirty-two pieces, and a large feed over another one would leave
// hundreds of thousands, in nft and in the TUN's exclude.
const yieldMax = 8192

// yieldDirectToCore takes the addresses of a list or rule the core carries (coreAddrs, coreOpen) out of the
// wider ranges of a direct one below it. The plane marks a direct range for the provider and the core's TUN
// leaves it out, so the core never saw those addresses and they left by the provider with everything
// running. Unmarked they reach the core, which goes by the operator's order. A direct range inside one of
// the core's stays an exception, and so does one that stands above it. The result is the direct lists and
// rules that would have grown too much and kept the addresses of those without a kill switch.
func (pl *Plan) yieldDirectToCore(p *model.Profile) (kept []ZoneOrigin) {
	if len(pl.coreAddrs)+len(pl.coreOpen) == 0 {
		return nil
	}
	rank := map[ZoneOrigin]int{} // the core's order: rules, then lists
	for i, r := range p.Rules {
		rank[ZoneOrigin{Kind: ZoneFromRule, ID: r.ID}] = i
	}
	for i, rl := range p.RoutingLists {
		rank[ZoneOrigin{Kind: ZoneFromList, ID: rl.ID}] = len(p.Rules) + i
	}
	above := func(from []Zone, z Zone) (v4, v6 []string) {
		for _, c := range from {
			if rank[c.origin] < rank[z.origin] {
				v4, v6 = append(v4, c.V4...), append(v6, c.V6...)
			}
		}
		return v4, v6
	}
	zones := pl.Zones[:0]
	for _, z := range pl.Zones {
		if (z.EgressTag == model.OutboundDirect || z.EgressTag == "") && !z.SrcScoped && len(z.V4)+len(z.V6) > 0 {
			v4, v6 := above(pl.coreAddrs, z)
			z.V4, z.V6 = withoutInner(z.V4, v4), withoutInner(z.V6, v6)
			v4, v6 = above(pl.coreOpen, z)
			if o4, o6 := withoutInner(z.V4, v4), withoutInner(z.V6, v6); len(o4)+len(o6) <= len(z.V4)+len(z.V6)+yieldMax {
				z.V4, z.V6 = o4, o6
			} else {
				kept = append(kept, z.origin)
			}
			if len(z.V4)+len(z.V6)+len(z.Domains) == 0 && z.RemoteList == "" {
				continue
			}
		}
		zones = append(zones, z)
	}
	pl.Zones = zones
	return kept
}

// overlapping is the prefixes of from that share an address with one of dst, all of them when dst is empty
// (a zone of every destination). An entry that is no address is left out.
func overlapping(from, dst []string) []string {
	// Both may be feeds of tens of thousands: dst is sorted, without the prefixes inside another, so that
	// only the two neighbours of a prefix can share an address with it.
	var sorted, to []netip.Prefix
	for _, c := range dst {
		if q, ok := parseZonePrefix(c); ok {
			sorted = append(sorted, q)
		}
	}
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	for _, q := range sorted {
		if len(to) == 0 || !to[len(to)-1].Overlaps(q) {
			to = append(to, q)
		}
	}
	var out []string
	for _, c := range from {
		q, ok := parseZonePrefix(c)
		if !ok {
			continue
		}
		i, _ := slices.BinarySearchFunc(to, q.Addr(), func(p netip.Prefix, a netip.Addr) int { return p.Addr().Compare(a) })
		if len(dst) == 0 || i < len(to) && to[i].Overlaps(q) || i > 0 && to[i-1].Overlaps(q) {
			out = append(out, q.String())
		}
	}
	return out
}

// withoutInner is the prefixes of from (no two overlap) less those of cut that lie inside one of them.
func withoutInner(from, cut []string) []string {
	if len(from) == 0 || len(cut) == 0 {
		return from
	}
	holders := make(map[netip.Prefix][]netip.Prefix, len(from))
	var length [129]bool // the prefix lengths from has: only they are looked up
	for _, c := range from {
		if q, ok := parseZonePrefix(c); ok {
			holders[q], length[q.Bits()] = nil, true
		}
	}
	hit := false
	for _, c := range cut {
		q, ok := parseZonePrefix(c)
		if !ok {
			continue
		}
		for bits := q.Bits(); bits >= 0; bits-- {
			if !length[bits] {
				continue
			}
			h := netip.PrefixFrom(q.Addr(), bits).Masked()
			if inner, ok := holders[h]; ok {
				holders[h], hit = append(inner, q), true
				break
			}
		}
	}
	if !hit {
		return from
	}
	var out []string
	var split func(h netip.Prefix, inner []netip.Prefix)
	split = func(h netip.Prefix, inner []netip.Prefix) {
		if len(inner) == 0 {
			out = append(out, h.String())
			return
		}
		if slices.Contains(inner, h) {
			return
		}
		lo := netip.PrefixFrom(h.Addr(), h.Bits()+1)
		var in, rest []netip.Prefix
		for _, q := range inner {
			if lo.Contains(q.Addr()) {
				in = append(in, q)
			} else {
				rest = append(rest, q)
			}
		}
		b := h.Addr().AsSlice()
		b[h.Bits()/8] |= 1 << (7 - h.Bits()%8)
		upper, _ := netip.AddrFromSlice(b)
		split(lo, in)
		split(netip.PrefixFrom(upper, h.Bits()+1), rest)
	}
	for h, inner := range holders {
		split(h, inner)
	}
	v4, v6, _ := classifyCIDRs(out)
	return append(v4, v6...)
}
