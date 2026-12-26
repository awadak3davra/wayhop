package server

import (
	"slices"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/pbr"
)

// A live connection names the routing list that sent it to its exit: from the plan's own addresses when
// one list holds the destination, else every list of that exit that could have.
func TestAConnectionNamesItsRoutingList(t *testing.T) {
	const nl, direct = uint32(0x20000), uint32(0x10000)
	lists := []model.RoutingList{{ID: "nets"}, {ID: "names"}, {ID: "feed"}, {ID: "kids"}, {ID: "bank"}}
	plan := &pbr.Plan{Mask: 0x00ff0000, Zones: []pbr.Zone{
		{Name: pbr.ListZoneName("nets"), EgressTag: "nl", Mark: nl, V4: []string{"198.51.100.0/26", "198.51.100.128/25", "203.0.113.9"}, V6: []string{"2001:db8:1::/48"}},
		{Name: pbr.ListZoneName("names"), EgressTag: "nl", Mark: nl, Domains: []string{"site.example"}},
		{Name: pbr.ListZoneName("feed"), EgressTag: "nl", Mark: nl, RemoteList: "feed"},
		{Name: pbr.ListZoneName("kids"), EgressTag: "nl", Mark: nl, SrcV4: []string{"192.168.77.40"}},
		{Name: pbr.ListZoneName("bank"), EgressTag: "direct", Mark: direct, V4: []string{"203.0.113.64/26"}},
		{Name: "rule_1", EgressTag: "nl", Mark: nl, V4: []string{"203.0.113.200/32"}},
	}}
	// A list limited to some devices has a zone for those told by MAC and one for those told by address,
	// and a second list of the same name in nft's alphabet a number at the end.
	lists = append(lists, model.RoutingList{ID: "tv"}, model.RoutingList{ID: "a-b"}, model.RoutingList{ID: "a_b"})
	const de = uint32(0x30000)
	plan.Zones = append(plan.Zones,
		pbr.Zone{Name: pbr.ListZoneNames("tv")[1], EgressTag: "de", Mark: de, SrcMAC: []string{"02:00:00:00:00:01"}, V4: []string{"192.0.2.0/25"}},
		pbr.Zone{Name: pbr.ListZoneNames("tv")[2], EgressTag: "de", Mark: de, SrcV4: []string{"192.168.77.41"}, V4: []string{"192.0.2.0/25"}},
		pbr.Zone{Name: pbr.ListZoneName("a-b"), EgressTag: "de", Mark: de, V4: []string{"198.18.0.0/16"}},
		pbr.Zone{Name: pbr.ListZoneName("a_b") + "_2", EgressTag: "de", Mark: de, V4: []string{"198.18.5.0/24"}},
	)
	f := newFlowLists(plan, lists)
	for _, c := range []struct {
		src, dst string
		mark     uint32
		want     []string
	}{
		{"192.168.77.20", "198.51.100.10", nl, []string{"nets"}},
		{"192.168.77.20", "198.51.100.200", nl | 0x2023, []string{"nets"}}, // bits outside the mask are not WayHop's
		{"192.168.77.20", "203.0.113.9", nl, []string{"nets"}},
		{"fd00::2", "2001:db8:1::5", nl, []string{"nets"}},
		{"192.168.77.20", "198.51.100.100", nl, []string{"names", "feed"}}, // in the gap between the two prefixes
		{"192.168.77.40", "198.51.100.100", nl, []string{"names", "feed", "kids"}},
		{"192.168.77.20", "203.0.113.70", direct, []string{"bank"}},
		{"192.168.77.20", "198.51.100.10", direct, nil},
		{"192.168.77.20", "198.51.100.10", 0, nil},
		{"192.168.77.41", "192.0.2.5", de, []string{"tv"}},
		{"192.168.77.20", "198.18.9.1", de, []string{"a-b"}},
		{"192.168.77.20", "198.18.5.1", de, []string{"a_b"}}, // in both: the later rule replaces the mark
		{"192.168.77.20", "not an address", nl, nil},
	} {
		if got := f.of(&Conn{Src: c.src, Dst: c.dst, Mark: c.mark, Exit: "nl"}); !slices.Equal(got, c.want) {
			t.Errorf("%s -> %s mark %#x: %v, want %v", c.src, c.dst, c.mark, got, c.want)
		}
	}
	if newFlowLists(nil, lists).of(&Conn{Dst: "198.51.100.10"}) != nil {
		t.Error("without a plan there is no list to name")
	}
}

// The core's own word wins over the mark, which for a flow it carries says nothing.
func TestACoreFlowTakesItsListFromTheCore(t *testing.T) {
	plan := &pbr.Plan{Mask: 0x00ff0000, Zones: []pbr.Zone{{Name: pbr.ListZoneName("bank"), EgressTag: "direct", Mark: 0x10000, V4: []string{"198.51.100.0/24"}}}}
	kernel := newFlowLists(plan, []model.RoutingList{{ID: "bank"}})
	conns := []Conn{
		{Src: "192.168.77.20", Sport: 5000, Dst: "198.51.100.1", Mark: 0x10000, Exit: "nl"},
		{Src: "192.168.77.20", Sport: 5001, Dst: "198.51.100.1", Mark: 0x10000, Exit: "nl"},
		{Src: "192.168.77.20", Sport: 5002, Dst: "198.51.100.1", Mark: 0x10000, Exit: traceExitCore},
		{Src: "192.168.77.20", Sport: 5003, Dst: "198.51.100.1", Mark: 0x10000, Exit: "direct"},
	}
	nameFlows(conns, map[string]coreFlow{"192.168.77.20:5000": {id: "a1", list: "video", host: "site.example"}, "192.168.77.20:5001": {id: "a2"}}, kernel)
	if !slices.Equal(conns[0].Lists, []string{"video"}) || conns[0].Host != "site.example" || conns[0].CoreID != "a1" {
		t.Errorf("a flow the core matched: %+v", conns[0])
	}
	if conns[1].Lists != nil || conns[2].Lists != nil {
		t.Errorf("a flow the core carries took a list from its mark: %+v %+v", conns[1], conns[2])
	}
	if !slices.Equal(conns[3].Lists, []string{"bank"}) {
		t.Errorf("a flow the kernel carries: %+v", conns[3])
	}
}

// The demo shows connections with their lists, all of which exist in its profile.
func TestTheDemoHasConnectionsWithLists(t *testing.T) {
	lists := []model.RoutingList{{ID: "a", Enabled: true, Outbound: "nl"}, {ID: "b", Enabled: true, Outbound: model.OutboundBlock}, {ID: "c", Outbound: "nl"}}
	conns, clients, exits := demoFlows(lists)
	if len(conns) != 2 || !slices.Equal(conns[0].Lists, []string{"a"}) || conns[1].Lists != nil || len(clients) != 2 || exits["nl"] == 0 || exits["direct"] == 0 {
		t.Fatalf("conns %+v clients %+v exits %v", conns, clients, exits)
	}
}

// UDP the core lets past in hybrid mode carries the core's mark over WayHop's. The tunnel's own address, given
// by the masquerade, says which exit took it; it read as "direct".
func TestAFlowWithTheCoresMarkIsNamedByItsTunnel(t *testing.T) {
	plan := &pbr.Plan{Mask: 0x00ff0000, Egresses: []pbr.Egress{
		{Tag: "direct", Kind: pbr.EgressWAN, Mark: 0x10000, Table: 254},
		{Tag: "auto", Kind: pbr.EgressInterface, Iface: "awg1", Mark: 0x20000, Table: 151},
		{Tag: "nl", Kind: pbr.EgressInterface, Iface: "awg1", Mark: 0x30000, Table: 152},
	}, Zones: []pbr.Zone{
		{Name: pbr.ListZoneName("video"), EgressTag: "nl", Mark: 0x30000, V4: []string{"198.51.100.0/24"}},
		{Name: pbr.ListZoneName("names"), EgressTag: "auto", Mark: 0x20000, Domains: []string{"site.example"}},
		{Name: pbr.ListZoneName("bank"), EgressTag: "direct", Mark: 0x10000, V4: []string{"192.0.2.0/24"}},
	}}
	lists := newFlowLists(plan, []model.RoutingList{{ID: "video"}, {ID: "names"}, {ID: "bank"}})
	labels := traceLabels{mask: plan.Mask, coreMark: 0x2023, markExit: markExitResolverFrom(plan, nil), lists: lists,
		localIface: localIfaceFrom(map[string]string{"192.168.77.1": "br-lan", "10.77.0.2": "awg1", "203.0.113.2": "wan"}),
		ifaceMarks: map[string][]uint32{"awg1": {0x20000, 0x30000}}}
	for _, c := range []struct {
		name, dst, reply string
		mark             uint32
		exit             string
		lists            []string
	}{
		{"a list's address", "198.51.100.7", "10.77.0.2", 0x2024, "nl", []string{"video"}},
		{"a name's address", "203.0.113.70", "10.77.0.2", 0x2024, "auto", []string{"names"}},
		{"by the provider", "203.0.113.70", "203.0.113.2", 0x2024, "direct", nil},
		{"a direct list's address", "192.0.2.9", "203.0.113.2", 0x2024, "direct", []string{"bank"}},
		{"not translated", "203.0.113.70", "192.168.77.20", 0x2024, "direct", nil},
		{"marked by WayHop", "198.51.100.7", "10.77.0.2", 0x32024, "nl", []string{"video"}},
	} {
		conns := []Conn{{Proto: "udp", Src: "192.168.77.20", Dst: c.dst, ReplySrc: c.dst, replyDst: c.reply, Mark: c.mark}}
		conns[0].Exit = labels.exitOf(&conns[0])
		nameFlows(conns, nil, lists)
		if conns[0].Exit != c.exit || !slices.Equal(conns[0].Lists, c.lists) {
			t.Errorf("%s: exit %q lists %v, want %q %v", c.name, conns[0].Exit, conns[0].Lists, c.exit, c.lists)
		}
	}
}
