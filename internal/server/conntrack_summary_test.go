package server

import (
	"fmt"
	"strings"
	"testing"

	"wayhop/internal/clash"
)

// conntrackSummary must cap the returned rows to the maxRows HEAVIEST flows (bytes-descending)
// while the per-exit and per-client totals still account for EVERY flow, and it must join DHCP
// lease names. Also checks the bounded path never drops a heavy flow that arrives late.
func TestConntrackSummaryBounded(t *testing.T) {
	const n = 20
	markExit := func(m uint32) string {
		if m == 0 {
			return "wan"
		}
		return "tun"
	}
	leases := map[string]string{"192.168.50.10": "laptop"}

	var b strings.Builder
	var wantTotalBytes int64
	for i := 1; i <= n; i++ {
		up := int64(i * 100) // flow i is heavier than flow i-1, so the top-N are the highest i
		src := "192.168.50.10"
		if i%2 == 0 {
			src = "192.168.1.20"
		}
		mark := 0
		if i%3 == 0 {
			mark = 196608
		}
		// original tuple (up bytes) then reply tuple (0 down bytes)
		fmt.Fprintf(&b, "ipv4 2 tcp 6 100 ESTABLISHED src=%s dst=8.8.8.8 sport=%d dport=443 packets=1 bytes=%d "+
			"src=8.8.8.8 dst=%s sport=443 dport=%d packets=1 bytes=0 mark=%d zone=0 use=2\n",
			src, 40000+i, up, src, 40000+i, mark)
		wantTotalBytes += up
	}

	const maxRows = 5
	conns, total, exits, clients := conntrackSummary(b.String(), traceLabels{markExit: markExit}, leases, maxRows)

	if total != n {
		t.Fatalf("total = %d, want %d (pre-cap count)", total, n)
	}
	if len(conns) != maxRows {
		t.Fatalf("conns len = %d, want %d (capped)", len(conns), maxRows)
	}
	// The five heaviest flows are i=20..16 → 2000,1900,1800,1700,1600, descending.
	wantTop := []int64{2000, 1900, 1800, 1700, 1600}
	for i, c := range conns {
		if got := c.UpBytes + c.DownBytes; got != wantTop[i] {
			t.Errorf("conns[%d] bytes = %d, want %d", i, got, wantTop[i])
		}
	}

	// Per-exit totals must reflect ALL flows, not just the retained top-N.
	var exitSum int64
	for _, v := range exits {
		exitSum += v
	}
	if exitSum != wantTotalBytes {
		t.Errorf("exit totals sum = %d, want %d (all flows)", exitSum, wantTotalBytes)
	}
	if _, ok := exits["wan"]; !ok {
		t.Error("expected a wan exit bucket")
	}

	// Per-client aggregates reflect ALL flows, bytes-descending, with the lease name joined.
	if len(clients) != 2 {
		t.Fatalf("clients = %d, want 2", len(clients))
	}
	var cliSum int64
	for _, c := range clients {
		cliSum += c.UpBytes + c.DownBytes
	}
	if cliSum != wantTotalBytes {
		t.Errorf("client totals sum = %d, want %d (all flows)", cliSum, wantTotalBytes)
	}
	if clients[0].UpBytes+clients[0].DownBytes < clients[1].UpBytes+clients[1].DownBytes {
		t.Error("clients not sorted bytes-descending")
	}
	named := false
	for _, c := range clients {
		if c.IP == "192.168.50.10" && c.Name == "laptop" {
			named = true
		}
	}
	if !named {
		t.Error("DHCP lease name 'laptop' was not joined onto its client")
	}
}

// The Dashboard labels a flow the core terminates by the core's own route, as the trace does
// (connLabels): not "direct" by its mark. The core is asked once, and only when such a flow is in the
// table; without its answer the flow reads "core".
func TestConntrackSummaryCoreTerminatedExit(t *testing.T) {
	markExit := func(m uint32) string {
		if m == 0x00020000 {
			return "awg2"
		}
		return "direct"
	}
	local := localIfaceFrom(map[string]string{"192.168.77.1": "br-lan"})
	row := func(src string, sport int, dst, replySrc string, mark, bytes int) string {
		return fmt.Sprintf("ipv4 2 tcp 6 100 ESTABLISHED src=%s dst=%s sport=%d dport=443 packets=1 bytes=%d "+
			"src=%s dst=%s sport=7890 dport=%d packets=1 bytes=0 mark=%d zone=0 use=2\n", src, dst, sport, bytes, replySrc, src, sport, mark)
	}
	table := row("192.168.77.50", 51000, "198.51.100.80", "127.0.0.1", 0x00010000, 300) + // redirected, routed to awg-eu
		row("192.168.77.51", 52000, "198.51.100.81", "192.168.77.1", 0, 200) + // redirected, the core lists it no more
		row("192.168.77.52", 53000, "198.51.100.82", "198.51.100.82", 0x00020000, 100) // kernel-routed (pinned)
	asked := 0
	labels := traceLabels{markExit: markExit, localIface: local, coreFetch: func() map[string]string {
		asked++
		return coreRoutes([]clash.Conn{{Chains: []string{"awg-eu"}, Metadata: clash.ConnMeta{SourceIP: "192.168.77.50", SourcePort: "51000"}}})
	}}
	conns, _, exits, _ := conntrackSummary(table, labels, nil, 80)
	got := map[string]string{}
	for _, c := range conns {
		got[c.Dst] = c.Exit
	}
	if got["198.51.100.80"] != "awg-eu" || got["198.51.100.81"] != traceExitCore || got["198.51.100.82"] != "awg2" {
		t.Errorf("exits per flow %v", got)
	}
	if exits["awg-eu"] != 300 || exits[traceExitCore] != 200 || exits["awg2"] != 100 || exits["direct"] != 0 {
		t.Errorf("exit totals %v", exits)
	}
	if asked != 1 {
		t.Errorf("the core was asked %d times, want once", asked)
	}
	asked = 0
	labels.coreRoute = nil
	labels.coreFetch = func() map[string]string { asked++; return nil }
	_, _, _, _ = conntrackSummary(row("192.168.77.52", 53000, "198.51.100.82", "198.51.100.82", 0x00020000, 100), labels, nil, 80)
	if asked != 0 {
		t.Error("the core was asked for a table with no flow it terminates")
	}
}

// UDP the guard gave a port of its own on the way into the core's TUN is found by the port the core knows,
// and a flow the provider's NAT gave another port by the client's.
func TestConntrackFindsTheCoreFlowByThePortTheCoreKnows(t *testing.T) {
	const line = "ipv4 2 udp 17 27 src=192.168.77.50 dst=198.51.100.70 sport=55509 dport=443 packets=1 bytes=9 " +
		"src=198.51.100.70 dst=%s sport=443 dport=%d packets=1 bytes=9 mark=8227 zone=0 use=2\n"
	for _, c := range []struct {
		dst  string
		port int
		want string
	}{{"192.168.77.50", 16742, "192.168.77.50:16742"}, {"192.168.77.50", 55509, "192.168.77.50:55509"}, {"203.0.113.2", 1024, "192.168.77.50:55509"}} {
		var got []Conn
		parseConntrackInto(fmt.Sprintf(line, c.dst, c.port), func(f Conn) { got = append(got, f) })
		if len(got) != 1 || got[0].coreClient() != c.want || got[0].Sport != 55509 {
			t.Errorf("reply to %s:%d: %+v, want the core's client %s", c.dst, c.port, got, c.want)
		}
		labels := traceLabels{markExit: func(uint32) string { return "direct" }, coreMark: 8227,
			coreRoute: map[string]string{c.want: "vless-nl"}}
		if exit := labels.exitOf(&got[0]); exit != "vless-nl" {
			t.Errorf("reply to %s:%d: exit %q", c.dst, c.port, exit)
		}
	}
}

// Under maxRows, every flow is returned, still bytes-descending; empty input yields a non-nil
// empty slice (marshals to [] not null).
func TestConntrackSummaryUnderCapAndEmpty(t *testing.T) {
	markExit := func(uint32) string { return "wan" }
	sample := "ipv4 2 tcp 6 100 ESTABLISHED src=192.168.1.5 dst=1.1.1.1 sport=5 dport=443 packets=1 bytes=500 src=1.1.1.1 dst=192.168.1.5 sport=443 dport=5 packets=1 bytes=100 mark=0 zone=0 use=2\n" +
		"ipv4 2 udp 17 30 src=192.168.1.6 dst=2.2.2.2 sport=6 dport=53 packets=1 bytes=50 src=2.2.2.2 dst=192.168.1.6 sport=53 dport=6 packets=1 bytes=900 mark=0 zone=0 use=2\n"
	conns, total, _, clients := conntrackSummary(sample, traceLabels{markExit: markExit}, nil, 80)
	if total != 2 || len(conns) != 2 {
		t.Fatalf("total=%d conns=%d, want 2/2", total, len(conns))
	}
	// udp flow has 950 total > tcp's 600, so it must sort first.
	if conns[0].UpBytes+conns[0].DownBytes != 950 {
		t.Errorf("conns[0] total = %d, want 950 (heaviest first)", conns[0].UpBytes+conns[0].DownBytes)
	}
	if len(clients) != 2 {
		t.Errorf("clients = %d, want 2", len(clients))
	}

	empty, total0, _, cl0 := conntrackSummary("", traceLabels{markExit: markExit}, nil, 80)
	if total0 != 0 {
		t.Errorf("empty total = %d, want 0", total0)
	}
	if empty == nil {
		t.Error("conns must be a non-nil empty slice (marshals to [] not null)")
	}
	if cl0 == nil {
		t.Error("clients must be a non-nil empty slice")
	}
}
