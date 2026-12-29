package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os/exec"
	"strings"

	"wayhop/internal/nativedns"
)

// The DNS half of the routing switch (routingswitch.go). On KeeneticOS the DNS page can write the
// upstream chain of the dnsmasq that answers the LAN (dnschain.go, nativedns/chain.go), and its rows
// are bound to WayHop's tunnels (`server=IP@nwg1`). The tunnels stay up while routing is off, so a
// chain left in place kept every lookup of the household going through them: routing was off, DNS
// was not.
//
//   - Off: the rows are read back from the file and kept in the routing-off record, which reaches the
//     disk before anything is removed, like the rest of the record. Then the chain is restored: the
//     router's own upstreams go back into its main config (ChainHost.Restore, verified, rolled back
//     on failure). A chain already restored by an earlier pass keeps the rows the record holds.
//   - On: the kept rows are written again with ChainHost.Apply, after the committed configuration is
//     back (a row may name WayHop's own resolver, which only answers then), and before the record is
//     cleared. A failure is handled as every other failure of switching on: what was restored is
//     removed again and routing stays off with the reason, the rows still kept.
//
// The chain guard (chainGuardTick) leaves dnsmasq alone while routing is off, and the DNS page's
// write is refused then: it would bind DNS to the tunnels again. Everything else WayHop does to DNS
// goes with the parts routingswitch.go removes: see the audit in the routing-off notes.

// dnsChainHere reports whether this router has a DNS-page chain the switch has to handle.
func (s *Server) dnsChainHere() bool {
	return !s.config().Demo && s.dnsPlatform() == "keenetic"
}

// keepDNSChain is the chain the record should keep: the one in force now when WayHop wrote it, else
// the one an earlier pass kept (the chain is restored by then). err says a chain of WayHop's is in
// force but could not be read back; it is restored all the same, and switching on cannot put it back.
func (s *Server) keepDNSChain(prev []nativedns.ChainRow) ([]nativedns.ChainRow, error) {
	if !s.dnsChainHere() {
		return prev, nil
	}
	host := s.chainHost()
	if !host.Managed() {
		return prev, nil
	}
	rows, err := host.Rows()
	if err != nil {
		return prev, fmt.Errorf("the DNS page's upstream chain could not be read back, so switching routing on will not put it back: %w", err)
	}
	if rows == nil {
		return prev, nil
	}
	return rows, nil
}

// removeDNSChain puts the router's own dnsmasq upstreams back when WayHop's chain is in force.
func (s *Server) removeDNSChain(ctx context.Context) error {
	if !s.dnsChainHere() {
		return nil
	}
	host := s.chainHost()
	if !host.Managed() {
		return nil
	}
	rep := host.Restore(ctx)
	if !rep.OK {
		return fmt.Errorf("the DNS page's upstream chain: the router's own dnsmasq upstreams could not be put back: %s", rep.Error)
	}
	log.Printf("routing: the DNS page's upstream chain was set aside; dnsmasq asks the router's own upstreams")
	return nil
}

// restoreDNSChain writes a kept chain again. Caller holds applyMu.
func (s *Server) restoreDNSChain(ctx context.Context, rows []nativedns.ChainRow) error {
	return s.restoreDNSChainFor(ctx, rows, nil)
}

// restoreDNSChainFor is restoreDNSChain for the revision rev runs, before the record names it (an Apply
// switching routing on from the off state); nil is the record's own. Caller holds applyMu.
func (s *Server) restoreDNSChainFor(ctx context.Context, rows []nativedns.ChainRow, rev *appliedRevision) error {
	if len(rows) == 0 || !s.dnsChainHere() {
		return nil
	}
	if rev == nil {
		rev = s.committedRevision()
	}
	kept := len(rows)
	keptBound := 0
	for _, r := range rows {
		if r.Iface != "" {
			keptBound++
		}
	}
	rows = s.liveChainRows(rows, rev)
	leftBound := 0
	for _, r := range rows {
		if r.Iface != "" {
			leftBound++
		}
	}
	if keptBound > 0 && leftBound == 0 {
		// Said where the operator reads it, not only in the log: lookups that went through a tunnel now
		// go through the provider in plain text until the DNS page's chain is written again.
		s.alert("⚠️ WayHop: routing is on, but none of the tunnels the DNS page's upstream chain used is up, so those upstreams are left out; DNS lookups go through the provider until you save the DNS page's chain again.")
	}
	if len(rows) == 0 {
		log.Printf("routing: the DNS page's upstream chain stays aside: the configuration switched on no longer runs the resolver or the tunnels its rows use")
		return nil
	}
	if len(rows) < kept {
		log.Printf("routing: %d of the DNS page's %d kept upstreams are left out: the configuration switched on no longer runs the resolver or the tunnel they use", kept-len(rows), kept)
	}
	// A row may name WayHop's own resolver on loopback. With a core that is the core's DNS inbound,
	// which the converge just started; on a plan without one it is the native resolver, which its loop
	// starts only once the switch is cleared. The chain's trial asks it now.
	s.reconcileNativeResolverFor(rev, true)
	rep := s.chainHost().Apply(ctx, rows)
	if !rep.OK {
		return fmt.Errorf("the DNS page's upstream chain could not be written again: %s", rep.Error)
	}
	log.Printf("routing: the DNS page's upstream chain is back in force (%d rows)", len(rows))
	return nil
}

// liveChainRows is the part of a kept chain the configuration rev switches on can still serve, as
// restoreDNSForwardFor judges the OpenWrt forward: a loopback row on WayHop's resolver port only when
// rev answers there, a row bound to an interface only when that interface exists. A row the trial
// would find dead made the whole switch fail and routing stay off. Other rows (a plain upstream, the
// router's own https-dns-proxy on loopback) are WayHop's to keep as they were.
func (s *Server) liveChainRows(rows []nativedns.ChainRow, rev *appliedRevision) []nativedns.ChainRow {
	served := 0
	ours := map[int]bool{}
	if p := s.config().Ports.DNS; p > 0 {
		ours[p] = true
	}
	if rev != nil && rev.Desired != nil {
		served = servedDNSPort(rev.Desired.Config, rev.Desired.Profile)
		if p := rev.Desired.Config.Ports.DNS; p > 0 {
			ours[p] = true
		}
	}
	// A bound row whose interface is absent right now is kept when another bound row is up: the chain's
	// trial passes on that one, and dnsmasq picks the interface up when it appears. Dropping it (an
	// Apply from off that is still recreating the tunnel) wrote a chain without it for good, and with the
	// last bound row gone every lookup left in plain text by the provider.
	liveBound := false
	for _, r := range rows {
		if r.Iface != "" && s.ifindex(r.Iface) != 0 {
			liveBound = true
			break
		}
	}
	out := make([]nativedns.ChainRow, 0, len(rows))
	for _, r := range rows {
		if ip := net.ParseIP(r.Address); ip != nil && ip.IsLoopback() && ours[r.Port] && r.Port != served {
			continue
		}
		if r.Iface != "" && !liveBound && s.ifindex(r.Iface) == 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}

// withDNSChain is off with its kept chain replaced.
func withDNSChain(off *routingOffRecord, rows []nativedns.ChainRow) *routingOffRecord {
	next := *off
	next.DNSChain = rows
	return &next
}

// removeRoutingAndDNS is removeRouting followed by the DNS chain's removal and, on OpenWrt, setting
// dnsmasq's forward to WayHop's resolver aside; failures are joined. held is removeRouting's: the
// kill-switched lists stay blocked.
func (s *Server) removeRoutingAndDNS(ctx context.Context, ops applyExecOps, revs ...*appliedRevision) (held bool, err error) {
	held, err = removeRouting(ctx, ops, revs...)
	return held, errors.Join(err, s.removeDNSChain(ctx), s.removeDNSForward(ctx))
}

// The OpenWrt half (nativedns/openwrt_aside.go). WayHop does not write OpenWrt's dnsmasq, but the
// DNS page's remedy for "devices do not ask WayHop's resolver" (dns.serve_clients.not_wired) has the
// operator forward it to 127.0.0.1#<ports.dns> and ignore the resolv file. Routing off stops the core
// and the native resolver, so that forward then pointed at nothing and every lookup in the house
// failed, after a reboot into the off state too. Routing off turns WayHop's DNS off with it, as on
// KeeneticOS:
//
//   - Off: the forward is read back and kept in the routing-off record (DNSForward), which reaches the
//     disk first; then it is removed from dnsmasq, noresolv goes off when nothing else was left to
//     forward to, and dnsmasq restarts on the router's own upstreams. A forward already set aside by
//     an earlier pass keeps what the record holds. The boot pass (reassertRoutingOff) does the same.
//   - On: after the committed configuration is back (and WayHop's resolver with it), the forward is
//     put back, unless the configuration switched on no longer serves clients on that port: a forward
//     to a port nothing answers would be the outage again, so it stays aside and the log says so.

// dnsForwardHere reports whether this router has an OpenWrt dnsmasq the switch has to handle.
func (s *Server) dnsForwardHere() bool {
	return !s.config().Demo && s.dnsPlatform() == "openwrt"
}

// runDNSForwardCmds runs uci argument lists in order. A `uci -q` step may fail (the value is already
// gone); any other failure reverts the uncommitted dhcp changes and stops.
func (s *Server) runDNSForwardCmds(cmds [][]string) error {
	run := s.dnsRunner()
	for _, c := range cmds {
		out, err := run(c[0], c[1:]...)
		if err != nil && !(len(c) > 1 && c[1] == "-q") {
			_, _ = run("uci", "revert", "dhcp")
			return fmt.Errorf("%s: %w: %s", strings.Join(c, " "), err, strings.TrimSpace(out))
		}
	}
	return nil
}

// keepDNSForward is the forward the record should keep: the one in force now, else the one an earlier
// pass kept. err says dnsmasq could not be read; nothing is set aside then.
func (s *Server) keepDNSForward(prev *nativedns.OpenWrtForward) (*nativedns.OpenWrtForward, error) {
	if !s.dnsForwardHere() {
		return prev, nil
	}
	dhcp, err := s.dnsRunner()("uci", "show", "dhcp")
	if errors.Is(err, exec.ErrNotFound) {
		return prev, nil // no uci: no dnsmasq configuration WayHop could have been pointed at
	}
	if err != nil {
		return prev, fmt.Errorf("dnsmasq's configuration could not be read, so a forward to WayHop's resolver could not be set aside: %w", err)
	}
	f, ok := nativedns.ReadOpenWrtForward(dhcp, s.config().Ports.DNS)
	if !ok {
		return prev, nil
	}
	return &f, nil
}

// removeDNSForward sets dnsmasq's forward to WayHop's resolver aside when it is in force.
func (s *Server) removeDNSForward(ctx context.Context) error {
	if !s.dnsForwardHere() {
		return nil
	}
	// WayHop's own forward goes with its resolver and comes back by itself (routerdns.go).
	if err := s.dropRouterDNS(ctx); err != nil {
		return err
	}
	dhcp, err := s.dnsRunner()("uci", "show", "dhcp")
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("dnsmasq's configuration could not be read, so its forward to WayHop's resolver may still be in force: %w", err)
	}
	f, ok := nativedns.ReadOpenWrtForward(dhcp, s.config().Ports.DNS)
	if !ok {
		return nil
	}
	cmds, err := f.SetAsideCmds()
	if err == nil {
		err = s.runDNSForwardCmds(cmds)
	}
	if err != nil {
		return fmt.Errorf("dnsmasq still forwards to WayHop's resolver, which does not answer with routing off: %w", err)
	}
	log.Printf("routing: dnsmasq's forward to WayHop's resolver (%s) was set aside; dnsmasq asks the router's own upstreams", strings.Join(f.Servers, ", "))
	return nil
}

// restoreDNSForwardFor puts a kept forward back for the revision rev runs (nil: the record's own).
// Caller holds applyMu.
func (s *Server) restoreDNSForwardFor(_ context.Context, f *nativedns.OpenWrtForward, rev *appliedRevision) error {
	if f == nil || !s.dnsForwardHere() {
		return nil
	}
	if rev == nil {
		rev = s.committedRevision()
	}
	if rev == nil || rev.Desired == nil || servedDNSPort(rev.Desired.Config, rev.Desired.Profile) != f.Port {
		log.Printf("routing: dnsmasq's forward to WayHop's resolver (%s) stays aside: the configuration switched on does not answer there", strings.Join(f.Servers, ", "))
		return nil
	}
	// With a core its DNS inbound answers on the port; on a plan without one the native resolver
	// does, which its loop starts only once the switch is cleared. Start it before dnsmasq asks it.
	s.reconcileNativeResolverFor(rev, true)
	dhcp, err := s.dnsRunner()("uci", "show", "dhcp")
	if err != nil {
		return fmt.Errorf("dnsmasq's forward to WayHop's resolver could not be put back: %w", err)
	}
	cmds, err := f.PutBackCmds(nativedns.OpenWrtServers(dhcp))
	if err == nil {
		err = s.runDNSForwardCmds(cmds)
	}
	if err != nil {
		return fmt.Errorf("dnsmasq's forward to WayHop's resolver could not be put back: %w", err)
	}
	log.Printf("routing: dnsmasq forwards to WayHop's resolver again (%s)", strings.Join(f.Servers, ", "))
	return nil
}

// withDNSForward is off with its kept forward replaced.
func withDNSForward(off *routingOffRecord, f *nativedns.OpenWrtForward) *routingOffRecord {
	next := *off
	next.DNSForward = f
	return &next
}
