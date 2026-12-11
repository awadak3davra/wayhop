package server

import (
	"context"
	"errors"
	"fmt"
	"log"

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

// withDNSChain is off with its kept chain replaced.
func withDNSChain(off *routingOffRecord, rows []nativedns.ChainRow) *routingOffRecord {
	next := *off
	next.DNSChain = rows
	return &next
}

// removeRoutingAndDNS is removeRouting followed by the DNS chain's removal; failures are joined.
func (s *Server) removeRoutingAndDNS(ctx context.Context, ops applyExecOps, revs ...*appliedRevision) error {
	return errors.Join(removeRouting(ctx, ops, revs...), s.removeDNSChain(ctx))
}
