package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"wayhop/internal/nativedns"
)

// routingDNSChain is a chain the DNS page wrote: tunnel rows, then the provider as last resort.
var routingDNSChain = []nativedns.ChainRow{{Address: "1.1.1.1", Iface: "nwg1"}, {Address: "1.1.1.1", Iface: "nwg0"}, {Address: "8.8.8.8"}}

// routingDNSHost gives s a KeeneticOS dnsmasq in a temp dir with the DNS page's chain in force. The
// hooks are the test's to change: restoreHook runs at every restart (Restore and Apply both restart).
type routingDNSHost struct {
	host      *nativedns.ChainHost
	restarts  int
	verifyErr error
	trialErr  error
	onRestart func()
}

func routingDNSServer(t *testing.T) (*Server, *applytest_ops, *routingDNSHost) {
	t.Helper()
	s, fake, _ := routingtest_server(t)
	root := t.TempDir()
	confDir := filepath.Join(root, "dnsmasq.d")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h := &routingDNSHost{}
	h.host = &nativedns.ChainHost{
		MainConf:     filepath.Join(root, "dnsmasq.conf"),
		UpstreamConf: filepath.Join(confDir, "00-upstream.conf"),
		ConfDir:      confDir,
		StateDir:     filepath.Join(root, "state"),
		Test:         func(context.Context) (string, error) { return "", nil },
		Restart: func(context.Context) error {
			h.restarts++
			if h.onRestart != nil {
				h.onRestart()
			}
			return nil
		},
		Trial:  func(context.Context, nativedns.ChainRow) error { return h.trialErr },
		Verify: func(context.Context) error { return h.verifyErr },
	}
	if err := os.WriteFile(h.host.MainConf, []byte(chainMainFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	s.chainHostOf = func() nativedns.ChainHost { return *h.host }
	s.dnsPlatformOf = func() string { return "keenetic" }
	s.ifindexOf = func(string) int { return 7 } // the tunnels the rows bind to exist
	if rep := h.host.Apply(context.Background(), routingDNSChain); !rep.OK {
		t.Fatalf("writing the chain: %+v", rep)
	}
	h.restarts = 0
	return s, fake, h
}

func (h *routingDNSHost) main(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.host.MainConf)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (h *routingDNSHost) inForce(t *testing.T) []nativedns.ChainRow {
	t.Helper()
	rows, err := h.host.Rows()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// Off sets the chain aside (the router's own upstreams are back, nothing bound to a tunnel) after the
// rows reached the record on disk; on writes the same rows back and clears the record.
func TestRoutingOffSetsTheDNSChainAsideAndOnWritesItBack(t *testing.T) {
	s, _, h := routingDNSServer(t)
	stateFile := filepath.Join(s.applyStateDir, applyStateFileName)
	keptFirst := false
	h.onRestart = func() {
		raw, _ := os.ReadFile(stateFile)
		keptFirst = strings.Contains(string(raw), `"dns_chain"`) && strings.Contains(string(raw), "nwg1")
	}
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	if !keptFirst {
		t.Fatal("dnsmasq was restarted on its own upstreams before the chain was kept in the record on disk")
	}
	if h.host.Managed() || h.main(t) != chainMainFixture {
		t.Fatalf("the chain is still in force while routing is off: managed=%v main=%q", h.host.Managed(), h.main(t))
	}
	if _, err := os.Stat(h.host.UpstreamConf); !os.IsNotExist(err) {
		t.Fatalf("the chain file is still there: %v", err)
	}
	if off := s.routingOffRecord(); off == nil || !reflect.DeepEqual(off.DNSChain, routingDNSChain) {
		t.Fatalf("record = %+v", off)
	}
	// A daemon restarted while off still knows the chain.
	if fresh := (&Server{cfg: s.cfg, applyStateDir: s.applyStateDir}); !reflect.DeepEqual(fresh.routingOffRecord().DNSChain, routingDNSChain) {
		t.Fatal("the kept chain did not reach the disk")
	}
	// Off again (the retry path) keeps the chain it kept, with nothing in force to read it from.
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switch off again: %v", err)
	}
	if off := s.routingOffRecord(); !reflect.DeepEqual(off.DNSChain, routingDNSChain) {
		t.Fatalf("a second off lost the kept chain: %+v", off.DNSChain)
	}

	h.onRestart = nil
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	if got := h.inForce(t); !reflect.DeepEqual(got, routingDNSChain) {
		t.Fatalf("chain after on = %+v", got)
	}
	if s.routingIsOff() {
		t.Fatal("still off")
	}
}

// Nothing to keep: a router without a chain of WayHop's, and any router that is not KeeneticOS.
func TestRoutingOffWithoutADNSChainTouchesNoDNS(t *testing.T) {
	s, _, h := routingDNSServer(t)
	if rep := h.host.Restore(context.Background()); !rep.OK {
		t.Fatal(rep.Error)
	}
	h.restarts = 0
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if h.restarts != 0 || s.routingOffRecord().DNSChain != nil {
		t.Fatalf("restarts=%d record=%+v", h.restarts, s.routingOffRecord())
	}

	s2, _, h2 := routingDNSServer(t)
	s2.dnsPlatformOf = func() string { return "openwrt" }
	if _, err := s2.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if h2.restarts != 0 || !h2.host.Managed() || s2.routingOffRecord().DNSChain != nil {
		t.Fatal("a non-Keenetic router had its dnsmasq touched")
	}
}

// A restore that fails is reported like any other part, the rows stay kept, and the boot re-assertion
// (reassertRoutingOff) finishes the job.
func TestRoutingOffReportsAFailedDNSRestoreAndReassertFinishesIt(t *testing.T) {
	s, _, h := routingDNSServer(t)
	h.verifyErr = errors.New("no answer")
	_, err := s.setRouting(context.Background(), false, routingByPanel)
	if err == nil || err.Code != routingCodeIncomplete || !strings.Contains(err.Detail, "upstream chain") {
		t.Fatalf("err = %+v", err)
	}
	off := s.routingOffRecord()
	if off == nil || !strings.Contains(off.Error, "upstream chain") || !reflect.DeepEqual(off.DNSChain, routingDNSChain) {
		t.Fatalf("record = %+v", off)
	}
	if !h.host.Managed() {
		t.Fatal("the failed restore did not roll back to the chain (Restore's own contract)")
	}
	h.verifyErr = nil
	if err := s.reassertRoutingOff(context.Background()); err != nil {
		t.Fatalf("reassert: %v", err)
	}
	if h.host.Managed() || s.routingOffRecord().Error != "" {
		t.Fatalf("managed=%v record=%+v", h.host.Managed(), s.routingOffRecord())
	}
}

// A chain that came back while off (written by hand, a backup restored) is kept, then set aside, by
// the boot re-assertion.
func TestReassertRoutingOffKeepsAndRemovesAChainFoundInForce(t *testing.T) {
	s, _, h := routingDNSServer(t)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	other := []nativedns.ChainRow{{Address: "9.9.9.9", Iface: "nwg3"}}
	if rep := h.host.Apply(context.Background(), other); !rep.OK {
		t.Fatal(rep.Error)
	}
	if err := s.reassertRoutingOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if h.host.Managed() || !reflect.DeepEqual(s.routingOffRecord().DNSChain, other) {
		t.Fatalf("managed=%v kept=%+v", h.host.Managed(), s.routingOffRecord().DNSChain)
	}
}

// Switching on whose chain cannot be written stays off, never half way: what was restored is removed
// again, the router keeps its own upstreams, and the chain stays kept for the next try.
func TestRoutingOnWhoseDNSChainFailsStaysOff(t *testing.T) {
	s, fake, h := routingDNSServer(t)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	fake.reset()
	h.trialErr = errors.New("tunnel silent")
	view, err := s.setRouting(context.Background(), true, routingByPanel)
	if err == nil || err.Status != http.StatusInternalServerError || view.Enabled {
		t.Fatalf("view=%+v err=%+v", view, err)
	}
	calls := fake.snapshot()
	if !routingtest_has(calls, "core:ensure_present") || !routingtest_has(calls, "core:ensure_absent") || !routingtest_has(calls, "kernelTeardown") {
		t.Fatalf("what was restored was not removed again: %v", calls)
	}
	off := s.routingOffRecord()
	if off == nil || !strings.Contains(off.Error, "upstream chain") || !reflect.DeepEqual(off.DNSChain, routingDNSChain) {
		t.Fatalf("record = %+v", off)
	}
	if h.host.Managed() || h.main(t) != chainMainFixture {
		t.Fatal("a refused chain left dnsmasq changed")
	}
	h.trialErr = nil
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("second try: %v", err)
	}
	if !reflect.DeepEqual(h.inForce(t), routingDNSChain) {
		t.Fatal("the chain is not back")
	}
}

// The DNS page cannot bind DNS to the tunnels while routing is off; its Restore forgets the kept chain
// so switching on does not write back what the operator took away.
func TestDNSChainPageWhileRoutingIsOff(t *testing.T) {
	s, _, h := routingDNSServer(t)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	w := postJSON(t, s.handleDNSChainSet, map[string]any{"rows": []chainRowReq{{Address: "1.1.1.1"}}, "rev": h.host.Rev()})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "switched off") || h.host.Managed() {
		t.Fatalf("%d %s managed=%v", w.Code, w.Body, h.host.Managed())
	}
	w = postJSON(t, s.handleDNSChainRestore, map[string]any{"rev": h.host.Rev()})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ok":true`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if s.routingOffRecord().DNSChain != nil {
		t.Fatal("the kept chain survived the page's restore")
	}
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if h.host.Managed() {
		t.Fatal("switching on wrote back a chain the operator restored")
	}
}

// While routing is off the guard does not restart dnsmasq for a chain, even one found in force.
func TestChainGuardIdleWhileRoutingIsOff(t *testing.T) {
	s, host, restarts := chainServer(t)
	s.applyStateDir = t.TempDir()
	if rep := host.Apply(context.Background(), []nativedns.ChainRow{{Address: "1.1.1.1", Iface: "nwg1"}}); !rep.OK {
		t.Fatalf("%+v", rep)
	}
	*restarts = 0
	index := 5
	s.ifindexOf = func(string) int { return index }
	seen := map[string]int{}
	s.chainGuardTick(context.Background(), seen)
	s.publishRoutingOff(&routingOffRecord{At: 1, By: routingByPanel}, false)
	index = 9
	s.chainGuardTick(context.Background(), seen)
	if *restarts != 0 {
		t.Fatalf("restarts = %d while routing is off", *restarts)
	}
}

// Switching on writes back only the kept rows the configuration switched on still serves: a loopback
// row on WayHop's resolver port goes when that configuration does not answer there, a row bound to a
// tunnel that is absent goes only when no bound row is up; with nothing left the chain stays aside and
// routing goes on all the same.
func TestRoutingOnLeavesOutKeptDNSRowsNothingServes(t *testing.T) {
	s, _, h := routingDNSServer(t)
	h.host.Probe = func(context.Context, string) error { return nil } // WayHop's resolver, while it ran
	port := s.config().Ports.DNS
	kept := []nativedns.ChainRow{{Address: "127.0.0.1", Port: port}, {Address: "1.1.1.1", Iface: "nwg1"}, {Address: "1.1.1.1", Iface: "nwg0"}, {Address: "8.8.8.8"}}
	if rep := h.host.Apply(context.Background(), kept); !rep.OK {
		t.Fatalf("writing the chain: %+v", rep)
	}
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	// The committed configuration serves no DNS to clients, and nwg1 is gone.
	s.ifindexOf = func(name string) int {
		if name == "nwg1" {
			return 0
		}
		return 7
	}
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	// nwg1 is absent now, but nwg0 is up: nwg1's row stays (dnsmasq picks it up when it appears), so a
	// tunnel being recreated does not lose its upstream for good.
	want := []nativedns.ChainRow{{Address: "1.1.1.1", Iface: "nwg1"}, {Address: "1.1.1.1", Iface: "nwg0"}, {Address: "8.8.8.8"}}
	if got := h.inForce(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("chain after on = %+v, want %+v", got, want)
	}

	// Nothing left: routing goes on and dnsmasq keeps the router's own upstreams.
	only := []nativedns.ChainRow{{Address: "127.0.0.1", Port: port}, {Address: "1.1.1.1", Iface: "nwg1"}}
	if rep := h.host.Apply(context.Background(), only); !rep.OK {
		t.Fatalf("writing the chain: %+v", rep)
	}
	s.ifindexOf = func(string) int { return 7 }
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	s.ifindexOf = func(name string) int {
		if name == "nwg1" {
			return 0
		}
		return 7
	}
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on with no live row: %v", err)
	}
	if s.routingIsOff() {
		t.Fatal("routing stayed off over a chain nothing serves")
	}
	if h.host.Managed() || h.main(t) != chainMainFixture {
		t.Fatal("a chain nothing serves was written back")
	}
}
