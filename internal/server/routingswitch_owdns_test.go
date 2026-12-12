package server

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"wayhop/internal/model"
	"wayhop/internal/nativedns"
)

// owUCI is OpenWrt's dhcp config as uci holds it: a committed and a staged copy of the first dnsmasq
// section's server list and noresolv, and dnsmasq's restarts. It answers the commands the routing
// switch runs through the DNS runner and nothing else.
type owUCI struct {
	mu                sync.Mutex
	servers, staged   []string
	noresolv, stNoRes bool
	restarts          int
	failCommit        bool
	cmds              []string
}

func (u *owUCI) run(name string, args ...string) (string, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.cmds = append(u.cmds, name+" "+strings.Join(args, " "))
	if name == "/etc/init.d/dnsmasq" {
		u.restarts++
		return "", nil
	}
	if name != "uci" {
		return "", errors.New("unexpected command " + name)
	}
	if len(args) > 0 && args[0] == "-q" {
		args = args[1:]
	}
	opt := "dhcp.lan_dns.server"
	switch {
	case len(args) == 2 && args[0] == "show" && args[1] == "dhcp":
		var b strings.Builder
		b.WriteString("dhcp.lan_dns=dnsmasq\n")
		if len(u.staged) > 0 {
			b.WriteString("dhcp.lan_dns.server=")
			for i, v := range u.staged {
				if i > 0 {
					b.WriteString(" ")
				}
				b.WriteString("'" + v + "'")
			}
			b.WriteString("\n")
		}
		if u.stNoRes {
			b.WriteString("dhcp.lan_dns.noresolv='1'\n")
		}
		b.WriteString("dhcp.lan=dhcp\ndhcp.lan.interface='lan'\n")
		return b.String(), nil
	case len(args) == 2 && args[0] == "del_list" && strings.HasPrefix(args[1], opt+"="):
		v := strings.TrimPrefix(args[1], opt+"=")
		i := slices.Index(u.staged, v)
		if i < 0 {
			return "", errors.New("not found")
		}
		u.staged = slices.Delete(u.staged, i, i+1)
	case len(args) == 2 && args[0] == "add_list" && strings.HasPrefix(args[1], opt+"="):
		u.staged = append(u.staged, strings.TrimPrefix(args[1], opt+"="))
	case len(args) == 2 && args[0] == "delete" && args[1] == opt:
		u.staged = nil
	case len(args) == 2 && args[0] == "set" && strings.HasPrefix(args[1], "dhcp.lan_dns.noresolv="):
		u.stNoRes = strings.HasSuffix(args[1], "=1")
	case len(args) == 2 && args[0] == "commit" && args[1] == "dhcp":
		if u.failCommit {
			return "uci: I/O error", errors.New("exit status 1")
		}
		u.servers, u.noresolv = slices.Clone(u.staged), u.stNoRes
	case len(args) == 2 && args[0] == "revert" && args[1] == "dhcp":
		u.staged, u.stNoRes = slices.Clone(u.servers), u.noresolv
	default:
		return "", errors.New("unexpected uci " + strings.Join(args, " "))
	}
	return "", nil
}

func (u *owUCI) state() ([]string, bool, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.servers), u.noresolv, u.restarts
}

// owRoutingDNSServer is the routing-switch server on an OpenWrt router whose dnsmasq follows the
// not_wired remedy: it forwards to WayHop's resolver and ignores the resolv file. The committed
// revision serves clients on ports.dns.
func owRoutingDNSServer(t *testing.T, servers []string, noresolv bool) (*Server, *applytest_ops, *owUCI) {
	t.Helper()
	s, fake, _ := routingtest_server(t)
	u := &owUCI{servers: servers, staged: slices.Clone(servers), noresolv: noresolv, stNoRes: noresolv}
	s.dnsPlatformOf = func() string { return "openwrt" }
	s.dnsRunnerOf = u.run
	committed := s.committedRevision()
	rev := *committed
	rev.Desired = &appliedDesired{Config: *s.cfg, Profile: model.Profile{DNS: &model.DNSSettings{Enabled: true, ServeClients: true}}}
	s.recordApplied(true, &rev)
	fake.reset()
	return s, fake, u
}

func owForward(s *Server) string { return "127.0.0.1#" + strconv.Itoa(s.cfg.Ports.DNS) }

// Off sets the forward aside (dnsmasq back on the resolv file) after it reached the record on disk;
// on puts it back in its old place and restores noresolv. Routing off means the router resolves on
// its own, not that every lookup fails.
func TestRoutingOffSetsOpenWrtDnsmasqForwardAsideAndOnPutsItBack(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, nil, true)
	fwd := owForward(s)
	u.servers, u.staged = []string{fwd, "/lan.example/192.0.2.53"}, []string{fwd, "/lan.example/192.0.2.53"}
	before, _, _ := u.state()

	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switch off: %v", err)
	}
	servers, noresolv, restarts := u.state()
	if slices.Contains(servers, fwd) || noresolv || restarts != 1 {
		t.Fatalf("routing off: servers=%v noresolv=%v restarts=%d, want the forward gone and the resolv file read", servers, noresolv, restarts)
	}
	if !slices.Contains(servers, "/lan.example/192.0.2.53") {
		t.Fatalf("a split-DNS entry is the operator's and must stay: %v", servers)
	}
	off := s.routingOffRecord()
	if off == nil || off.DNSForward == nil || !slices.Equal(off.DNSForward.Servers, []string{fwd}) || !off.DNSForward.NoResolv {
		t.Fatalf("record = %+v", off)
	}
	// A daemon restarted while off still knows the forward.
	if fresh := (&Server{cfg: s.cfg, applyStateDir: s.applyStateDir}); fresh.routingOffRecord().DNSForward == nil {
		t.Fatal("the kept forward did not reach the disk")
	}
	// Off again keeps what it kept, with nothing in force to read it from.
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatalf("switch off again: %v", err)
	}
	if off := s.routingOffRecord(); off.DNSForward == nil || !off.DNSForward.NoResolv {
		t.Fatalf("a second off lost the kept forward: %+v", off.DNSForward)
	}

	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatalf("switch on: %v", err)
	}
	servers, noresolv, _ = u.state()
	if !slices.Equal(servers, before) || !noresolv {
		t.Fatalf("routing on: servers=%v noresolv=%v, want %v and noresolv back", servers, noresolv, before)
	}
	if s.routingIsOff() {
		t.Fatal("still off")
	}
}

// A reboot into the off state: the boot pass finds the forward in force (dnsmasq's config was never
// changed, or was put back by hand) and sets it aside; the record keeps it for switching on.
func TestReassertRoutingOffSetsAsideAnOpenWrtForwardFoundInForce(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, nil, true)
	fwd := owForward(s)
	s.publishRoutingOff(&routingOffRecord{At: 1, By: routingByPanel, Rev: "committed-rev"}, true)
	u.servers, u.staged = []string{fwd}, []string{fwd}
	if err := s.reassertRoutingOff(context.Background()); err != nil {
		t.Fatalf("reassert: %v", err)
	}
	servers, noresolv, restarts := u.state()
	if len(servers) != 0 || noresolv || restarts != 1 {
		t.Fatalf("after boot into off: servers=%v noresolv=%v restarts=%d", servers, noresolv, restarts)
	}
	if off := s.routingOffRecord(); off.DNSForward == nil || !off.DNSForward.NoResolv || off.Error != "" {
		t.Fatalf("record = %+v", off)
	}
	// The next boot finds nothing in force and keeps the record as it is.
	if err := s.reassertRoutingOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, _, restarts := u.state(); restarts != 1 {
		t.Fatalf("dnsmasq restarted with nothing to set aside: %d", restarts)
	}
	if s.routingOffRecord().DNSForward == nil {
		t.Fatal("the kept forward was lost")
	}
}

// Another upstream beside the forward: the router still resolves, so noresolv is the operator's and
// stays.
func TestRoutingOffKeepsNoResolvWhenAnotherUpstreamRemains(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, nil, true)
	fwd := owForward(s)
	u.servers, u.staged = []string{fwd, "9.9.9.9"}, []string{fwd, "9.9.9.9"}
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	servers, noresolv, _ := u.state()
	if !slices.Equal(servers, []string{"9.9.9.9"}) || !noresolv {
		t.Fatalf("servers=%v noresolv=%v", servers, noresolv)
	}
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if servers, noresolv, _ := u.state(); !slices.Equal(servers, []string{fwd, "9.9.9.9"}) || !noresolv {
		t.Fatalf("on: servers=%v noresolv=%v", servers, noresolv)
	}
}

// Nothing forwards to WayHop's port: dnsmasq is not touched and nothing is kept.
func TestRoutingOffWithoutAnOpenWrtForwardTouchesNoDNS(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, []string{"127.0.0.1#5053", "9.9.9.9"}, true)
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if _, _, restarts := u.state(); restarts != 0 || s.routingOffRecord().DNSForward != nil {
		t.Fatalf("restarts=%d record=%+v", restarts, s.routingOffRecord())
	}
}

// A set-aside that cannot be committed is reported like any other part of the removal; the staged
// change is reverted and the boot pass retries.
func TestRoutingOffReportsAFailedOpenWrtSetAside(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, nil, true)
	fwd := owForward(s)
	u.servers, u.staged = []string{fwd}, []string{fwd}
	u.failCommit = true
	_, err := s.setRouting(context.Background(), false, routingByPanel)
	if err == nil || err.Code != routingCodeIncomplete || !strings.Contains(err.Detail, "still forwards") {
		t.Fatalf("err = %+v", err)
	}
	if u.staged[0] != fwd {
		t.Fatalf("the staged change was not reverted: %v", u.staged)
	}
	if off := s.routingOffRecord(); off == nil || off.DNSForward == nil || off.Error == "" {
		t.Fatalf("record = %+v", off)
	}
	u.failCommit = false
	if err := s.reassertRoutingOff(context.Background()); err != nil {
		t.Fatal(err)
	}
	if servers, _, _ := u.state(); len(servers) != 0 || s.routingOffRecord().Error != "" {
		t.Fatalf("servers=%v record=%+v", servers, s.routingOffRecord())
	}
}

// Switching on a configuration that no longer answers on the port leaves the forward aside: putting
// it back would be the outage again.
func TestRoutingOnLeavesTheForwardAsideWhenNothingAnswersThere(t *testing.T) {
	s, _, u := owRoutingDNSServer(t, nil, true)
	fwd := owForward(s)
	u.servers, u.staged = []string{fwd}, []string{fwd}
	if _, err := s.setRouting(context.Background(), false, routingByPanel); err != nil {
		t.Fatal(err)
	}
	committed := *s.committedRevision()
	committed.Desired = &appliedDesired{Config: *s.cfg, Profile: model.Profile{}}
	s.recordApplied(true, &committed)
	if _, err := s.setRouting(context.Background(), true, routingByPanel); err != nil {
		t.Fatal(err)
	}
	if servers, noresolv, _ := u.state(); len(servers) != 0 || noresolv {
		t.Fatalf("servers=%v noresolv=%v", servers, noresolv)
	}
}

// No uci on the host (a developer machine, a non-OpenWrt router misdetected): nothing to set aside.
func TestKeepDNSForwardWithoutUCI(t *testing.T) {
	s, _, _ := owRoutingDNSServer(t, nil, false)
	s.dnsRunnerOf = func(string, ...string) (string, error) { return "", exec.ErrNotFound }
	if f, err := s.keepDNSForward(nil); f != nil || err != nil {
		t.Fatalf("f=%v err=%v", f, err)
	}
	if err := s.removeDNSForward(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestReadOpenWrtForward(t *testing.T) {
	dhcp := "dhcp.@dnsmasq[0]=dnsmasq\ndhcp.@dnsmasq[0].server='127.0.0.1#5354' '::1#5354' '127.0.0.1#5353' '/x/127.0.0.1#5354' '127.0.0.1#5354@lo'\ndhcp.@dnsmasq[0].noresolv='1'\n"
	f, ok := nativedns.ReadOpenWrtForward(dhcp, 5354)
	if !ok || f.Section != "@dnsmasq[0]" || !slices.Equal(f.Servers, []string{"127.0.0.1#5354", "::1#5354"}) || f.NoResolv {
		t.Fatalf("f=%+v ok=%v (another upstream remains, so noresolv stays)", f, ok)
	}
	if _, ok := nativedns.ReadOpenWrtForward(dhcp, 0); ok {
		t.Fatal("no port: nothing")
	}
	bad := nativedns.OpenWrtForward{Section: "x; reboot", Port: 5354, Servers: []string{"127.0.0.1#5354"}}
	if _, err := bad.SetAsideCmds(); err == nil {
		t.Fatal("a malformed section must not reach uci")
	}
	bad = nativedns.OpenWrtForward{Section: "lan_dns", Port: 5354, Servers: []string{"8.8.8.8"}}
	if _, err := bad.PutBackCmds(nil); err == nil {
		t.Fatal("a kept value that is not WayHop's resolver must not be written back")
	}
}
