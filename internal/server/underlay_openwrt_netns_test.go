package server

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"wayhop/internal/underlay"
)

// TestOpenWrtWANNetns runs the Multi-WAN hands against a real kernel: a "router" namespace with two
// provider channels to a "server" namespace, the tunnel server's address behind both. It needs root
// and iproute2, so it runs only with WAYHOP_NETNS=1 (scripts run it as root; nothing outside the two
// namespaces it creates is touched, and they are deleted at the end).
func TestOpenWrtWANNetns(t *testing.T) {
	if os.Getenv("WAYHOP_NETNS") != "1" || os.Geteuid() != 0 {
		t.Skip("set WAYHOP_NETNS=1 and run as root")
	}
	r, sv := fmt.Sprintf("whwan-r%d", os.Getpid()), fmt.Sprintf("whwan-s%d", os.Getpid())
	sh := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v: %s", args, err, out)
		}
		return string(out)
	}
	t.Cleanup(func() {
		_ = exec.Command("ip", "netns", "del", r).Run()
		_ = exec.Command("ip", "netns", "del", sv).Run()
	})
	sh("ip", "netns", "add", r)
	sh("ip", "netns", "add", sv)
	for i, n := range []string{"wan1", "wan2"} {
		peer := "isp" + n[3:]
		sh("ip", "link", "add", n, "netns", r, "type", "veth", "peer", "name", peer, "netns", sv)
		sh("ip", "-n", r, "addr", "add", fmt.Sprintf("10.%d.0.2/24", i+1), "dev", n)
		sh("ip", "-n", sv, "addr", "add", fmt.Sprintf("10.%d.0.1/24", i+1), "dev", peer)
		sh("ip", "-n", r, "link", "set", n, "up")
		sh("ip", "-n", sv, "link", "set", peer, "up")
	}
	sh("ip", "-n", r, "link", "set", "lo", "up")
	sh("ip", "-n", sv, "link", "set", "lo", "up")
	sh("ip", "-n", sv, "addr", "add", "203.0.113.9/32", "dev", "lo")
	sh("ip", "-n", r, "route", "add", "default", "via", "10.1.0.1", "dev", "wan1")
	// netifd's own host route to the server of a tunnel it runs.
	sh("ip", "-n", r, "route", "add", "203.0.113.9/32", "via", "10.1.0.1", "dev", "wan1", "proto", "static")

	dump := `{"interface":[
	 {"interface":"wan","up":true,"proto":"dhcp","l3_device":"wan1","route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.1.0.1","metric":0}]},
	 {"interface":"wwan","up":true,"proto":"qmi","l3_device":"wan2","route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.2.0.1","metric":10}]}]}`
	run := func(ctx context.Context, name string, args ...string) (string, error) {
		if name == "ubus" {
			return dump, nil
		}
		out, err := exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", r, name}, args...)...).CombinedOutput()
		return string(out), err
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	o := wanTestServer(t, &fakeWANRouter{})
	o.run = run
	o.s.wanRun = run
	o.s.wanFIB = func(a netip.Addr) (fibRoute, error) { // readFIBRoute from inside the namespace
		var route fibRoute
		out := sh("ip", "netns", "exec", r, "env", "WAYHOP_FIB_ADDR="+a.String(), exe,
			"-test.run", "^TestReadFIBRouteAsksTheKernel$")
		_, answer, _ := strings.Cut(out, "fib-answer ")
		if _, err := fmt.Sscan(answer, &route.Proto, &route.Dev); err != nil {
			t.Fatalf("the kernel's answer: %q", out)
		}
		return route, nil
	}
	ctx := context.Background()
	via := func() string {
		out := sh("ip", "-n", r, "route", "get", "203.0.113.9")
		f := strings.Fields(out)
		for i := range f {
			if f[i] == "dev" && i+1 < len(f) {
				return f[i+1]
			}
		}
		return out
	}
	txOf := func(dev string) string {
		return strings.TrimSpace(sh("ip", "netns", "exec", r, "cat", "/sys/class/net/"+dev+"/statistics/tx_packets"))
	}

	if dev := via(); dev != "wan1" {
		t.Fatalf("before: server via %s", dev)
	}
	if err := o.Carry(ctx, "wan:wwan"); err != nil {
		t.Fatal(err)
	}
	if dev := via(); dev != "wan2" {
		t.Fatalf("after Carry(wwan): server via %s", dev)
	}
	before := txOf("wan2")
	sh("ip", "netns", "exec", r, "ping", "-c", "2", "-W", "1", "203.0.113.9")
	if txOf("wan2") == before {
		t.Fatal("the server's packets did not leave by wan2")
	}
	if cur, ok := o.Current(ctx); !ok || cur != "wan:wwan" {
		t.Fatalf("Current = %q %v", cur, ok)
	}
	// Everything else still leaves by the router's own default.
	if out := sh("ip", "-n", r, "route", "get", "198.51.100.1"); !strings.Contains(out, "dev wan1") {
		t.Fatalf("other traffic moved: %s", out)
	}
	if err := o.Carry(ctx, "wan:wan"); err != nil {
		t.Fatal(err)
	}
	if dev := via(); dev != "wan1" {
		t.Fatalf("after Carry(wan): server via %s", dev)
	}
	if err := o.Direct(ctx); err != nil {
		t.Fatal(err)
	}
	if out := sh("ip", "-n", r, "route", "show", "proto", "77"); strings.TrimSpace(out) != "" {
		t.Fatalf("a host route was left: %s", out)
	}
	if cur, _ := o.Current(ctx); cur != underlay.Direct {
		t.Fatalf("Current after Direct = %q", cur)
	}
	if out := sh("ip", "-n", r, "route", "show", "203.0.113.9"); !strings.Contains(out, "dev wan1") {
		t.Fatalf("netifd's own route went with ours: %q", out)
	}
	// A channel whose link is gone: the route through it cannot be set, and the change is refused.
	sh("ip", "-n", r, "link", "set", "wan2", "down")
	if err := o.Carry(ctx, "wan:wwan"); err == nil {
		t.Fatal("Carry onto a downed link succeeded")
	}
}
