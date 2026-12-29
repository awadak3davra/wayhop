package generator

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"wayhop/internal/model"
)

// ownWaysProfile has a list for each kind of way out, and FakeIP answers for the home devices.
func ownWaysProfile() *model.Profile {
	p := &model.Profile{
		Endpoints: []model.Endpoint{
			{ID: "nl", Engine: model.EngineExternal, Params: map[string]any{"interface": "awg0"}, Enabled: true},
			{ID: "de", Engine: model.EngineExternal, Params: map[string]any{"interface": "awg1"}, Enabled: true},
			{ID: "bye", Engine: model.EngineByeDPI, Enabled: true},
			{ID: "far", Engine: model.EngineSingBox, Protocol: model.ProtoSOCKS, Server: "192.0.2.9", Port: 1080, Enabled: true},
		},
		Groups: []model.Group{
			{ID: "kernel", Type: model.GroupURLTest, Members: []string{"nl", "de"}},
			{ID: "nested", Type: model.GroupFallback, Members: []string{"kernel", "bye"}},
			{ID: "mixed", Type: model.GroupURLTest, Members: []string{"nl", "far"}},
		},
		DNS: &model.DNSSettings{Enabled: true, FakeIP: true, IndependentCache: true, Final: "up",
			Servers: []model.DNSServer{
				{Tag: "up", Type: "udp", Server: "192.0.2.53", Enabled: true},
				{Tag: "fake", Type: "fakeip", Inet4Range: "198.18.0.0/15", Enabled: true},
			},
			Rules: []model.DNSRule{{ID: "all", QueryType: []string{"A", "AAAA"}, Server: "fake"}}},
	}
	for _, out := range []string{model.OutboundDirect, "nl", "bye", "far", "kernel", "nested", "mixed"} {
		p.RoutingLists = append(p.RoutingLists, model.RoutingList{ID: "l-" + out, Manual: []string{out + ".example"}, Outbound: out, Enabled: true})
	}
	return p
}

// guardedOutbounds are the ways out whose rule comes right after a lookup and a refusal of the same match.
func guardedOutbounds(t *testing.T, route map[string]any) map[string]bool {
	t.Helper()
	rules, _ := route["rules"].([]map[string]any)
	got := map[string]bool{}
	for i, r := range rules {
		if r["action"] != "route" {
			continue
		}
		out := asStr(r["outbound"])
		if got[out] = false; i < 2 || rules[i-2]["action"] != "resolve" {
			continue
		}
		match := map[string]any{}
		for k, v := range r {
			if k != "action" && k != "outbound" {
				match[k] = v
			}
		}
		look := map[string]any{"action": "resolve", "server": "up"}
		for k, v := range match {
			look[k] = v
		}
		refuse := map[string]any{"type": "logical", "mode": "and", "action": "reject",
			"rules": []map[string]any{match, {"ip_cidr": ownAddresses}}}
		if !reflect.DeepEqual(rules[i-2], look) || !reflect.DeepEqual(rules[i-1], refuse) {
			t.Errorf("%s: %v, %v before %v", out, rules[i-2], rules[i-1], r)
		}
		got[out] = true
	}
	return got
}

func TestFakeIPDoesNotLeadToTheRouterItself(t *testing.T) {
	gen := func(p *model.Profile, o Options) map[string]any {
		t.Helper()
		o.MixedPort, o.CoreVersion = 1080, "1.13.13"
		res, err := Generate(p, o)
		if err != nil {
			t.Fatal(err)
		}
		return res.Config["route"].(map[string]any)
	}
	last := func(route map[string]any) (a, b map[string]any) {
		rules := route["rules"].([]map[string]any)
		return rules[len(rules)-2], rules[len(rules)-1]
	}
	look, refuse := map[string]any{"action": "resolve", "server": "up"}, map[string]any{"ip_cidr": ownAddresses, "action": "reject"}

	route := gen(ownWaysProfile(), Options{TunEnabled: true})
	want := map[string]bool{model.OutboundDirect: true, "nl": true, "bye": true, "kernel": true, "nested": true, "far": false, "mixed": false}
	if got := guardedOutbounds(t, route); !reflect.DeepEqual(got, want) {
		t.Errorf("guarded %v, want %v", got, want)
	}
	if a, b := last(route); !reflect.DeepEqual(a, look) || !reflect.DeepEqual(b, refuse) {
		t.Errorf("before the direct final: %v, %v", a, b)
	}

	// A tunnel's far end looks the rest up, and what is blocked needs no address: no question is asked here.
	p := ownWaysProfile()
	for _, out := range []string{"far", "mixed", model.OutboundBlock} {
		p.Rules = []model.Rule{{ID: "rest", Default: true, Outbound: out}}
		if a, b := last(gen(p, Options{TunEnabled: true})); reflect.DeepEqual(a, look) || reflect.DeepEqual(b, refuse) || reflect.DeepEqual(a, refuse) {
			t.Errorf("before a final to %s: %v, %v", out, a, b)
		}
	}
	p.Rules[0].Outbound = "nl"
	if a, b := last(gen(p, Options{TunEnabled: true})); !reflect.DeepEqual(a, look) || !reflect.DeepEqual(b, refuse) {
		t.Errorf("before a final to a tunnel of the kernel: %v, %v", a, b)
	}

	// No FakeIP (switched off, or no TUN to bring the connections): the devices connect to addresses.
	p = ownWaysProfile()
	p.DNS.Servers, p.DNS.Rules = p.DNS.Servers[:1], nil
	for name, route := range map[string]map[string]any{"no FakeIP": gen(p, Options{TunEnabled: true}), "no TUN": gen(ownWaysProfile(), Options{})} {
		forEachObject(route["rules"], func(r map[string]any) {
			if r["action"] == "resolve" {
				t.Errorf("%s: %v", name, r)
			}
		})
	}
}

// An override may replace the DNS servers: the lookups must then name one that is there.
func TestFakeIPLookupsFollowAnOverride(t *testing.T) {
	for _, c := range []struct{ override, want string }{
		{`{"route":{"default_domain_resolver":{"server":"mine"}},"dns":{"servers":[{"type":"udp","tag":"mine","server":"192.0.2.54"}],"final":"mine","rules":[]}}`, "mine"},
		{`{"route":{"default_domain_resolver":null}}`, ""},
		{`{"log":{"level":"error"}}`, "up"},
	} {
		res, err := Generate(ownWaysProfile(), Options{MixedPort: 1080, TunEnabled: true, CoreVersion: "1.13.13", CoreOverride: c.override})
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		forEachObject(res.Config["route"].(map[string]any)["rules"], func(r map[string]any) {
			if r["action"] != "resolve" {
				return
			}
			n++
			if got, named := r["server"]; asStr(got) != c.want || named != (c.want != "") {
				t.Errorf("%s: a lookup at %v, want %q", c.override, got, c.want)
			}
		})
		if n != 6 {
			t.Errorf("%s: %d lookups, want 6", c.override, n)
		}
	}
}

// TestFakeIPRouterItselfSingBoxRuntime asks a real core for names whose address is the router's own, on
// every way out the router dials itself. The TUN is a proxy inbound here: it gives the core the same thing
// a FakeIP connection does, a name.
func TestFakeIPRouterItselfSingBoxRuntime(t *testing.T) {
	bin := os.Getenv("WR_SINGBOX")
	if bin == "" {
		t.Skip("WR_SINGBOX not set")
	}
	port := func() int {
		for { // below the range outgoing connections take theirs from
			p := 10000 + rand.IntN(20000)
			if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p)); err == nil {
				_ = l.Close()
				return p
			}
		}
	}
	// The service the router keeps for itself, and a program in ByeDPI's place that notes what it is asked for.
	inside, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "inside") })}
	go func() { _ = srv.Serve(inside) }()
	defer srv.Close()
	insidePort := inside.Addr().(*net.TCPAddr).Port
	bye, asked := noteSOCKS(t)

	for _, c := range []struct {
		addr    [4]byte
		refused bool
	}{{[4]byte{127, 0, 0, 1}, true}, {[4]byte{127, 9, 9, 9}, true}, {[4]byte{0, 0, 0, 0}, true}, {[4]byte{192, 0, 2, 77}, false}} {
		up, _ := fakeDNS(t, c.addr)
		p := ownWaysProfile()
		in := port()
		res, err := Generate(p, Options{MixedPort: port(), TunEnabled: true, CoreVersion: singboxVersionOf(t, bin), CacheFile: filepath.Join(t.TempDir(), "cache.db")})
		if err != nil {
			t.Fatal(err)
		}
		res.Config["inbounds"] = []map[string]any{{"type": "mixed", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": in}}
		s := byTag(res.Config["dns"].(map[string]any)["servers"])["up"]
		s["server"], s["server_port"] = "127.0.0.1", up
		byTag(res.Config["outbounds"])["bye"]["server_port"] = bye
		b, _ := json.Marshal(res.Config)
		file := filepath.Join(t.TempDir(), "run.json")
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		var log strings.Builder
		cmd := exec.CommandContext(ctx, bin, "run", "-c", file)
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		proxy := fmt.Sprintf("127.0.0.1:%d", in)
		for range 100 {
			if l, err := net.Dial("tcp", proxy); err == nil {
				_ = l.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if c.refused {
			for _, name := range []string{"direct", "nl", "bye", "kernel", "nested", "of-no-list"} {
				if got := throughProxy(proxy, fmt.Sprintf("%s.example:%d", name, insidePort)); strings.Contains(got, "inside") {
					t.Errorf("%v: %s.example led to the router itself", c.addr, name)
				}
			}
		} else {
			_ = throughProxy(proxy, fmt.Sprintf("bye.example:%d", insidePort))
		}
		select {
		case got := <-asked:
			if want := fmt.Sprintf("192.0.2.77:%d", insidePort); c.refused || got != want {
				t.Errorf("%v: ByeDPI was asked for %s", c.addr, got)
			}
		case <-time.After(100 * time.Millisecond):
			if !c.refused {
				t.Errorf("a name at %v never reached ByeDPI", c.addr)
			}
		}
		cancel()
		_ = cmd.Wait()
		if t.Failed() {
			t.Log(log.String())
			return
		}
	}
}

// throughProxy asks an HTTP proxy for host:port and returns what came back.
func throughProxy(proxy, target string) string {
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		return err.Error()
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		return fmt.Sprint(err)
	}
	_, _ = fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	b, _ := io.ReadAll(r)
	return string(b)
}

// noteSOCKS is a SOCKS5 server that notes the destination of each connection and refuses it.
func noteSOCKS(t *testing.T) (port int, asked chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	asked = make(chan string, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			b := make([]byte, 262)
			if _, err := io.ReadFull(c, b[:2]); err == nil {
				_, _ = io.ReadFull(c, b[:b[1]])
				_, _ = c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, b[:5]); err == nil {
					n, host := 3, "" // what is left of an IPv4 address
					if b[3] == 3 {
						n = int(b[4])
					} else {
						host = string(b[4:5])
					}
					rest := make([]byte, n+2)
					_, _ = io.ReadFull(c, rest)
					if host += string(rest[:n]); b[3] == 1 {
						host = net.IP(host).String()
					}
					asked <- net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(rest[n:])))
				}
				_, _ = c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0})
			}
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, asked
}
