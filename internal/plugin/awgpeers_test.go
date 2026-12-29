package plugin

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"wayhop/internal/awg"
	"wayhop/internal/model"
	"wayhop/internal/util"
)

// awgpeers_uapi keeps what a fake amneziawg-go was told.
type awgpeers_uapi struct {
	mu   sync.Mutex
	sets [][]awg.KV
	snap awg.Snapshot
	err  error
}

func (u *awgpeers_uapi) Get(context.Context) (awg.Snapshot, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.snap, nil
}
func (u *awgpeers_uapi) Set(_ context.Context, lines []awg.KV) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.err != nil {
		return u.err
	}
	u.sets = append(u.sets, lines)
	return nil
}
func (u *awgpeers_uapi) told() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []string
	for _, s := range u.sets {
		var l []string
		for _, kv := range s {
			if kv.Key != "private_key" && kv.Key != "public_key" {
				l = append(l, kv.Key+"="+kv.Value)
			}
		}
		out = append(out, strings.Join(l, " "))
	}
	return out
}

func awgpeers_mesh() model.Endpoint {
	key := func(b byte) string { return b64Key(b, base64.StdEncoding) }
	return model.Endpoint{ID: "mesh", Engine: model.EngineAmneziaWG, Protocol: model.ProtoAmneziaWG, Server: "192.0.2.1", Port: 51820,
		Params: map[string]any{
			"private_key": key(1), "peer_public_key": key(2), "local_address": []any{"10.8.0.2/32"},
			// As a stored profile gives them: a JSON number is a float64.
			"peers": []any{
				map[string]any{"server": "192.0.2.1", "port": 51820.0, "public_key": key(2), "allowed_ips": []any{"0.0.0.0/0"}},
				map[string]any{"server": "office.example.test", "port": 443.0, "public_key": key(3), "pre_shared_key": key(4),
					"allowed_ips": []any{"10.44.0.7/16", "fd00::5"}, "persistent_keepalive": 15.0},
				map[string]any{"server": "192.0.2.3", "port": 51820.0, "public_key": "not a key", "allowed_ips": []any{"10.30.0.0/16"}},
				map[string]any{"port": 51820.0, "public_key": key(5), "allowed_ips": []any{"10.40.0.0/16"}},
			}}}
}

// Every [Peer] of an imported .conf reaches the tunnel, on amneziawg-go and on the kernel module alike. Only
// the first used to: the networks behind the others were unreachable, and nothing said so.
func TestAWGCallsEveryPeer(t *testing.T) {
	peers := awgPeers(awgpeers_mesh())
	if len(peers) != 2 {
		t.Fatalf("%d peers, want the two that can be called", len(peers))
	}
	awgSettle(peers, map[string]awgAnswer{"192.0.2.1": {addr: netip.MustParseAddr("192.0.2.1")}, "office.example.test": {addr: netip.MustParseAddr("192.0.2.2")}})
	lines, _, err := awgUAPI(awgpeers_mesh(), peers)
	if err != nil {
		t.Fatal(err)
	}
	u := &awgpeers_uapi{sets: [][]awg.KV{lines}}
	want := "replace_peers=true" +
		" endpoint=192.0.2.1:51820 persistent_keepalive_interval=20 replace_allowed_ips=true allowed_ip=0.0.0.0/0" +
		" preshared_key=" + hexKey(4) + " endpoint=192.0.2.2:443 persistent_keepalive_interval=15 replace_allowed_ips=true allowed_ip=10.44.0.0/16 allowed_ip=fd00::5/128"
	if got := u.told()[0]; got != want {
		t.Errorf("UAPI\n%s\nwant\n%s", got, want)
	}
	conf := awgConfig(awgpeers_mesh())
	for _, l := range []string{"Endpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n", "Endpoint = office.example.test:443\nAllowedIPs = 10.44.0.0/16, fd00::5/128\nPersistentKeepalive = 15\n"} {
		if !strings.Contains(conf, l) {
			t.Errorf("the .conf has no %q:\n%s", l, conf)
		}
	}
	// One [Peer], which is what the panel's own form makes, still carries everything.
	one := awgpeers_mesh()
	one.Params["peers"] = one.Params["peers"].([]any)[:1]
	one.Params["peers"].([]any)[0].(map[string]any)["allowed_ips"] = []any{"10.0.0.0/8"}
	if p := awgPeers(one); len(p) != 1 || strings.Join(p[0].allowed, ",") != "0.0.0.0/0" {
		t.Errorf("a single peer became %+v", p)
	}
}

// awgpeers_rig is a manager whose ip and awg are scripts that log their arguments, and whose names are found
// once dns holds them.
func awgpeers_rig(t *testing.T, probe awg.Probe) (m *Manager, u *awgpeers_uapi, dns func(string), calls func() []string) {
	if os.PathSeparator != '/' {
		t.Skip("shell scripts stand in for the tools")
	}
	dir := t.TempDir()
	log := dir + "/calls"
	script := func(name, body string) {
		if err := os.WriteFile(dir+"/"+name, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script("ip", "echo \"ip $*\" >> "+log+"\n[ \"$2\" = get ] && exit 1\nexit 0\n")
	script("awg", "[ $1 = show ] && exec cat "+dir+"/dump\necho \"awg $1 $(grep -E '^(Endpoint|AllowedIPs|PersistentKeepalive)' $3 | tr '\\n' ';')\" >> "+log+"\n")
	script("amneziawg-go", "exec sleep 60\n")
	var mu sync.Mutex
	known := map[string]string{}
	m, u = New(t.TempDir(), dir), &awgpeers_uapi{}
	m.runDir = t.TempDir()
	m.awgProbe = func() awg.Probe { return probe }
	m.awgDial = func(*proc) (awgSocket, error) { return u, nil }
	m.awgPathMTU = func(string, netip.Addr) int { return 1500 }
	m.awgLookup = func(_ context.Context, h string) ([]netip.Addr, error) {
		mu.Lock()
		defer mu.Unlock()
		if a := known[h]; a != "" {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return nil, errors.New("no such host")
	}
	t.Cleanup(m.StopAll)
	return m, u, func(h string) { mu.Lock(); defer mu.Unlock(); known[h] = "192.0.2.9" }, func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

func awgpeers_until(t *testing.T, m *Manager, ok func(Status) bool) Status {
	t.Helper()
	var s Status
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		m.Supervise()
		if s = m.Status()[0]; ok(s) {
			return s
		}
	}
	t.Fatalf("status stayed %+v", s)
	return s
}

// A router that has just started has no DNS yet. The tunnel comes up without its server, so the routes and
// lists that need its interface can be put in place, says why it carries nothing, and is given the server when
// its name is found - with no Apply, and with the interface kept. It used to stay down until the next Apply.
func TestAWGServerNameFoundLater(t *testing.T) {
	late := awgus_endpoint("late")
	late.Server = "late.example.test"
	iface := util.AWGIface("late")
	for _, c := range []struct {
		name  string
		probe awg.Probe
	}{{"amneziawg-go", awg.Probe{Kernel: awg.GenNone, TUN: true}}, {"kernel module", awg.Probe{Kernel: awg.Gen2, TUN: true}}} {
		t.Run(c.name, func(t *testing.T) {
			m, u, dns, calls := awgpeers_rig(t, c.probe)
			m.Sync([]Spec{{ID: "late", Endpoint: late}})
			s := m.Status()[0]
			if s.Running || !strings.Contains(s.Reason, "the server name late.example.test is not found (") {
				t.Fatalf("status %+v", s)
			}
			if !slices.Contains(calls(), "ip link set "+iface+" up") {
				t.Fatalf("no interface for the routes: %q", calls())
			}
			dns("late.example.test")
			if s = awgpeers_until(t, m, func(s Status) bool { return s.Running }); s.Reason != "" {
				t.Errorf("status %+v", s)
			}
			if c.name == "amneziawg-go" {
				told := u.told()
				if len(told) != 2 || strings.Contains(told[0], "endpoint=") || strings.Contains(told[0], "keepalive") {
					t.Fatalf("amneziawg-go was told %q", told)
				}
				if want := "endpoint=192.0.2.9:51820 persistent_keepalive_interval=20 replace_allowed_ips=true allowed_ip=0.0.0.0/0"; told[1] != want {
					t.Errorf("then %q, want %q", told[1], want)
				}
			} else if got := calls(); !slices.Contains(got, "awg setconf AllowedIPs = 0.0.0.0/0;") ||
				!slices.Contains(got, "awg addconf Endpoint = 192.0.2.9:51820;AllowedIPs = 0.0.0.0/0;PersistentKeepalive = 20;") {
				t.Errorf("the tools were called with %q", got)
			}
			n := 0
			for _, l := range calls() {
				if l == "ip link del "+iface {
					n++
				}
			}
			if n != 1 {
				t.Errorf("the interface was removed %d times, want once, before it was made: its routes go with it", n)
			}
		})
	}
}

// With one server of several not found the tunnel runs on the others and says which one is missing; an Apply
// looks for it at once.
func TestAWGOnePeerNotFound(t *testing.T) {
	m, u, dns, _ := awgpeers_rig(t, awg.Probe{Kernel: awg.GenNone, TUN: true})
	spec := []Spec{{ID: "mesh", Endpoint: awgpeers_mesh()}}
	m.Sync(spec)
	if s := m.Status()[0]; !s.Running || s.Reason != "" || !strings.Contains(s.Note, "office.example.test is not found") {
		t.Fatalf("status %+v", s)
	}
	dns("office.example.test")
	m.procs["mesh"].lookedAt = time.Time{}
	m.Sync(spec)
	if s := m.Status()[0]; !s.Running || strings.Contains(s.Note, "not found") || len(u.told()) != 2 {
		t.Errorf("after an Apply: %+v, told %q", s, u.told())
	}
}

// A port that is not one leaves its [Peer] out; cut to 16 bits it would be another server's.
func TestAWGPeerWithAnImpossiblePortIsLeftOut(t *testing.T) {
	for port, want := range map[any]int{51820.0: 2, "65535": 2, 65536.0: 1, "65979": 1, 0.0: 1, -1.0: 1, "x": 1, "": 1} {
		e := awgpeers_mesh()
		e.Params["peers"].([]any)[1].(map[string]any)["port"] = port
		if got := awgPeers(e); len(got) != want || want == 2 && fmt.Sprint(got[1].port) != fmt.Sprint(port) {
			t.Errorf("port %v: %d peers, want %d", port, len(got), want)
		}
	}
}
