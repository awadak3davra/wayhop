package plugin

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"wayhop/internal/awg"
	"wayhop/internal/util"
)

// A server on a home connection changes its address, and its DuckDNS name follows. The tunnel looked the name
// up once and called the old address until somebody restarted it. It is moved once the server is silent, with
// the interface kept; while the server answers, or its name still gives the address in use, nothing is touched.
func TestAWGFollowsAMovedServer(t *testing.T) {
	home := awgus_endpoint("home")
	home.Server = "home.example.test"
	iface := util.AWGIface("home")
	key := normalizeWGKey(str(home.Params, "peer_public_key"))
	raw, _ := base64.StdEncoding.DecodeString(key)
	for _, c := range []struct {
		name  string
		probe awg.Probe
	}{{"amneziawg-go", awg.Probe{Kernel: awg.GenNone, TUN: true}}, {"kernel module", awg.Probe{Kernel: awg.Gen2, TUN: true}}} {
		t.Run(c.name, func(t *testing.T) {
			m, u, _, calls := awgpeers_rig(t, c.probe)
			answer := []netip.Addr{netip.MustParseAddr("192.0.2.9")}
			asked := 0
			m.awgLookup = func(context.Context, string) ([]netip.Addr, error) { asked++; return answer, nil }
			// says is the tunnel's own account of its server.
			says := func(at string, shake time.Time) {
				sec := int64(0)
				if !shake.IsZero() {
					sec = shake.Unix()
				}
				u.mu.Lock()
				u.snap = awg.Snapshot{Peers: [][]awg.KV{{{Key: "public_key", Value: fmt.Sprintf("%x", raw)}, {Key: "endpoint", Value: at},
					{Key: "last_handshake_time_sec", Value: fmt.Sprint(sec)}, {Key: "rx_bytes", Value: "148"}}}}
				u.mu.Unlock()
				dump := "priv\tpub\t51820\toff\n" + strings.Join([]string{key, "(none)", at, "0.0.0.0/0", fmt.Sprint(sec), "148", "0", "20"}, "\t") + "\n"
				if err := os.WriteFile(m.binDir+"/dump", []byte(dump), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			told := func() int {
				if c.name == "amneziawg-go" {
					return len(u.told())
				}
				return strings.Count(strings.Join(calls(), "\n"), "conf ")
			}
			// pass is the minute between two looks.
			pass := func() {
				t.Helper()
				p := m.procs["home"]
				for range awgFollowTicks {
					m.Supervise()
				}
				for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					m.mu.Lock()
					busy := p.looking
					m.mu.Unlock()
					if !busy {
						return
					}
					if time.Now().After(end) {
						t.Fatal("the look did not end")
					}
				}
			}
			m.Sync([]Spec{{ID: "home", Endpoint: home}})
			if told() != 1 || asked != 1 {
				t.Fatalf("the start told the tunnel %d times and asked %d times", told(), asked)
			}
			answer = []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}
			says("192.0.2.9:51820", time.Now().Add(-time.Minute))
			if pass(); told() != 1 || asked != 1 {
				t.Errorf("a server that answers: told %d times, asked %d times", told(), asked)
			}
			if at, rx, ok := m.LastHandshake(context.Background(), "home"); !ok || rx != 148 || time.Since(at).Round(time.Minute) != time.Minute {
				t.Errorf("its last handshake reads %v, %d bytes, %v, want a minute ago and 148", at, rx, ok)
			}
			if _, _, ok := m.LastHandshake(context.Background(), "other"); ok {
				t.Error("a tunnel WayHop does not run has a handshake")
			}
			says("192.0.2.9:51820", time.Time{})
			if at, _, ok := m.LastHandshake(context.Background(), "home"); !ok || !at.IsZero() {
				t.Errorf("a server that never answered reads %v %v", at, ok)
			}
			says("192.0.2.11:40000", time.Now().Add(-time.Hour))
			if pass(); told() != 1 || asked != 2 {
				t.Errorf("a silent server at an address its name still gives: told %d times, asked %d times", told(), asked)
			}
			says("192.0.2.9:51820", time.Now().Add(-time.Hour))
			if pass(); told() != 2 {
				t.Fatalf("a silent server that moved: told %d times", told())
			}
			if c.name == "amneziawg-go" {
				if got := u.told()[1]; !strings.HasPrefix(got, "endpoint=192.0.2.10:51820 ") {
					t.Errorf("amneziawg-go was told %q", got)
				}
			} else if got := calls()[len(calls())-1]; !strings.HasPrefix(got, "awg addconf Endpoint = 192.0.2.10:51820;") {
				t.Errorf("awg was called with %q", got)
			}
			if n := strings.Count(strings.Join(calls(), "\n"), "ip link del "+iface); n != 1 {
				t.Errorf("the interface was removed %d times, want once, before it was made", n)
			}
		})
	}
}
