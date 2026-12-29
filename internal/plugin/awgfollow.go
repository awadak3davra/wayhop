package plugin

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"log"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// awgQuiet is how long a server may go without a handshake before its name is asked again. A tunnel in
	// use makes one every two minutes; wireguard-tools' reresolve-dns.sh waits as long as this.
	awgQuiet = 135 * time.Second
	// awgFollowTicks are the Supervise ticks between two looks at the handshakes, about a minute.
	awgFollowTicks = 20
)

// awgFollow moves a tunnel to its server's new address. A name is looked up once, when the tunnel comes up,
// and a server at home, on a DuckDNS name, changes its address any night: the tunnel kept calling the old one
// until it was restarted, and was called running. Only a server that is silent is asked about, so a tunnel
// that works costs one local read a minute and no DNS. Called on a Supervise tick with m.mu held; the reading
// and the lookup are made without it.
func (m *Manager) awgFollow(id string, p *proc) {
	if p.follow++; p.follow < awgFollowTicks || p.looking {
		return
	}
	p.follow = 0
	named := slices.DeleteFunc(slices.Clone(p.peers), func(q awgPeer) bool {
		_, err := netip.ParseAddr(strings.Trim(q.host, "[]"))
		return err == nil || !q.addr.IsValid()
	})
	if len(named) == 0 {
		return
	}
	look := m.awgSeen(p)
	p.looking = true
	go func() {
		moved := m.awgMoved(named, look)
		m.mu.Lock()
		defer m.mu.Unlock()
		p.looking = false
		if !m.closed && m.procs[id] == p && len(moved) != 0 {
			m.awgMove(p, moved)
		}
	}()
}

// awgSession is what a tunnel says of one server: where it calls it, and when it last answered.
type awgSession struct {
	at    netip.AddrPort
	shake time.Time
	rx    int64 // bytes received
}

// awgSeen returns the reading of p's sessions by the server's public key. It is prepared with m.mu held and
// made without.
func (m *Manager) awgSeen(p *proc) func(context.Context) (map[string]awgSession, error) {
	if p.binName == "amneziawg-go" {
		sock, err := m.awgDial(p)
		return func(ctx context.Context) (map[string]awgSession, error) {
			if err != nil {
				return nil, err
			}
			snap, err := sock.Get(ctx)
			if err != nil {
				return nil, err
			}
			out := map[string]awgSession{}
			for _, peer := range snap.Peers {
				v := map[string]string{}
				for _, kv := range peer {
					v[kv.Key] = kv.Value
				}
				key, _ := hex.DecodeString(v["public_key"])
				out[base64.StdEncoding.EncodeToString(key)] = awgSessionOf(v["endpoint"], v["last_handshake_time_sec"], v["rx_bytes"])
			}
			return out, nil
		}
	}
	iface := p.iface
	awgBin, _ := m.resolve("awg")
	return func(ctx context.Context) (map[string]awgSession, error) {
		dump, err := exec.CommandContext(ctx, awgBin, "show", iface, "dump").Output()
		if err != nil {
			return nil, err
		}
		out := map[string]awgSession{}
		for _, line := range strings.Split(string(dump), "\n")[1:] { // the first is the tunnel's own
			if f := strings.Split(line, "\t"); len(f) >= 8 { // key, psk, endpoint, allowed IPs, handshake, rx, tx, keepalive
				out[f[0]] = awgSessionOf(f[2], f[4], f[5])
			}
		}
		return out, nil
	}
}

// LastHandshake is when the AmneziaWG tunnel id last shook hands with a server, zero for never, and how many
// bytes it has received; false when WayHop's own engine does not run it, or it did not say.
func (m *Manager) LastHandshake(ctx context.Context, id string) (at time.Time, rx int64, ok bool) {
	m.mu.Lock()
	p := m.procs[id]
	if p == nil || p.iface == "" {
		m.mu.Unlock()
		return at, 0, false
	}
	look := m.awgSeen(p)
	m.mu.Unlock()
	seen, err := look(ctx)
	for _, s := range seen {
		rx += s.rx
		if s.shake.After(at) {
			at = s.shake
		}
	}
	return at, rx, err == nil && len(seen) != 0
}

func awgSessionOf(endpoint, shake, rx string) (s awgSession) {
	s.rx, _ = strconv.ParseInt(rx, 10, 64)
	if a, err := netip.ParseAddrPort(endpoint); err == nil {
		s.at = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
	}
	if sec, _ := strconv.ParseInt(shake, 10, 64); sec > 0 {
		s.shake = time.Unix(sec, 0)
	}
	return s
}

// awgMoved are the new addresses, by server name, of the silent servers among peers. One whose name still
// gives the address in use has not moved, whichever of a name's several addresses that is.
func (m *Manager) awgMoved(peers []awgPeer, look func(context.Context) (map[string]awgSession, error)) map[string]netip.Addr {
	ctx, cancel := context.WithTimeout(context.Background(), awgStartTimeout)
	defer cancel()
	seen, err := look(ctx)
	if err != nil {
		return nil // no tunnel to move: its status says why
	}
	peers = slices.DeleteFunc(peers, func(q awgPeer) bool {
		s, ok := seen[normalizeWGKey(q.key)]
		return !ok || time.Since(s.shake) < awgQuiet
	})
	var hosts []string
	for _, q := range peers {
		if !slices.Contains(hosts, q.host) {
			hosts = append(hosts, q.host)
		}
	}
	answers := m.awgAsk(hosts)
	moved := map[string]netip.Addr{}
	for _, q := range peers {
		a := answers[q.host]
		if a.err == nil && !slices.Contains(a.all, seen[normalizeWGKey(q.key)].at.Addr()) {
			moved[q.host] = a.addr
		}
	}
	return moved
}

// awgMove gives the running tunnel the new addresses. Caller holds m.mu.
func (m *Manager) awgMove(p *proc, moved map[string]netip.Addr) {
	was := slices.Clone(p.peers)
	var idx []int
	for i := range p.peers {
		if a, ok := moved[p.peers[i].host]; ok && p.peers[i].addr.IsValid() {
			p.peers[i].addr = netip.AddrPortFrom(a, uint16(p.peers[i].port))
			idx = append(idx, i)
		}
	}
	if err := m.awgTell(p, idx); err != nil {
		p.peers = was // asked again in a minute
		log.Printf("wayhop: awg %s: a server's new address was not taken: %v", p.iface, err)
		return
	}
	for _, i := range idx {
		log.Printf("wayhop: awg %s: the server %s was silent and its name has a new address; the tunnel calls it there now", p.iface, p.peers[i].host)
	}
}
