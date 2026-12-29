package plugin

import (
	"context"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/awg"
	"wayhop/internal/model"
	"wayhop/internal/util"
)

// awgPeer is one server of an AmneziaWG tunnel.
type awgPeer struct {
	key, psk  string // base64, as the config has them
	host      string
	port      int
	allowed   []string // prefixes
	keepalive string   // seconds or a range of them
	// addr is where host was found. While it is not, the tunnel is up and the peer has neither an endpoint
	// nor a keepalive; why says what the lookup answered.
	addr netip.AddrPort
	why  string
}

// awgPeers are the servers of e, none looked up yet: the tunnel's own, and those after it in "peers", which
// an imported .conf with several [Peer] sections has. With several, each keeps to its own AllowedIPs, as in
// the core's WireGuard (generator.wgPeers); a single one carries everything, whatever its .conf says.
func awgPeers(e model.Endpoint) []awgPeer {
	own := awgPeer{key: str(e.Params, "peer_public_key"), psk: str(e.Params, "pre_shared_key"), host: e.Server, port: e.Port,
		allowed: strings.Split(util.WGAllowedIPs(e.Params), ", "), keepalive: awgKeepalive(e)}
	first, more := model.PeersAfterFirst(&e)
	peers := []awgPeer{own}
	for _, p := range more {
		peer := awgPeer{key: str(p, "public_key"), psk: str(p, "pre_shared_key"), host: str(p, "server"),
			allowed: awgAllowed(p, own.allowed), keepalive: numStr(p["persistent_keepalive"])}
		port, noPort := strconv.ParseUint(numStr(p["port"]), 10, 16)
		peer.port = int(port)
		if peer.keepalive == "" {
			peer.keepalive = "20" // awgKeepalive's
		}
		// Left out rather than sent: one bad key, port or keepalive refuses the whole tunnel.
		if _, err := awgPeerLines(peer); err != nil || peer.host == "" || noPort != nil || port == 0 {
			log.Printf("wayhop: awg %s: a [Peer] is left out: it has no usable address or key", util.AWGIface(e.ID))
			continue
		}
		peers = append(peers, peer)
	}
	if len(peers) > 1 {
		peers[0].allowed = awgAllowed(first, own.allowed)
	}
	return peers
}

// awgAllowed are the allowed_ips of an entry of "peers" as prefixes, def when it names none.
func awgAllowed(p map[string]any, def []string) []string {
	var named []string
	switch l := p["allowed_ips"].(type) {
	case []string:
		named = l
	case []any:
		for _, v := range l {
			if s, ok := v.(string); ok {
				named = append(named, s)
			}
		}
	}
	var out []string
	for _, s := range named {
		s = strings.TrimSpace(s)
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()).String())
		} else if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx.Masked().String())
		}
	}
	if len(named) == 0 {
		return def
	}
	return out
}

// awgPeerLines is one peer as UAPI takes it. One that has no address yet is sent without its keepalive too:
// a keepalive that comes with the endpoint makes both amneziawg-go and the kernel module start a handshake
// at once, where one already running would wait for traffic.
func awgPeerLines(p awgPeer) ([]awg.KV, error) {
	pub, err := uapiKey(map[string]any{"key": p.key}, "key", "PublicKey", true)
	if err != nil {
		return nil, err
	}
	psk, err := uapiKey(map[string]any{"key": p.psk}, "key", "PresharedKey", false)
	if err != nil {
		return nil, err
	}
	lo, hi, err := awg.ParseRange(p.keepalive, 65535)
	if err != nil {
		return nil, fmt.Errorf("PersistentKeepalive: %v", err)
	}
	lines := []awg.KV{{Key: "public_key", Value: pub}}
	if psk != "" {
		lines = append(lines, awg.KV{Key: "preshared_key", Value: psk})
	}
	if p.addr.IsValid() {
		lines = append(lines, awg.KV{Key: "endpoint", Value: p.addr.String()}, awg.KV{Key: "persistent_keepalive_interval", Value: rangeStr(lo, hi)})
	}
	lines = append(lines, awg.KV{Key: "replace_allowed_ips", Value: "true"})
	for _, a := range p.allowed {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(a))
		if err != nil {
			return nil, fmt.Errorf("allowed IP %q: %v", a, err)
		}
		lines = append(lines, awg.KV{Key: "allowed_ip", Value: pfx.String()})
	}
	return lines, nil
}

// awgPeerConf is one [Peer] section. endpoint is empty for a peer whose name is not found yet.
func awgPeerConf(p awgPeer, endpoint string) string {
	var b strings.Builder
	b.WriteString("\n[Peer]\n")
	b.WriteString("PublicKey = " + confLine(normalizeWGKey(p.key)) + "\n")
	if psk := confLine(normalizeWGKey(p.psk)); psk != "" {
		b.WriteString("PresharedKey = " + psk + "\n")
	}
	if endpoint != "" {
		b.WriteString("Endpoint = " + confLine(endpoint) + "\n")
	}
	if len(p.allowed) != 0 {
		b.WriteString("AllowedIPs = " + strings.Join(p.allowed, ", ") + "\n") // ::/0 too for a dual-stack/IPv6 endpoint, else the live tunnel doesn't route v6
	}
	// PersistentKeepalive survives awgStrip (it is a peer cryptokey-routing field `awg setconf`
	// honors) and keeps an idle tunnel's NAT mapping from expiring. This .conf (fed to setconf) is
	// keepalive's live consumer, so awgKeepalive applies a 20s default when the config omits one (L4)
	// — without it an idle AmneziaWG tunnel silently drops behind NAT until new traffic forces a
	// re-handshake. The importer/model stays faithful (unset); an explicit value still wins.
	if endpoint != "" {
		b.WriteString("PersistentKeepalive = " + confLine(p.keepalive) + "\n")
	}
	return b.String()
}

// awgAnswer is what a lookup of a server's name gave.
type awgAnswer struct {
	addr netip.Addr   // the one to call
	all  []netip.Addr // every one the name has
	err  error
}

// awgAsk looks the names of hosts up together, under one deadline.
func (m *Manager) awgAsk(hosts []string) map[string]awgAnswer {
	ctx, cancel := context.WithTimeout(context.Background(), awgResolveTimeout)
	defer cancel()
	type named struct {
		host string
		awgAnswer
	}
	answers := make(chan named, len(hosts))
	for _, h := range hosts {
		go func() {
			var all []netip.Addr
			a, err := awgAddress(ctx, func(ctx context.Context, h string) ([]netip.Addr, error) {
				l, err := m.awgLookup(ctx, h)
				for _, a := range l {
					all = append(all, a.Unmap())
				}
				return l, err
			}, h)
			answers <- named{h, awgAnswer{a, all, err}}
		}()
	}
	out := map[string]awgAnswer{}
	for range hosts {
		a := <-answers
		out[a.host] = a.awgAnswer
	}
	return out
}

// awgSettle writes the answers into the peers without an address, and returns those that now have one.
func awgSettle(peers []awgPeer, answers map[string]awgAnswer) (found []int) {
	for i := range peers {
		p := &peers[i]
		a, asked := answers[p.host]
		if p.addr.IsValid() || !asked {
			continue
		}
		if a.err != nil {
			p.why = a.err.Error()
			continue
		}
		p.addr, p.why = netip.AddrPortFrom(a.addr, uint16(p.port)), ""
		found = append(found, i)
	}
	return found
}

// awgUnfound are the names of the peers that have no address yet.
func awgUnfound(peers []awgPeer) []string {
	var out []string
	for _, p := range peers {
		if !p.addr.IsValid() && !slices.Contains(out, p.host) {
			out = append(out, p.host)
		}
	}
	return out
}

// awgLookAgain asks again for the servers whose names were not found when the tunnel came up. A router that
// has just started has no DNS yet, and a tunnel that waited for it used to stay down until the next Apply; a
// list sent into one stopped every Apply and the start of all the routing, as its route had no interface to
// name. Called on a Supervise tick with m.mu held; the lookup is made without it.
func (m *Manager) awgLookAgain(id string, p *proc) {
	hosts := awgUnfound(p.peers)
	if len(hosts) == 0 || p.looking {
		return
	}
	if p.lookIn > 0 {
		p.lookIn--
		return
	}
	p.looks++
	p.lookIn, p.looking = pluginBackoffTicks(p.looks), true
	go func() {
		answers := m.awgAsk(hosts)
		m.mu.Lock()
		defer m.mu.Unlock()
		p.looking, p.lookedAt = false, time.Now()
		if !m.closed && m.procs[id] == p {
			m.awgFound(p, answers)
		}
	}()
}

// awgFound gives a running tunnel the servers that answers name. The interface stays: the routes into it
// would go with it. Caller holds m.mu.
func (m *Manager) awgFound(p *proc, answers map[string]awgAnswer) {
	found := awgSettle(p.peers, answers)
	if len(found) == 0 {
		return
	}
	err := m.awgTell(p, found)
	for _, i := range found {
		if err != nil { // not told, so it is asked for and told again
			p.peers[i].addr, p.peers[i].why = netip.AddrPort{}, err.Error()
			continue
		}
		log.Printf("wayhop: awg %s: the server name %s is found now", p.iface, p.peers[i].host)
	}
}

// awgTell gives the running tunnel the peers idx as p.peers has them. Caller holds m.mu.
func (m *Manager) awgTell(p *proc, idx []int) error {
	if p.binName == "amneziawg-go" {
		return m.awgTellUserspace(p, idx)
	}
	return m.awgTellKernel(p, idx)
}

func (m *Manager) awgTellUserspace(p *proc, found []int) error {
	ipBin, haveIP := m.resolve("ip")
	if haveIP {
		if s, err := m.awgSettings(ipBin, p.endpoint, p.peers); err != nil {
			log.Printf("wayhop: awg %s: %v", p.iface, err)
			haveIP = false
		} else {
			p.note, p.mtu = s.note, strconv.Itoa(s.mtu)
		}
	}
	if !p.running || procDied(p) {
		return nil // the relaunch configures it from p.peers
	}
	sock, err := m.awgDial(p)
	if err != nil {
		return err
	}
	var lines []awg.KV
	for _, i := range found {
		l, err := awgPeerLines(p.peers[i])
		if err != nil {
			return err
		}
		lines = append(lines, l...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), awgStartTimeout)
	defer cancel()
	if err := sock.Set(ctx, lines); err != nil {
		return err
	}
	if haveIP {
		if out, err := exec.Command(ipBin, "link", "set", p.iface, "mtu", p.mtu).CombinedOutput(); err != nil {
			log.Printf("wayhop: awg %s: set mtu %s failed: %v: %s", p.iface, p.mtu, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (m *Manager) awgTellKernel(p *proc, found []int) error {
	awgBin, ok := m.resolve("awg")
	if !ok {
		return fmt.Errorf("%w: awg", errNoBinary)
	}
	var b strings.Builder
	for _, i := range found {
		b.WriteString(awgPeerConf(p.peers[i], p.peers[i].addr.String()))
	}
	f := filepath.Join(m.dir, p.iface+".setconf")
	if err := os.WriteFile(f, []byte(b.String()), 0o600); err != nil {
		return err
	}
	defer os.Remove(f)
	if out, err := exec.Command(awgBin, "addconf", p.iface, f).CombinedOutput(); err != nil {
		return fmt.Errorf("awg addconf: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// awgState is what Status says of a tunnel some of whose servers are not found: without any it carries
// nothing, so it is not running to whoever asks, though its interface is up.
func awgState(p *proc) (running bool, reason, note string) {
	running, reason, note = p.running, p.reason, p.note
	missing := awgUnfound(p.peers)
	if !p.running || len(missing) == 0 {
		return running, reason, note
	}
	why := ""
	for _, peer := range p.peers {
		if !peer.addr.IsValid() && why == "" {
			why = peer.why
		}
	}
	said := "the server name " + strings.Join(missing, ", ") + " is not found (" + why + "); WayHop keeps looking for it"
	if !slices.ContainsFunc(p.peers, func(peer awgPeer) bool { return peer.addr.IsValid() }) {
		return false, said, note
	}
	if note != "" {
		said = note + "; " + said
	}
	return running, reason, said
}
