package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"wayhop/internal/keenetic"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/underlay"
)

// keeneticUnderlay is the production Env and Actuator of one carried tunnel on KeeneticOS. It resolves
// names from the saved profile and the router's running config on every call (cached a few seconds),
// so an Apply that moved a slot or a person who edited the tunnel is followed without a restart. Only
// the controller's goroutine calls it.
type keeneticUnderlay struct {
	s      *Server
	tunnel string
	// cached keeps one reading of the running config for a few seconds: a step probes the tunnel and
	// every path, and each would otherwise read the whole config again. A change it makes drops it.
	cached   *underlayFacts
	cachedAt time.Time
	// sendCmds replaces the ndmc transport (a test seam).
	sendCmds func(ctx context.Context, cmds []string) error
	// autoResent names the carrier whose host route Align last rewrote for its `auto` flag alone.
	autoResent string
	// showInterface reads `show interface <name>`; nil = ndmc. iptables runs iptables; nil = the host
	// binary. Both are seams for tests.
	showInterface func(ctx context.Context, name string) (string, error)
	iptables      func(ctx context.Context, args ...string) (string, error)
	pinger        underlay.Pinger
	// hold is the WAN hold this tunnel inserted, recorded BEFORE the insert runs (an insert that timed
	// out may still land): its exact delete arguments and what a sweep matches it by.
	hold *underlayHold
}

type underlayHold struct {
	del    []string
	server string
	port   int
}

const underlayFactsTTL = 5 * time.Second

// underlayFacts is what one call needs.
type underlayFacts struct {
	tunnel      model.Endpoint
	ndm         string // the tunnel's NDM name
	dev         string // its kernel device
	st          keenetic.CarrierState
	server      string // the server's IPv4
	port        int
	probe       string
	probeSource string            // configured | allow-ips | prefix
	mtu         int               // the tunnel's MTU from the router, 0 when not printed
	killSwitch  bool              // the tunnel is behind a kill switch: its host route never falls back to the ISP
	pathNDM     map[string]string // path id -> NDM name
	pathDev     map[string]string // path id -> kernel device
	pathServer  map[string]string // path id -> the address the path itself dials
	pathStatus  map[string]keenetic.InterfaceStatus
	ndmToID     map[string]string
}

func (k *keeneticUnderlay) ndmName(e *model.Endpoint) string {
	if n, ok := keenetic.ResolveNDMName(*e); ok {
		return n
	}
	if base := k.s.runningBaseline(); base != nil {
		if plan := base.Materialization.nativeTarget(); plan != nil {
			for _, d := range plan.Decisions {
				if d.EndpointID == e.ID && strings.HasPrefix(d.Interface, "Wireguard") {
					return d.Interface
				}
			}
		}
	}
	return ""
}

func (k *keeneticUnderlay) kernelDev(e *model.Endpoint, ndm string) string {
	if dev := keeneticKernelName(ndm); dev != "" {
		return dev
	}
	if iface, _ := e.Params["interface"].(string); iface != "" {
		return iface
	}
	return k.s.kernelDeviceOf(e)
}

func (k *keeneticUnderlay) facts(ctx context.Context) (*underlayFacts, error) {
	if k.cached != nil && time.Since(k.cachedAt) < underlayFactsTTL {
		// The kill switch is read afresh: a route written from a stale "off" would be one NDM
		// withdraws, and the handshake would fall back to the ISP.
		if k.s != nil && k.s.store != nil {
			p := k.s.store.Profile()
			k.cached.killSwitch = model.EndpointKillSwitch(&p, k.tunnel)
		}
		return k.cached, nil
	}
	f, err := k.readFacts(ctx)
	if err == nil {
		k.cached, k.cachedAt = f, time.Now()
	}
	return f, err
}

func ipv4Literal(s string) string {
	if a, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && a.Is4() {
		return a.String()
	}
	return ""
}

// publicIPv4 reports whether s is an IPv4 address a tunnel can dial without riding inside another one.
func publicIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() &&
		!a.IsUnspecified() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// errUnderlayTunnelGone: the tunnel left the profile (or stopped being a WireGuard-family one). Unlike
// an unreadable router it does not pass with time, so nothing waits for it.
var errUnderlayTunnelGone = errors.New("is gone")

func (k *keeneticUnderlay) readFacts(ctx context.Context) (*underlayFacts, error) {
	p := k.s.store.Profile()
	e := p.EndpointByID(k.tunnel)
	// Any WG-family tunnel can be observed and tested; only a carried one has paths.
	if e == nil || !e.IsWGFamily() {
		return nil, fmt.Errorf("underlay: tunnel %q: %w", k.tunnel, errUnderlayTunnelGone)
	}
	var paths []string
	if e.Carrier != nil {
		paths = e.Carrier.Paths
	}
	f := &underlayFacts{tunnel: *e, pathNDM: map[string]string{}, pathDev: map[string]string{},
		pathServer: map[string]string{}, pathStatus: map[string]keenetic.InterfaceStatus{}, ndmToID: map[string]string{}}
	f.ndm = k.ndmName(e)
	if f.ndm == "" {
		return nil, fmt.Errorf("underlay: tunnel %q has no known NDM interface name", k.tunnel)
	}
	f.dev = k.kernelDev(e, f.ndm)
	f.killSwitch = model.EndpointKillSwitch(&p, e.ID)
	if k.s.keeneticConfigReader == nil {
		return nil, errors.New("underlay: no running-config reader")
	}
	cctx, cancel := context.WithTimeout(ctx, underlayNDMCWait)
	running, err := k.s.keeneticConfigReader(cctx)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("underlay: read running-config: %w", err)
	}
	for _, id := range paths {
		pe := p.EndpointByID(id)
		if pe == nil {
			continue
		}
		if n := k.ndmName(pe); n != "" {
			f.pathNDM[id], f.ndmToID[n] = n, id
			f.pathDev[id] = k.kernelDev(pe, n)
			// What the path dials: the profile's address, else the router's own report
			// (remote-endpoint-address; adopted tunnels carry no peer address), else the peer
			// endpoint in the running config when it is an address.
			st, _ := keenetic.ParseInterfaceStatus(k.show(ctx, n))
			f.pathStatus[id] = st
			srv := ipv4Literal(pe.CarrierServer())
			if srv == "" {
				srv = ipv4Literal(st.RemoteEndpoint)
			}
			if srv == "" {
				srv = ipv4Literal(keenetic.ParseCarrierState(running, n, "").Endpoint)
			}
			f.pathServer[id] = srv
		}
	}
	// The server: the profile's when it is an address, else the peer endpoint the router has.
	server := ipv4Literal(e.CarrierServer())
	if server == "" {
		server = ipv4Literal(keenetic.ParseCarrierState(running, f.ndm, "").Endpoint)
	}
	f.st = keenetic.ParseCarrierState(running, f.ndm, server)
	f.server = server
	f.port, _ = strconv.Atoi(f.st.Port)
	if f.port == 0 {
		f.port = e.Port
	}
	// The probe: configured, else the peer's single-host allowed address (the server's tunnel
	// address; the tunnel's own address is often a /32 with no room to derive one), else the first host
	// of the tunnel's prefix.
	f.probe, f.probeSource = underlayProbeOf(e, f.st)
	f.mtu = f.st.MTU
	if f.mtu == 0 {
		f.mtu = e.MTU
	}
	return f, nil
}

// underlayProbeOf is the probe target and where it came from: configured, the peer's single-host
// allowed address ("allow-ips"), or the first host of the tunnel's own prefix ("prefix").
func underlayProbeOf(e *model.Endpoint, st keenetic.CarrierState) (string, string) {
	if e.Carrier != nil && e.Carrier.Probe != "" {
		return e.Carrier.Probe, "configured"
	}
	if st.PeerHost != "" {
		return st.PeerHost, "allow-ips"
	}
	if p := keenetic.ProbeAddress(st.Address); p != "" {
		return p, "prefix"
	}
	if p := keenetic.ProbeAddress(firstLocalAddress(e)); p != "" {
		return p, "prefix"
	}
	return "", ""
}

func firstLocalAddress(e *model.Endpoint) string {
	switch v := e.Params["local_address"].(type) {
	case string:
		return strings.TrimSpace(strings.Split(v, ",")[0])
	case []any:
		if len(v) > 0 {
			s, _ := v[0].(string)
			return s
		}
	case []string:
		if len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func (k *keeneticUnderlay) ProbeTunnel(ctx context.Context) underlay.Probe {
	f, err := k.facts(ctx)
	if err != nil || f.probe == "" || f.dev == "" {
		return underlay.Probe{}
	}
	return k.ping(ctx, f.dev, f.probe, 3)
}

// ping is the liveness probe: busybox-compatible flags, the binary resolved (never PATH alone), two or
// three echoes with -W 2. Ran false only when nothing was measured.
func (k *keeneticUnderlay) ping(ctx context.Context, dev, target string, count int) underlay.Probe {
	pinger := k.pinger
	if pinger == nil {
		pinger = busyboxPinger{wait: 2}
	}
	st := pinger.Ping(ctx, dev, target, 56, count, false)
	switch {
	case !st.Ran:
		return underlay.Probe{Reason: fmt.Sprintf("ping through %s could not run (%s)", dev, pingBinary())}
	case st.Recv == 0:
		return underlay.Probe{Ran: true, Reason: fmt.Sprintf("no reply from %s through %s", target, dev)}
	}
	return underlay.Probe{OK: true, Ran: true, RTTms: int(st.RTTAvg + 0.5)}
}

// pathProblem says why path id may not carry the tunnel, "" when it may: it must dial a known public
// address (a path to a private one, or one the router reports no address for, rides inside some
// tunnel), must not itself be carried by the carried tunnel (set outside WayHop: the tunnel would
// depend on itself), and its link must be up.
func pathProblem(f *underlayFacts, id string) string {
	srv := f.pathServer[id]
	switch {
	case srv == "":
		return "the router reports no server address for " + f.pathNDM[id]
	case !publicIPv4(srv):
		return "dials a private address (" + srv + "), so it rides inside another tunnel"
	}
	st := f.pathStatus[id]
	switch {
	case st.Via != "" && st.Via == f.ndm:
		return f.pathNDM[id] + " is itself carried by " + f.ndm
	case st.Link != "" && st.Link != "up":
		return f.pathNDM[id] + " link is " + st.Link
	}
	return ""
}

func (k *keeneticUnderlay) show(ctx context.Context, name string) string {
	show := k.showInterface
	if show == nil {
		show = showKeeneticInterface
	}
	out, err := show(ctx, name)
	if err != nil {
		return ""
	}
	return out
}

func (k *keeneticUnderlay) ProbePath(ctx context.Context, id string) underlay.Probe {
	f, err := k.facts(ctx)
	if err != nil {
		return underlay.Probe{Reason: err.Error()}
	}
	if f.server == "" {
		return underlay.Probe{Reason: "the tunnel's server address is unknown"}
	}
	if f.pathNDM[id] == "" || f.pathDev[id] == "" {
		return underlay.Probe{Ran: true, Reason: "not a KeeneticOS tunnel interface (WireguardN)"}
	}
	if why := pathProblem(f, id); why != "" {
		return underlay.Probe{Ran: true, Reason: why}
	}
	return k.ping(ctx, f.pathDev[id], f.server, 2)
}

func (k *keeneticUnderlay) target(f *underlayFacts) keenetic.CarrierTarget {
	key, _ := f.tunnel.Params["peer_public_key"].(string)
	if key == "" {
		key = f.st.PeerKey
	}
	return keenetic.CarrierTarget{Tunnel: f.ndm, PeerKey: key, Server: f.server, NoAuto: f.killSwitch}
}

// send runs NDM commands through the strict ndmc transport. It stands aside from an Apply: it waits a
// bounded time for applyMu, so a carrier change never lands in the middle of a transaction. An error
// tells the machine the change was not made.
func (k *keeneticUnderlay) send(ctx context.Context, cmds []string) error {
	deadline := time.Now().Add(underlayNDMCWait)
	for k.s.applyInProgress.Load() || !k.s.applyMu.TryLock() {
		if time.Now().After(deadline) {
			return errors.New("underlay: an Apply is running")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	defer k.s.applyMu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, 2*underlayNDMCWait)
	defer cancel()
	k.cached = nil
	run := k.sendCmds
	if run == nil {
		run = func(ctx context.Context, cmds []string) error {
			_, err := newExactKeeneticNDMCRunner().ParseBatch(ctx, cmds)
			return err
		}
	}
	// One command at a time, so the removal of the old host route can be judged alone. NDM keeps one
	// static host route per destination: adding the route through the new carrier replaces the old one,
	// and the explicit removal that follows is then refused although the state asked for is in place
	// (seen on KeeneticOS 5.x: "added ... via Wireguard1" and "deleted ... via Wireguard5" in the same
	// second, the removal failing, and `connect via` never sent). A refused removal counts as done only
	// when the running config provably holds no such route.
	for _, c := range cmds {
		err := run(cctx, []string{c})
		if err == nil {
			continue
		}
		if !k.routeAlreadyGone(cctx, c) {
			return err
		}
	}
	return nil
}

// routeAlreadyGone reports whether cmd is the removal of a host route (`no ip route <server> <via>`)
// that the running config no longer holds. An unreadable config answers false.
func (k *keeneticUnderlay) routeAlreadyGone(ctx context.Context, cmd string) bool {
	f := strings.Fields(cmd)
	if len(f) == 6 && f[4] == "255.255.255.255" {
		f = append(f[:4:4], f[5]) // `no ip route <server> 255.255.255.255 <via>`
	}
	if len(f) != 5 || f[0] != "no" || f[1] != "ip" || f[2] != "route" {
		return false
	}
	if k.s == nil || k.s.keeneticConfigReader == nil {
		return false
	}
	running, err := k.s.keeneticConfigReader(ctx)
	if err != nil || strings.TrimSpace(running) == "" {
		return false
	}
	for _, via := range keenetic.HostRouteVias(running, f[3]) {
		if via == f[4] {
			return false
		}
	}
	return true
}

func (k *keeneticUnderlay) Carry(ctx context.Context, id string) error {
	f, err := k.facts(ctx)
	if err != nil {
		return err
	}
	via := f.pathNDM[id]
	if via == "" {
		return fmt.Errorf("underlay: path %q has no NDM interface", id)
	}
	cmds, err := keenetic.CarryViaCommands(k.target(f), f.st.RouteVia, via)
	if err != nil {
		return err
	}
	return k.send(ctx, cmds)
}

func (k *keeneticUnderlay) Direct(ctx context.Context) error {
	f, err := k.facts(ctx)
	if err != nil {
		return err
	}
	cmds, err := keenetic.CarryDirectCommands(k.target(f), f.st.RouteVia)
	if err != nil {
		return err
	}
	return k.send(ctx, cmds)
}

// Align puts the host route back in step with the carrier: a route to the carrier's interface (new
// first, then the old one's removal), or none on the direct path.
func (k *keeneticUnderlay) Align(ctx context.Context, carrier string) error {
	f, err := k.facts(ctx)
	if err != nil {
		return nil // nothing known to align; the next read tries again
	}
	if carrier == underlay.Direct {
		if f.st.RouteVia == "" {
			return nil
		}
		rm, err := keenetic.CarrierRouteRemoval(k.target(f), f.st.RouteVia)
		if err != nil {
			return err
		}
		return k.send(ctx, []string{rm})
	}
	via := f.pathNDM[carrier]
	if via == "" && keeneticKernelName(carrier) != "" {
		via = carrier // an interface set outside the list
	}
	if via == "" {
		return nil
	}
	if via == f.st.RouteVia {
		// The right interface, but the route must also agree with the kill switch: behind one it has
		// no `auto` (NDM would withdraw it with the carrier and the handshake would go to the ISP).
		// A kill switch turned on after the route was written is caught here.
		if f.st.RouteAuto == !f.killSwitch {
			k.autoResent = ""
			return nil
		}
		cmds, err := keenetic.CarrierRouteCommands(k.target(f), "", via)
		if err != nil {
			return err
		}
		if k.autoResent == via {
			// Writing it again over the old one did not change the flag: take the old one out first.
			rm, err := keenetic.CarrierRouteRemoval(k.target(f), via)
			if err != nil {
				return err
			}
			cmds = append([]string{rm}, cmds...)
		}
		k.autoResent = via
		return k.send(ctx, cmds)
	}
	k.autoResent = ""
	cmds, err := keenetic.CarrierRouteCommands(k.target(f), f.st.RouteVia, via)
	if err != nil {
		return err
	}
	return k.send(ctx, cmds)
}

func (k *keeneticUnderlay) runIptables(ctx context.Context, args ...string) (string, error) {
	if k.iptables != nil {
		return k.iptables(ctx, args...)
	}
	return runHostCommandBounded(ctx, underlayIptablesWait, 1<<20, applyHostCommandWaitDelay, "iptables", args...)
}

// HoldWAN drops the server's replies that do not come in through the new carrier (v3 dropped them on
// the WAN interface; "not on the carrier" needs no WAN name and covers the same packets). The rule is
// recorded before it is inserted, so its release never depends on what the profile says later.
func (k *keeneticUnderlay) HoldWAN(ctx context.Context, via string) error {
	f, err := k.facts(ctx)
	if err != nil {
		return err
	}
	dev := f.pathDev[via]
	if f.server == "" || f.port < 1 || f.port > 65535 || !netdiag.ValidIface(dev) {
		return errors.New("underlay: no server, port or carrier device for the WAN hold")
	}
	k.hold = &underlayHold{del: underlayHoldArgs(false, dev, f.server, f.port), server: f.server, port: f.port}
	_, err = k.runIptables(ctx, underlayHoldArgs(true, dev, f.server, f.port)...)
	return err
}

// ReleaseWAN deletes the recorded hold with the exact arguments that inserted it, then sweeps INPUT
// for any other hold of this tunnel's server (an earlier run's, a timed-out insert that landed later).
func (k *keeneticUnderlay) ReleaseWAN(ctx context.Context) error {
	server, port := "", 0
	if k.hold != nil {
		server, port = k.hold.server, k.hold.port
		_, _ = k.runIptables(ctx, k.hold.del...) // already gone is fine: the sweep below decides
	} else {
		f, err := k.facts(ctx)
		switch {
		case err == nil:
			server, port = f.server, f.port
		case errors.Is(err, errUnderlayTunnelGone):
			return nil // its machine is being closed: nothing to wait for
		default:
			// A daemon killed inside a hold leaves the rule behind, and at a start the router is often
			// not readable yet (the running-config times out, the NDM name is not known before the
			// baseline loads). "Nothing to release" here would end the machine's retries and leave that
			// rule dropping the server's replies on every other carrier for good.
			return fmt.Errorf("no way yet to look for one an earlier run left: %w", err)
		}
	}
	if server == "" || port == 0 {
		return nil // nothing this tunnel could have inserted
	}
	listing, err := k.runIptables(ctx, "-S", "INPUT")
	if err != nil {
		return fmt.Errorf("underlay: list INPUT: %w", err)
	}
	for _, del := range underlayHoldRules(listing, server, port) {
		if _, err := k.runIptables(ctx, del...); err != nil {
			return fmt.Errorf("underlay: delete WAN hold: %w", err)
		}
	}
	k.hold = nil
	return nil
}

// underlayHoldArgs is the iptables rule of the WAN hold: insert (on) or delete it.
func underlayHoldArgs(on bool, dev, server string, port int) []string {
	op := "-D"
	if on {
		op = "-I"
	}
	return []string{op, "INPUT", "!", "-i", dev, "-p", "udp", "-s", server, "--sport", strconv.Itoa(port), "-j", "DROP"}
}

// underlayHoldRules finds this server's WAN holds in `iptables -S INPUT` and returns the delete
// arguments of each: an INPUT rule that drops UDP from server:port arriving on anything but a WireGuard
// tunnel device (`! -i nwgN`). Nothing else on the router has that shape (v3's own hold matched `-i
// <wan>` instead and is left alone).
func underlayHoldRules(listing, server string, port int) [][]string {
	var out [][]string
	sport := strconv.Itoa(port)
	for _, line := range strings.Split(listing, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 4 || f[0] != "-A" || f[1] != "INPUT" {
			continue
		}
		var src, sp, proto, jump, notIn string
		for i := 2; i < len(f)-1; i++ {
			switch f[i] {
			case "-s":
				src = f[i+1]
			case "--sport":
				sp = f[i+1]
			case "-p":
				proto = f[i+1]
			case "-j":
				jump = f[i+1]
			case "-i":
				if f[i-1] == "!" {
					notIn = f[i+1]
				}
			}
		}
		if (src == server || src == server+"/32") && sp == sport && proto == "udp" && jump == "DROP" &&
			strings.HasPrefix(notIn, "nwg") {
			out = append(out, append([]string{"-D", "INPUT"}, f[2:]...))
		}
	}
	return out
}

// Current reads the carrier from `show interface <tunnel>` (its via: field; absent = direct): the
// running config of KeeneticOS 5.x does not print the peer's connect line at all.
func (k *keeneticUnderlay) Current(ctx context.Context) (string, bool) {
	f, err := k.facts(ctx)
	if err != nil {
		return "", false
	}
	show := k.showInterface
	if show == nil {
		show = showKeeneticInterface
	}
	out, err := show(ctx, f.ndm)
	if err != nil {
		return "", false
	}
	via, ok := keenetic.ParseInterfaceVia(out)
	return underlayCarrierOf(via, ok, f.ndmToID)
}

// underlayCarrierOf maps a via reading to the machine's carrier id: Direct when none, the path id of
// a listed interface, or the interface's own name for one the operator set outside the list.
func underlayCarrierOf(via string, ok bool, ndmToID map[string]string) (string, bool) {
	switch {
	case !ok:
		return "", false
	case via == "":
		return underlay.Direct, true
	case ndmToID[via] != "":
		return ndmToID[via], true
	}
	return via, true
}

// showKeeneticInterface runs `ndmc -c "show interface <name>"`, bounded like the running-config read.
func showKeeneticInterface(ctx context.Context, name string) (string, error) {
	if keeneticKernelName(name) == "" {
		return "", fmt.Errorf("underlay: %q is not a WireguardN interface", name)
	}
	return runHostCommandBounded(ctx, keeneticRunningConfigTimeout, keeneticRunningConfigLimit,
		applyHostCommandWaitDelay, exactKeeneticNDMCPath, "-c", "show interface "+name)
}

// underlayCarrierProblem refuses, on KeeneticOS, a carrier path the router cannot `connect via`: one
// with no NDM interface. An adopted tunnel names its own (params.ndm_name); a WayHop-run one has one
// only once an Apply created it as a native WireguardN. One that runs on WayHop's own AmneziaWG engine
// (amneziawg-go, a wr_* device) has none and never will. "" when the carrier is usable (or there is
// none, or this is not KeeneticOS, where nothing is checked here).
func (s *Server) underlayCarrierProblem(e model.Endpoint) string {
	if e.Carrier == nil || s.store == nil {
		return ""
	}
	// Asked on every platform, at save: the store keeps a profile as written and only Apply validates
	// it whole, so without this a second channel-pinned tunnel to one server was saved and then held
	// every Apply back (model.validateCarriers says the same).
	if srv := e.CarrierServer(); srv != "" && e.Carrier.IsWANCarrier() {
		for _, o := range s.store.Profile().Endpoints {
			if o.ID != e.ID && o.Carrier != nil && o.Carrier.IsWANCarrier() && o.CarrierServer() == srv {
				return fmt.Sprintf("%q also reaches server %s through provider channels; one route per server serves both, so only one of them can choose a channel", o.Name, srv)
			}
		}
	}
	if !s.underlayLive() {
		return ""
	}
	if e.Carrier.IsWANCarrier() {
		return "provider channels are chosen by WayHop on OpenWrt; on KeeneticOS pick the uplink in the router's own Internet settings"
	}
	p := s.store.Profile()
	k := &keeneticUnderlay{s: s}
	for _, id := range e.Carrier.Paths {
		pe := p.EndpointByID(id)
		if pe == nil {
			continue // Validate names it
		}
		if k.ndmName(pe) != "" {
			continue
		}
		name := pe.Name
		if name == "" {
			name = id
		}
		switch {
		case pe.Engine == model.EngineAmneziaWG && (pe.AWGUserspace || !pe.IsExternal()):
			return fmt.Sprintf("carrier path %q runs on WayHop's own AmneziaWG engine or is not applied as a KeeneticOS interface yet: "+
				"a tunnel can only ride over a router tunnel (WireguardN). Apply it as a native tunnel first, or pick an adopted one", name)
		default:
			return fmt.Sprintf("carrier path %q has no KeeneticOS interface name (WireguardN); re-adopt it from the Connections page", name)
		}
	}
	return ""
}

// LastHandshake is the tunnel's last handshake from `show interface` (makes the machine give up a
// carrier that does not pass the tunnel sooner). Read fresh: the cached facts are seconds old.
func (k *keeneticUnderlay) LastHandshake(ctx context.Context) (time.Time, bool) {
	f, err := k.facts(ctx)
	if err != nil {
		return time.Time{}, false
	}
	st, ok := keenetic.ParseInterfaceStatus(k.show(ctx, f.ndm))
	if !ok || st.HandshakeAgo < 0 {
		return time.Time{}, false
	}
	return time.Now().Add(-time.Duration(st.HandshakeAgo) * time.Second).Truncate(time.Second), true
}
