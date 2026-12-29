package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"wayhop/internal/cidrfeed"
	"wayhop/internal/core"
	"wayhop/internal/model"
	"wayhop/internal/netdiag"
	"wayhop/internal/pbr"
)

// listfeedbind.go makes a routing list's CIDR and domain feeds leave the way the list says.
//
// RoutingList.DownloadVia only reached sing-box, as a rule set's download_detour. The two feeds the
// daemon fetches itself went out over the provider with no regard to it, so a router configured to
// download every list through a VPN announced "antifilter" to its provider on each refresh. Measured
// on a Keenetic: at the 12 h refresh, the provider's address to peer.antifilter.download:443.
//
// Same mechanism as Updater.DownloadVia, and for the same reason it is not a routing change: the socket
// is bound to the chosen link (SO_BINDTODEVICE) for the fetch, with no mark, table or rule to undo.
//
// THE FALLBACK RULE, which is a different one from the updater's. A component download with no path
// leaves the router unable to install anything; a list feed with no path leaves the router with the
// list it already has. So a feed never quietly takes the provider's path:
//
//   - "direct": the ordinary path. That is what the operator asked for.
//   - No via, here or profile-wide: the ordinary path too, but nobody asked for it. When the source does
//     not open there, the feed is asked for once more through the list's own exit (fetchFeed). A first
//     Apply waits for its feeds, so with GitHub blocked by the provider it never came.
//   - A tunnel: the socket is bound to its link. A tunnel that is switched off or gone, or one that
//     does not answer, fails the refresh. The list keeps its last-good content, the failure is reported
//     on the Routing page, and the list is asked again on the next hourly tick.
//   - A group: the operator's order, first healthy member with a link. A member named "direct" counts
//     as a member, so a group ending in direct is how an operator asks for "tunnels, then the provider".
//     A group with no direct and no healthy tunnel is asked through its proxies, if it has any, and
//     otherwise fails as a tunnel does. A group among its members is opened in its place.
//   - A kill switch over the connection or the group: never the provider. Its "direct" member is passed
//     over, as in the proxy core (model.GroupMembersHeld), and what no core can lend fails the refresh.
//   - A proxy outbound (or a group of nothing else): there is no link for a socket to bind to, so the
//     feed goes through the core that carries the connection, or one started for it (feedcore.go). One
//     that does not answer fails the refresh as a tunnel does. Only a connection no core can lend, such
//     as every proxy while sing-box is not installed, leaves the feed on the ordinary path, and the
//     Routing page says so.
//
// sing-box applies the same rule to a rule set: a download_detour that is down keeps the cached set.

// errFeedPathDown marks a refresh that was not attempted, or could not finish, because the list's
// download path is down. It says nothing about the feed, so the auto-refresh asks again at the next
// tick instead of waiting out the list's whole interval.
var errFeedPathDown = errors.New("its download path is down, so the last-good list stays")

// feedVia is the outbound a list's feeds leave through: the list's own choice, else the profile-wide
// default its rule sets use. One knob for one question, as the generator reads it.
func (s *Server) feedVia(rl model.RoutingList) string {
	if rl.DownloadVia != "" {
		return rl.DownloadVia
	}
	return s.config().RuleSetDetour
}

// feedIface answers where a feed leaves right now under the rule above: the link to bind, "" for the
// ordinary path, or errFeedPathDown. It is called once per connection, so a failover between two
// requests of a multi-ASN feed moves to the live member.
func (s *Server) feedIface(via string) (string, error) {
	if via == "" || via == model.OutboundDirect {
		return "", nil
	}
	profile := s.store.Profile()
	if e := profile.EndpointByID(via); e != nil {
		// The device the router carries it on: an AmneziaWG or WireGuard NDM creates lives on nwgN,
		// not on the derived wr_* name, which does not exist on KeeneticOS.
		iface := pbr.KernelDevice(e, s.appliedKernelDevices())
		switch {
		case !e.Enabled:
			return "", fmt.Errorf("%w (%q is switched off)", errFeedPathDown, via)
		case iface == "" && model.EndpointKillSwitch(&profile, via):
			return "", errFeedHeld(via)
		case iface == "":
			return "", nil // a proxy outbound: no link to bind to
		}
		// Health is not consulted for one tunnel. The dial is a better test than the last probe, and it
		// fails rather than escapes: a socket bound to a dead link reaches nothing.
		return iface, nil
	}
	if g := profile.GroupByID(via); g != nil {
		return s.groupFeedIface(&profile, g)
	}
	return "", fmt.Errorf("%w (%q is no longer in the profile)", errFeedPathDown, via)
}

// errFeedHeld is a way with no link under a kill switch: the provider is no way out of it.
func errFeedHeld(id string) error {
	return fmt.Errorf("%w (nothing in %q can carry it, and its kill switch keeps it off the provider)", errFeedPathDown, id)
}

// feedWays are the connections a group reaches, in the order to try, and whether that order comes to the
// provider: what stands after "direct" is never reached. Read from the group's own members only, a group
// of groups had no link at all and its lists were downloaded over the provider with every tunnel up.
func feedWays(p *model.Profile, g *model.Group) (ways []*model.Endpoint, provider bool) {
	for _, id := range reachedMembers(p, g) {
		if id == model.OutboundDirect {
			return ways, true
		}
		if e := p.EndpointByID(id); e != nil && e.Enabled {
			ways = append(ways, e)
		}
	}
	return ways, false
}

func (s *Server) groupFeedIface(p *model.Profile, g *model.Group) (string, error) {
	alive := map[string]bool{}
	if s.monitor != nil {
		for _, h := range s.monitor.MemberHealth(kernelGroupMembers(p, g)) {
			alive[h.ID] = h.Alive
		}
	}
	return groupFeedPath(p, g, alive, s.appliedKernelDevices())
}

// groupFeedPath walks a group's members in order, kept apart from the monitor as electMember is. It also
// answers for direct members and for proxy-only groups, which the routing-list election has no need to.
func groupFeedPath(p *model.Profile, g *model.Group, alive map[string]bool, devices map[string]string) (string, error) {
	ways, provider := feedWays(p, g)
	links := false
	for _, e := range ways {
		iface := pbr.KernelDevice(e, devices)
		if iface == "" {
			continue
		}
		links = true
		if alive[e.ID] {
			return iface, nil
		}
	}
	switch {
	case provider:
		return "", nil // the operator's own "then the provider"
	case !links && (model.ListKillSwitch(p, model.RoutingList{Outbound: g.ID}) || model.EndpointKillSwitch(p, g.ID)):
		return "", errFeedHeld(g.ID)
	case !links:
		return "", nil // nothing in this group has a link to bind to
	}
	return "", fmt.Errorf("%w (no member of %q is healthy)", errFeedPathDown, g.ID)
}

// viaProxies are the connections via means when none of it has a link to bind to and a core can lend them
// for a download: the proxy it names, or its group's, those that are up first. provider is a group's own
// "then the provider".
func (s *Server) viaProxies(via string) (out []*model.Endpoint, provider bool) {
	p := s.store.Profile()
	var ways []*model.Endpoint
	if g := p.GroupByID(via); g != nil {
		ways, provider = feedWays(&p, g)
	} else if e := p.EndpointByID(via); e != nil && e.Enabled {
		ways = []*model.Endpoint{e}
	}
	for _, e := range ways {
		if s.coreLends(e) {
			out = append(out, e)
		}
	}
	return s.upFirst(out), provider
}

// coreLends reports a connection without a link that one download can be sent through.
func (s *Server) coreLends(e *model.Endpoint) bool {
	c := s.config()
	if c.Demo || pbr.KernelDevice(e, s.appliedKernelDevices()) != "" {
		return false
	}
	if _, err := s.throughputCoreExit(*e); err == nil {
		return true
	}
	if e.Protocol == model.ProtoWireGuard && s.coreHolds(e.ID) {
		return false // see fetchThroughExit
	}
	if s.feedCore.start == nil && !core.New(c.SingBox.Bin, "").Available() {
		return false
	}
	_, err := feedCoreExit(e, s.coreVersion(c))
	return err == nil
}

// fetchVia runs fetch the way via says: bound to its link, through its proxies, or over the ordinary path.
func (s *Server) fetchVia(ctx context.Context, via, source string, note *feedDialNote, fetch func(context.Context, *http.Client) error) error {
	iface, err := s.feedIface(via) // an error leaves iface empty: a group whose tunnels are down may have a proxy
	if iface == "" && via != "" && via != model.OutboundDirect {
		proxies, provider := s.viaProxies(via)
		if why := s.throughExits(ctx, proxies[:min(len(proxies), maxFeedExits)], feedHost(source), note, fetch); len(proxies) != 0 {
			if why.done {
				return why.err
			}
			if !provider {
				return fmt.Errorf("%w (%s)", errFeedPathDown, strings.Join(why.exits, "; "))
			}
		}
	}
	if err != nil {
		return err
	}
	return feedFetchError(iface, fetch(ctx, s.listFetchClientNoting(via, note)))
}

// feedPathNote is what the Routing page states about a list's feeds, when the dropdown alone would
// mislead: the rule above is holding them back, or the outbound cannot carry them. A list on the path
// its dropdown names, or with no feed, has nothing to add.
func feedPathNote(s *Server, rl model.RoutingList) string {
	if rl.CIDRSource == "" && rl.DomainSource == "" {
		return ""
	}
	via := s.feedVia(rl)
	if via == "" || via == model.OutboundDirect {
		return ""
	}
	iface, err := s.feedIface(via)
	switch {
	case errors.Is(err, errFeedPathDown) && !s.viaLends(via):
		return "The feed is waiting: " + err.Error() + "."
	case iface == "" && !s.feedEndsInDirect(via) && !s.viaLends(via):
		return "This connection has no network link to bind to, so the feed leaves over your provider."
	}
	return ""
}

// viaLends reports a way whose proxies carry the feeds.
func (s *Server) viaLends(via string) bool {
	out, _ := s.viaProxies(via)
	return len(out) != 0
}

// feedEndsInDirect reports a group the rule above has just fallen through to its direct member, which
// is the operator's own choice and needs no note.
func (s *Server) feedEndsInDirect(via string) bool {
	profile := s.store.Profile()
	if g := profile.GroupByID(via); g != nil {
		return groupHasDirect(&profile, g)
	}
	return false
}

// feedDialNote is what one refresh of one list saw of its own sockets: whether any was opened under
// the rule above, and whether any of those left unbound, over the provider. The path is asked once per
// connection and can change between two of them, so only the sockets themselves know which way the
// feed went. Asking the rule again after the fetch answers for that later moment: a group that fell
// through to the provider for the download and recovered before the question read as a tunnel.
type feedDialNote struct {
	dialed  atomic.Bool
	unbound atomic.Bool
	// exit is the connection a feed came through because its source did not open directly.
	exit atomic.Pointer[string]
}

// through is the ID of that connection, "" when every feed came the ordinary way.
func (n *feedDialNote) through() string {
	if id := n.exit.Load(); id != nil {
		return *id
	}
	return ""
}

type feedDialNoteKey struct{}

// withFeedDialNote makes note the record of the fetches run under the returned context.
func withFeedDialNote(ctx context.Context, note *feedDialNote) context.Context {
	return context.WithValue(ctx, feedDialNoteKey{}, note)
}

func feedDialNoteOf(ctx context.Context) *feedDialNote {
	note, _ := ctx.Value(feedDialNoteKey{}).(*feedDialNote)
	return note
}

// feedFetchedOverWAN reports whether the fetch note recorded left over the provider although rl
// downloads through a tunnel. A fetch that opened no socket of its own is answered by the rule as it
// stands now.
func (s *Server) feedFetchedOverWAN(note *feedDialNote, rl model.RoutingList) bool {
	if note != nil && note.dialed.Load() {
		return note.unbound.Load()
	}
	return s.feedLeftOverWAN(rl)
}

// listFetchClient is subscriptionFetchClient for one list's feeds: the same SSRF guard and capped
// redirects, with its sockets bound under the rule above. A direct list gets exactly the old client.
func (s *Server) listFetchClient(via string) *http.Client {
	return s.listFetchClientNoting(via, nil)
}

// listFetchClientNoting is listFetchClient whose sockets are recorded in note (nil records nothing).
func (s *Server) listFetchClientNoting(via string, note *feedDialNote) *http.Client {
	if via == "" || via == model.OutboundDirect {
		return s.subscriptionFetchClient()
	}
	bind := func(network, address string, c syscall.RawConn) error {
		iface, err := s.feedIface(via)
		if err != nil {
			return err
		}
		if note != nil {
			note.dialed.Store(true)
			if iface == "" {
				note.unbound.Store(true)
			}
		}
		return bindFeedSocket(iface, network, address, c)
	}
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			if !s.allowInternalFetch {
				if err := blockInternalDial(network, address, c); err != nil {
					return err
				}
			}
			return bind(network, address, c)
		},
		Resolver: s.feedResolver(via, bind),
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{DialContext: dialer.DialContext, IdleConnTimeout: 30 * time.Second},
		CheckRedirect: subscriptionRedirect,
	}
}

// feedPass is what one refresh learns on its way, for the lists still to come: a host that did not answer
// is not waited for again, whichever way it was asked. A blocked host costs ten seconds a time, and a
// manual refresh has sixty for every list together. Used by one goroutine.
type feedPass map[string]error

type feedPassKey struct{}

func withFeedPass(ctx context.Context) context.Context {
	return context.WithValue(ctx, feedPassKey{}, feedPass{})
}

// maxFeedExits is how many members of a group one feed is asked for through.
const maxFeedExits = 3

// bothWaysError is a feed that came neither directly nor through its list's exit.
type bothWaysError struct {
	source string
	direct error
	exits  []string // "through "NL": why"
}

func (e *bothWaysError) Error() string {
	return e.direct.Error() + "; " + strings.Join(e.exits, "; ")
}

func (e *bothWaysError) Unwrap() error { return e.direct }

// failedBothWays are the sources in a refresh error that opened neither way.
func failedBothWays(err error) []string {
	switch e := err.(type) {
	case nil:
		return nil
	case *bothWaysError:
		return []string{e.source}
	case interface{ Unwrap() []error }:
		var out []string
		for _, one := range e.Unwrap() {
			out = append(out, failedBothWays(one)...)
		}
		return out
	}
	return failedBothWays(errors.Unwrap(err))
}

// fetchFeed runs one feed's fetch the way the rule at the top of this file says, and a second time
// through the list's own exit when nobody chose a way and the source did not open directly.
func (s *Server) fetchFeed(ctx context.Context, rl model.RoutingList, source string, fetch func(context.Context, *http.Client) error) error {
	via := s.feedVia(rl)
	note := feedDialNoteOf(ctx)
	if via != "" {
		return s.fetchVia(ctx, via, source, note, fetch)
	}
	pass, _ := ctx.Value(feedPassKey{}).(feedPass)
	host := feedHost(source)
	direct := pass[host]
	if direct == nil {
		direct = fetch(ctx, s.listFetchClientNoting(via, note))
		if !cidrfeed.PathMatters(direct) {
			return direct // it came, or the feed itself is at fault
		}
		if pass != nil && cidrfeed.NoAnswer(direct) {
			pass[host] = direct
		}
	}
	exits := s.feedExits(rl)
	if len(exits) == 0 || s.config().Demo || refuseFarHost(host) != nil {
		return direct
	}
	through := s.throughExits(ctx, exits, host, note, fetch)
	switch {
	case through.done:
		if through.err == nil && note != nil {
			note.exit.Store(&through.exit)
		}
		return through.err
	case len(through.exits) == 0:
		return direct // out of time before the second way was tried
	}
	return &bothWaysError{source: source, direct: direct, exits: through.exits}
}

// exitsTried is what came of asking for a feed through several connections in turn.
type exitsTried struct {
	done  bool     // one of them brought the source's answer
	exit  string   // its ID
	err   error    // that answer, nil when the feed came
	exits []string // the others: "through "NL": why"
}

// throughExits asks for a feed through each connection until one brings the source's answer.
func (s *Server) throughExits(ctx context.Context, exits []*model.Endpoint, host string, note *feedDialNote, fetch func(context.Context, *http.Client) error) (out exitsTried) {
	pass, _ := ctx.Value(feedPassKey{}).(feedPass)
	for _, e := range exits {
		if ctx.Err() != nil {
			break
		}
		key := e.ID + "\x00" + host
		err := pass[key]
		if err == nil {
			err = s.fetchThroughExit(ctx, e, note, fetch)
			var unusable *feedExitError
			if !cidrfeed.PathMatters(err) && !errors.As(err, &unusable) {
				return exitsTried{done: true, exit: e.ID, err: err}
			}
			if pass != nil && ctx.Err() == nil && (unusable != nil || cidrfeed.NoAnswer(err)) {
				pass[key] = err
			}
		}
		out.exits = append(out.exits, fmt.Sprintf("through %q: %v", cmp.Or(e.Name, e.ID), err))
	}
	return out
}

// feedHost is the host a feed is fetched from.
func feedHost(source string) string {
	source = strings.TrimSpace(source)
	if strings.HasPrefix(source, "asn:") {
		source = cidrfeed.RIPEstatBase
	}
	u, err := url.Parse(source)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// feedExits are the connections a list's traffic leaves through, in the order to try: the one it names,
// or its group's members, those that are up first, as the rule for a group's link has it. A list that
// goes direct, is blocked or is sent to an access policy has none.
func (s *Server) feedExits(rl model.RoutingList) []*model.Endpoint {
	p := s.store.Profile()
	var out []*model.Endpoint
	seen := map[string]bool{}
	var walk func(id string)
	walk = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		if e := p.EndpointByID(id); e != nil && e.Enabled {
			out = append(out, e)
		} else if g := p.GroupByID(id); g != nil {
			for _, m := range g.Members {
				walk(m)
			}
		}
	}
	walk(rl.Outbound)
	out = s.upFirst(out)
	return out[:min(len(out), maxFeedExits)]
}

// upFirst puts the connections that are up before those that are not, each part in the order it had.
func (s *Server) upFirst(out []*model.Endpoint) []*model.Endpoint {
	if s.monitor != nil && len(out) > 1 {
		down := func(e *model.Endpoint) int {
			if s.monitor.MemberHealth([]string{e.ID})[0].Alive {
				return 0
			}
			return 1
		}
		slices.SortStableFunc(out, func(a, b *model.Endpoint) int { return down(a) - down(b) })
	}
	return out
}

// feedLinkUp reports a network device that is there and up; a variable for the tests.
var feedLinkUp = func(name string) bool {
	i, err := net.InterfaceByName(name)
	return err == nil && i.Flags&net.FlagUp != 0
}

// fetchThroughExit fetches through one connection: bound to its link, through the running core where it
// carries the connection, else through a core started for it.
func (s *Server) fetchThroughExit(ctx context.Context, e *model.Endpoint, note *feedDialNote, fetch func(context.Context, *http.Client) error) error {
	if link := pbr.KernelDevice(e, s.appliedKernelDevices()); link != "" {
		if !feedLinkUp(link) {
			return feedExitErrorf("its interface is not up")
		}
		return fetch(ctx, s.listFetchClientNoting(e.ID, note))
	}
	if note != nil {
		note.dialed.Store(true)
	}
	if exit, err := s.throughputCoreExit(*e); err == nil {
		return farFetchError(fetch(ctx, feedProxyClient(exit.port, exit.user, exit.password)))
	}
	if e.Protocol == model.ProtoWireGuard && s.coreHolds(e.ID) {
		// Two clients with one key take the server from each other, and the other one is the house's.
		return feedExitErrorf("the running proxy core holds this connection and has no port to ask it through")
	}
	return s.fetchThroughCore(ctx, e, fetch)
}

// coreHolds reports a connection the running core was given.
func (s *Server) coreHolds(id string) bool {
	if s.singbox == nil || !s.singbox.Running() {
		return false
	}
	base := s.committedRevision()
	return base == nil || base.Desired == nil || base.Desired.Profile.EndpointByID(id) != nil
}

// feedFetchError names a bound fetch that never got an answer as the path being down, as opposed to the
// feed itself failing: a tunnel that does not answer says nothing about the feed. An HTTP error is the
// feed's own answer, so it stays what it is.
func feedFetchError(iface string, err error) error {
	var ne net.Error
	if iface != "" && errors.As(err, &ne) {
		return fmt.Errorf("%w: %v", errFeedPathDown, err)
	}
	return err
}

// bindFeedSocket applies the binding. Off Linux there is no such socket option and BindToDevice returns
// nil: the daemon only runs there as the local demo, where there are no tunnels to bind to.
func bindFeedSocket(iface, network, address string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	if bind := netdiag.BindToDevice(iface); bind != nil {
		return bind(network, address, c)
	}
	return nil
}

// feedLookupResolvers answer a bound feed's name lookup when the router's resolv.conf names only
// something local, which a socket bound to a tunnel cannot reach.
var feedLookupResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// feedResolver keeps the feed's name lookup on the same path as the feed. A socket option on the dialer
// does not reach the resolver, which opens sockets of its own, and the name is the part a provider
// reads for free: peer.antifilter.download in plaintext says what the bound TLS connection hid.
//
// The servers stay the router's own resolv.conf where they can be reached through a tunnel. A local one
// (127.0.0.1, a LAN forwarder) is swapped for a public resolver only while the socket is really bound;
// on the ordinary path, which a group ending in direct can fall to, the lookup is left as it was.
func (s *Server) feedResolver(via string, bind func(network, address string, c syscall.RawConn) error) *net.Resolver {
	var next atomic.Uint32
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if iface, err := s.feedIface(via); err == nil && iface != "" && !publicResolverAddr(address) {
				address = feedLookupResolvers[int(next.Add(1)-1)%len(feedLookupResolvers)]
			} else if err == nil && iface == "" {
				return s.dialLookup(ctx, network, address)
			}
			d := net.Dialer{Timeout: 5 * time.Second, Control: bind}
			return d.DialContext(ctx, network, address)
		},
	}
}

// publicResolverAddr reports whether a resolver address from resolv.conf can answer through a tunnel:
// not loopback, private or link-local. On a bound socket those would time out instead of answering.
func publicResolverAddr(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	return !isInternalDialIP(net.ParseIP(strings.Trim(host, "[]")))
}
