package health

import "time"

// Whether a silent tunnel's server still answers.
//
// Every exit that was down was shown with "handshake not received", worked out from the failed probe alone. A
// WireGuard server that answers but cannot reach the Internet (no forwarding, no masquerading, its own link
// down) was so described as one that never answered, and the advice was to hide the traffic better, which
// cannot help there. The tunnel itself knows when its server last answered.

// Handshake is what a WireGuard or AmneziaWG tunnel says of its server: At is when the two last shook hands,
// zero for never, and Heard a moment since which something has come from it, zero when not known. Known is
// false where nothing was read: another protocol, or no reading yet.
//
// Lacks says why nothing could be read: the router was to run the tunnel itself and has no packages for its
// protocol, "WireGuard" or "AmneziaWG". A firmware update of OpenWrt keeps the settings and drops them.
// Stopped says the router has the packages and the tunnel's device is off or gone all the same.
type Handshake struct {
	Known     bool
	At, Heard time.Time
	Lacks     string
	Stopped   bool
}

const (
	// handshakeLife is WireGuard's own: a session older than this carries nothing.
	handshakeLife = 3 * time.Minute
	// heardLife is how long something received shows that the server is there: it confirms the probes, which
	// go out every few seconds, and falls silent with them unanswered.
	heardLife = 45 * time.Second
)

// SetHandshakes installs what reads a tunnel's last handshake, by connection and kernel interface. It is asked
// on every health tick, so it answers at once.
func (m *Monitor) SetHandshakes(fn func(id, iface string) Handshake) {
	m.coreMu.Lock()
	m.handshake = fn
	m.coreMu.Unlock()
}

// sayHandshake puts the tunnel's own answer into the view of an exit that is down, and reports whether that
// names the cause: the server answers, or the router does not run the tunnel. Only what it sent since the exit went down counts. An earlier
// handshake says nothing of the server now, and a new one is made every two minutes, so what the tunnel
// received tells sooner: a server that has nothing to pass on still confirms, within ten seconds, that it hears.
func (m *Monitor) sayHandshake(v *View, iface string) bool {
	m.coreMu.RLock()
	fn := m.handshake
	m.coreMu.RUnlock()
	if fn == nil {
		return false
	}
	v.Handshake = "unknown"
	h := fn(v.ID, iface)
	const update = "A firmware update removes its packages. "
	switch h.Lacks {
	case "WireGuard":
		v.CauseID, v.Cause = causeWireGuardMissing, "The router cannot run WireGuard now"
		v.CauseFix = update + "Settings, Who runs WireGuard and AmneziaWG, has the button that brings it back."
		return true
	case "AmneziaWG":
		v.CauseID, v.Cause = causeAmneziaWGMissing, "The router cannot run AmneziaWG now"
		v.CauseFix = update + "Install AmneziaWG on the Components page."
		return true
	}
	if h.Stopped {
		// Nothing is sent to the server then, and the advice for one that does not answer cannot help.
		v.CauseID, v.Cause = causeTunnelStopped, "The tunnel is not running on the router"
		v.CauseFix = "It was stopped on the router or could not start there. Start the tunnel on the Connections page."
		return true
	}
	if !h.Known {
		return false
	}
	now := time.UnixMilli(nowMS())
	// A time ahead of now is a clock that was set back, and says nothing.
	since := func(at time.Time, life time.Duration) bool {
		return at.UnixMilli() >= v.DownSinceMs && now.Sub(at) <= life && now.Sub(at) >= -10*time.Second
	}
	if !since(h.At, handshakeLife) && !since(h.Heard, heardLife) {
		if now.Sub(h.At) > handshakeLife && now.Sub(h.Heard) > handshakeLife {
			v.Handshake = "failed"
		}
		return false
	}
	v.Handshake = "ok"
	v.CauseID, v.Cause = causeServerNoInternet, "The server answers, but nothing opens through it"
	v.CauseFix = "The tunnel itself is up. If the server is yours, check its Internet access, IP forwarding and masquerading, and that the Address here is the one it issued. Otherwise try another server, or AmneziaWG: some networks let a tunnel start and then cut it."
	return true
}
