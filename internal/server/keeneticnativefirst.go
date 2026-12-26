package server

import (
	"wayhop/internal/nativeplan"
	"wayhop/internal/platform"
)

// On KeeneticOS an AmneziaWG connection is the router's own first: amneziawg-go is slower, holds memory,
// and is for a router whose KeeneticOS is too old and has no newer one. So what is said of a connection
// the router does not run names the component or the update before it names the plugin.
const (
	keeneticAWGComponentRemedy = "Install the WireGuard component in KeeneticOS (System settings, Component options): the next Apply then puts this connection on the router's own AmneziaWG."
	keeneticAWGMovedNote       = "KeeneticOS's own AmneziaWG now carries connections that still run on amneziawg-go (%s): the next Apply moves them to it."
)

// keeneticNativeFirst words the review of an AmneziaWG connection KeeneticOS does not run itself, with
// amneziawg-go on the router or without. ok is false where neither a component nor an update would change
// that: the engine was chosen, or settings are missing.
func keeneticNativeFirst(u nativeplan.UserspaceEndpoint, installed bool) (detail, remedy string, ok bool) {
	switch {
	case u.Component && installed:
		return "This connection runs on amneziawg-go, which is slower than the router's own AmneziaWG, because the WireGuard component of KeeneticOS is not installed.",
			keeneticAWGComponentRemedy, true
	case u.Component:
		return "This connection cannot come up: KeeneticOS runs AmneziaWG itself, but its WireGuard component is not installed.",
			keeneticAWGComponentRemedy, true
	case u.Release != "" && installed:
		return "This connection runs on amneziawg-go, which is slower than the router's own AmneziaWG: that one carries its settings from KeeneticOS " + u.Release + " on.",
			"Update KeeneticOS to " + u.Release + " or newer if there is such an update for this router: the next Apply then puts this connection on the router's own AmneziaWG.", true
	case u.Release != "":
		return "This connection cannot come up: the router's own AmneziaWG carries its settings from KeeneticOS " + u.Release + " on.",
			"Update KeeneticOS to " + u.Release + " or newer: the next Apply then puts this connection on the router's own AmneziaWG. Only if there is no such update for this router, install amneziawg-go on the Components page.", true
	}
	return "", "", false
}

// userspaceNotInstalled is the review of a connection that needs amneziawg-go on a router without it.
func userspaceNotInstalled(u nativeplan.UserspaceEndpoint, p platform.Platform) (detail, remedy string) {
	if p == platform.Keenetic {
		if d, r, ok := keeneticNativeFirst(u, false); ok {
			return d, r
		}
	}
	detail = "This connection runs on WayHop's userspace AmneziaWG because " + u.Reason + ", and amneziawg-go is not installed, so it cannot come up."
	if p == platform.Keenetic && u.Code == platform.ReasonOperatorChoice {
		return detail, "Install AmneziaWG 3 (amneziawg-go) through the Updater, or set the connection's engine back to Automatic."
	}
	return detail, "Install AmneziaWG 3 (amneziawg-go) through the Updater, or disable the connection."
}
