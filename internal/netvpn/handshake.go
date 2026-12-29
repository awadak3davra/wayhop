package netvpn

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// LastHandshake is when the WireGuard or AmneziaWG interface iface last shook hands with a server, zero for
// never, and how many bytes it has received; false when the router's tools do not know such a tunnel. It asks
// for these alone, so no private key is read.
func LastHandshake(ctx context.Context, iface string) (at time.Time, rx int64, ok bool) {
	if ValidInterfaceName(iface) != nil {
		return at, 0, false
	}
	for _, bin := range []string{"wg", "awg"} {
		ask := func(what string) string {
			out, err := exec.CommandContext(ctx, bin, "show", iface, what).Output()
			if err != nil {
				return "" // not installed, or the interface is the other one's
			}
			return string(out)
		}
		if at, ok = parseHandshakes(ask("latest-handshakes")); ok {
			return at, parseReceived(ask("transfer")), true
		}
	}
	return at, 0, false
}

// parseReceived adds up the received bytes of "<public key>\t<received>\t<sent>" lines.
func parseReceived(out string) (sum int64) {
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Split(line, "\t"); len(f) == 3 {
			n, _ := strconv.ParseInt(f[1], 10, 64)
			sum += n
		}
	}
	return sum
}

// parseHandshakes reads "<public key>\t<unix time>" lines and returns the latest; false when there is none.
func parseHandshakes(out string) (at time.Time, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		_, sec, found := strings.Cut(strings.TrimSpace(line), "\t")
		n, err := strconv.ParseInt(sec, 10, 64)
		if !found || err != nil {
			continue
		}
		ok = true
		if t := time.Unix(n, 0); n > 0 && t.After(at) {
			at = t
		}
	}
	return at, ok
}
