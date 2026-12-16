package plugin

import (
	"fmt"
	"math"

	"wayhop/internal/awg"
)

// AWGFinding is one thing AWGCheck has to say about a connection's AmneziaWG settings. Level "error"
// is a value the tunnel cannot come up with (or, on an older kernel module, must not be given);
// "warn" is one it comes up with that is likely to hurt.
type AWGFinding struct {
	Level string `json:"level"`
	Param string `json:"param,omitempty"` // the setting's name as a .conf writes it ("Jmin", "I2"); "" for a combination
	Text  string `json:"text"`
}

// AWGCheck reads a connection's AmneziaWG settings (its Params) the way awgUAPI does, but says
// everything at once and before anything runs: the form and the import preview show it while the
// operator can still change a value, on every path, where awgUAPI speaks only when amneziawg-go is
// about to be configured and stops at the first problem. Keys, addresses and the peer are not its
// business; the form checks those. The rules are awgUAPI's, and a test holds them together: every
// value awgUAPI refuses is an error here.
func AWGCheck(p map[string]any) []AWGFinding {
	out := []AWGFinding{}
	bad := func(param, format string, a ...any) {
		out = append(out, AWGFinding{Level: "error", Param: param, Text: fmt.Sprintf(format, a...)})
	}
	warn := func(param, format string, a ...any) {
		out = append(out, AWGFinding{Level: "warn", Param: param, Text: fmt.Sprintf(format, a...)})
	}

	num := func(field, name string, max uint64) (uint64, bool) {
		v, set, err := uapiUint(p, field, name, max)
		if err != nil {
			bad(name, "%v", err)
			return 0, false
		}
		return v, set
	}

	jc, _ := num("jc", "Jc", 128)
	jmin, _ := num("jmin", "Jmin", awg.MaxDatagram)
	jmax, jmaxSet := num("jmax", "Jmax", awg.MaxDatagram)
	if jc > 0 && jmin > jmax {
		if !jmaxSet {
			bad("Jmax", "Jmax is not set while Jmin is %d: an unset Jmax is 0, and Jmin may not be above it", jmin)
		} else {
			bad("Jmin", "Jmin %d is above Jmax %d; the junk packet size is picked between them", jmin, jmax)
		}
	}

	var s [4]uint64
	for i := range s {
		s[i], _ = num(fmt.Sprintf("s%d", i+1), fmt.Sprintf("S%d", i+1), math.MaxUint16)
	}
	if s[0]+56 == s[1] {
		warn("S2", "S1 + 56 = S2 (%d + 56 = %d): the handshake initiation and response come out the same size, which upstream's documentation rules out", s[0], s[1])
	}

	type span struct{ lo, hi uint32 }
	h := [4]span{{1, 1}, {2, 2}, {3, 3}, {4, 4}}
	hOK := [4]bool{true, true, true, true}
	hRange := false
	for i := range h {
		v := numStr(p[fmt.Sprintf("h%d", i+1)])
		if v == "" {
			continue
		}
		lo, hi, err := awg.ParseRange(v, math.MaxUint32)
		if err != nil {
			bad(fmt.Sprintf("H%d", i+1), "H%d: %v", i+1, err)
			hOK[i] = false
			continue
		}
		h[i] = span{lo, hi}
		hRange = hRange || lo < hi
	}
	for i := range h {
		for j := i + 1; j < len(h); j++ {
			if hOK[i] && hOK[j] && h[i].lo <= h[j].hi && h[j].lo <= h[i].hi {
				bad(fmt.Sprintf("H%d", j+1), "H%d and H%d overlap; every message type needs its own value (an unset H keeps WireGuard's type %d)", i+1, j+1, j+1)
			}
		}
	}

	for i := 1; i <= 5; i++ {
		name := fmt.Sprintf("I%d", i)
		v := p[fmt.Sprintf("i%d", i)]
		raw, isStr := v.(string)
		if !isStr {
			if v != nil {
				warn(name, "%s is not text, so it is not sent", name)
			}
			continue
		}
		if problem := awg.IPacketProblem(raw); problem != "" {
			bad(name, "%s: %s; a kernel module older than 3.1.20261113 corrupts its memory on it", name, problem)
			continue
		}
		_, note, err := awg.GoIPacket(raw)
		if err != nil {
			bad(name, "%s: %v", name, err)
		} else if note != "" {
			warn(name, "%s: %s", name, note)
		}
	}

	hpk, err := uapiKey(p, "header_protection_key", "HeaderProtectionKey", false)
	if err != nil {
		bad("HeaderProtectionKey", "%v", err)
	} else if hpk != "" {
		for i, v := range s {
			if v < 12 {
				bad(fmt.Sprintf("S%d", i+1), "S%d is %d; with a HeaderProtectionKey every S1-S4 must be at least 12, the size of the nonce it carries", i+1, v)
			}
		}
	}

	for _, f := range []struct{ key, name string }{
		{"content_padding_addition", "ContentPaddingAddition"}, {"rekey_after_time", "RekeyAfterTime"},
		{"rekey_timeout", "RekeyTimeout"}, {"reject_after_time", "RejectAfterTime"},
		{"keepalive_timeout", "KeepaliveTimeout"}, {"max_handshake_attempts", "MaxHandshakeAttempts"},
	} {
		if v := numStr(p[f.key]); v != "" {
			if _, _, err := awg.ParseRange(v, math.MaxUint16); err != nil {
				bad(f.name, "%s: %v", f.name, err)
			}
		}
	}

	rt, _, err := uapiBool(p, "random_trailers", "RandomTrailers")
	if err != nil {
		bad("RandomTrailers", "%v", err)
	}
	if _, _, err := uapiBool(p, "disable_cookies", "DisableCookies"); err != nil {
		bad("DisableCookies", "%v", err)
	}
	if rt && jc > 0 && s != [4]uint64{} && hRange {
		warn("RandomTrailers", "RandomTrailers with junk packets, S1-S4 paddings and H ranges lost 37-55%% of packets in a measurement on upstream 3.1.20260812; if the tunnel drops packets, this combination is the first suspect")
	}
	return out
}
