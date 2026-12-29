// Package rtwatch hears from the kernel what a periodic look finds many seconds later: that `ip rule`s were
// taken off the router, and that a network device went up or down.
//
// netifd drops every rule on the router when it starts, and systemd-networkd those it did not make. A
// device that goes down takes the routes through it along, and they do not come back with it. Either way
// WayHop's routing leads nowhere, and the listed traffic goes out through the provider until it is put
// back.
package rtwatch

import (
	"bytes"
	"encoding/binary"
)

// linux/rtnetlink.h and linux/if_link.h.
const (
	nlmsgHdrLen  = 16
	ifinfomsgLen = 16
	rtmNewLink   = 16
	rtmDelLink   = 17
	rtmDelRule   = 33
	iflaIfname   = 3
	iffUp        = 1

	// The multicast groups: RTNLGRP_LINK, RTNLGRP_IPV4_RULE and RTNLGRP_IPV6_RULE.
	linkGroup  = 1
	ruleGroups = 1<<(8-1) | 1<<(19-1)
)

// messages calls visit with the type and the body of every message in a datagram from the kernel.
func messages(b []byte, visit func(kind uint16, body []byte)) {
	for len(b) >= nlmsgHdrLen {
		size := int(binary.NativeEndian.Uint32(b))
		if size < nlmsgHdrLen || size > len(b) {
			return
		}
		visit(binary.NativeEndian.Uint16(b[4:]), b[nlmsgHdrLen:size])
		b = b[min((size+3)&^3, len(b)):]
	}
}

// removesRule reports whether a datagram announces a rule taken away.
func removesRule(b []byte) (removed bool) {
	messages(b, func(kind uint16, _ []byte) { removed = removed || kind == rtmDelRule })
	return removed
}

// turnedLinks calls visit with the name of every device a datagram announces as new, gone, or switched up
// or down. The kernel announces a device for much else (every scan of a Wi-Fi card, for one).
func turnedLinks(b []byte, visit func(name string)) {
	messages(b, func(kind uint16, body []byte) {
		if kind != rtmNewLink && kind != rtmDelLink || len(body) < ifinfomsgLen {
			return
		}
		if changed := binary.NativeEndian.Uint32(body[12:]); kind == rtmNewLink && changed&iffUp == 0 {
			return
		}
		for a := body[ifinfomsgLen:]; len(a) >= 4; {
			size := int(binary.NativeEndian.Uint16(a))
			if size < 4 || size > len(a) {
				return
			}
			if binary.NativeEndian.Uint16(a[2:]) == iflaIfname {
				visit(string(bytes.TrimRight(a[4:size], "\x00")))
				return
			}
			a = a[min((size+3)&^3, len(a)):]
		}
	})
}
