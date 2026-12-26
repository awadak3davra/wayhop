//go:build !linux

package server

import (
	"errors"
	"net/netip"
)

// readFIBRoute has no kernel to ask off Linux.
func readFIBRoute(netip.Addr) (fibRoute, error) {
	return fibRoute{}, errors.New("no Linux routing table here")
}
