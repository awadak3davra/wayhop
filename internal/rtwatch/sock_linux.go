//go:build linux

package rtwatch

import (
	"context"
	"errors"
	"os"
	"syscall"
)

// The multicast groups: RTNLGRP_LINK, RTNLGRP_IPV4_RULE and RTNLGRP_IPV6_RULE.
const (
	linkGroup  = 1
	ruleGroups = 1<<(8-1) | 1<<(19-1)
)

// RulesRemoved gives a channel that holds one signal once rules have been taken away since it was last
// read, however many. nil where the kernel does not tell: a receive from it then never comes.
func RulesRemoved(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)
	if !listen(ctx, ruleGroups, func(b []byte) {
		if b != nil && !removesRule(b) {
			return
		}
		select {
		case out <- struct{}{}:
		default:
		}
	}) {
		return nil
	}
	return out
}

// LinksTurned gives a channel of the devices want accepts, each named as it appears, goes up, goes
// down or disappears. Names nobody reads are dropped once a few wait: whoever is that far behind has to look for
// itself. nil as RulesRemoved's.
func LinksTurned(ctx context.Context, want func(name string) bool) <-chan string {
	out := make(chan string, 16)
	if !listen(ctx, linkGroup, func(b []byte) {
		turnedLinks(b, func(name string) {
			if !want(name) {
				return
			}
			select {
			case out <- name:
			default:
			}
		})
	}) {
		return nil
	}
	return out
}

// listen hands every datagram of the multicast groups to heard until ctx is done, and nil in place of those
// the socket had no room for.
func listen(ctx context.Context, groups uint32, heard func(b []byte)) bool {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, syscall.NETLINK_ROUTE)
	if err != nil {
		return false
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: groups}); err != nil {
		_ = syscall.Close(fd)
		return false
	}
	f := os.NewFile(uintptr(fd), "rtnetlink") // non-blocking, so Close ends a Read under way
	context.AfterFunc(ctx, func() { _ = f.Close() })
	go func() {
		defer f.Close()
		buf := make([]byte, 1<<13)
		for {
			n, err := f.Read(buf)
			switch {
			case err == nil:
				heard(buf[:n])
			case errors.Is(err, syscall.ENOBUFS):
				heard(nil)
			default:
				return
			}
		}
	}()
	return true
}
