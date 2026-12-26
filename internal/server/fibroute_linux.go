//go:build linux

package server

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const rtmFIBMatch = 0x2000 // RTM_F_FIB_MATCH (4.13): answer with the table's route, not the lookup's result

// readFIBRoute asks the kernel which route it uses for dst, over netlink. No `ip` says it on every
// router: BusyBox's prints no protocol and ignores `proto` as a filter, so a host route netifd had set
// to the same server was read as ours. A zero answer is "no route".
func readFIBRoute(dst netip.Addr) (fibRoute, error) {
	if !dst.Is4() {
		return fibRoute{}, errors.New("not an IPv4 address")
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return fibRoute{}, err
	}
	defer func() { _ = syscall.Close(fd) }()
	tv := syscall.NsecToTimeval((3 * time.Second).Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return fibRoute{}, err
	}
	req := make([]byte, syscall.NLMSG_HDRLEN+syscall.SizeofRtMsg+8)
	binary.NativeEndian.PutUint32(req[0:4], uint32(len(req)))
	binary.NativeEndian.PutUint16(req[4:6], syscall.RTM_GETROUTE)
	binary.NativeEndian.PutUint16(req[6:8], syscall.NLM_F_REQUEST)
	binary.NativeEndian.PutUint32(req[8:12], 1)
	rtm := req[syscall.NLMSG_HDRLEN:]
	rtm[0], rtm[1] = syscall.AF_INET, 32
	binary.NativeEndian.PutUint32(rtm[8:12], rtmFIBMatch)
	attr := rtm[syscall.SizeofRtMsg:]
	binary.NativeEndian.PutUint16(attr[0:2], 8)
	binary.NativeEndian.PutUint16(attr[2:4], syscall.RTA_DST)
	a4 := dst.As4()
	copy(attr[4:8], a4[:])
	if err := syscall.Sendto(fd, req, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fibRoute{}, err
	}
	buf := make([]byte, 8192)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return fibRoute{}, err
	}
	route, oif, err := parseFIBAnswer(buf[:n])
	if err != nil || oif == 0 {
		return route, err
	}
	link, err := net.InterfaceByIndex(oif)
	if err != nil {
		return fibRoute{}, err
	}
	route.Dev = link.Name
	return route, nil
}

// parseFIBAnswer reads the kernel's one answer: the route's protocol and its device's index.
func parseFIBAnswer(b []byte) (route fibRoute, oif int, err error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return fibRoute{}, 0, err
	}
	for i := range msgs {
		m := &msgs[i]
		switch m.Header.Type {
		case syscall.NLMSG_ERROR:
			if len(m.Data) < 4 {
				return fibRoute{}, 0, syscall.EINVAL
			}
			errno := syscall.Errno(-int32(binary.NativeEndian.Uint32(m.Data[:4])))
			if errno == syscall.ENETUNREACH || errno == syscall.EHOSTUNREACH {
				return fibRoute{}, 0, nil
			}
			return fibRoute{}, 0, errno
		case syscall.RTM_NEWROUTE:
			if len(m.Data) < syscall.SizeofRtMsg {
				return fibRoute{}, 0, syscall.EINVAL
			}
			route.Proto = m.Data[5]
			attrs, err := syscall.ParseNetlinkRouteAttr(m)
			if err != nil {
				return fibRoute{}, 0, err
			}
			for _, a := range attrs {
				if a.Attr.Type == syscall.RTA_OIF && len(a.Value) >= 4 {
					oif = int(binary.NativeEndian.Uint32(a.Value[:4]))
				}
			}
			return route, oif, nil
		}
	}
	return fibRoute{}, 0, errors.New("the kernel gave no route in its answer")
}
