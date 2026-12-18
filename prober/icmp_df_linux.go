// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

package prober

import (
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// setIPv6DontFragment stops the kernel fragmenting outgoing IPv6 packets.
// IPV6_PMTUDISC_PROBE also ignores the cached path MTU, so every probe goes
// out on the wire and a router answers with a fresh "packet too big",
// instead of the send failing locally once the kernel has learned the PMTU.
func setIPv6DontFragment(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
}

// setIPv4DontFragment makes the kernel ignore the cached path MTU for our
// raw IP_HDRINCL sends (we set DF in the header ourselves). Without it, once
// a router has reported "fragmentation needed", later probes fail locally
// with EMSGSIZE until the PMTU cache expires, and the MTU is no longer seen.
func setIPv4DontFragment(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
}

// enableUnprivilegedDontFragment sets don't fragment on an unprivileged ICMP
// socket and asks the kernel to queue ICMP errors for readTooBigError.
func enableUnprivilegedDontFragment(c syscall.Conn, v6 bool) error {
	rc, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	err = rc.Control(func(fd uintptr) {
		if v6 {
			if serr = setIPv6DontFragment(fd); serr == nil {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVERR, 1)
			}
			return
		}
		if serr = setIPv4DontFragment(fd); serr == nil {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVERR, 1)
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// readTooBigError drains the socket error queue after a read failed with
// EMSGSIZE. It returns the next-hop MTU and the router that reported it; both
// are zero if the kernel gave no details.
func readTooBigError(c syscall.Conn) (mtu int, router string) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, ""
	}
	buf := make([]byte, 128)
	oob := make([]byte, 512)
	_ = rc.Control(func(fd uintptr) {
		for {
			_, oobn, _, _, err := unix.Recvmsg(int(fd), buf, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
			if err != nil {
				return
			}
			cmsgs, err := unix.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				return
			}
			for _, cm := range cmsgs {
				if m, r, ok := parseTooBigError(cm.Header.Level, cm.Header.Type, cm.Data); ok {
					mtu, router = m, r
					return
				}
			}
		}
	})
	return mtu, router
}

// parseTooBigError decodes an IP_RECVERR / IPV6_RECVERR control message: a
// struct sock_extended_err followed by the sockaddr of the offending router.
// ok is true only for a "packet too big" error that came from the network.
func parseTooBigError(level, typ int32, data []byte) (mtu int, router string, ok bool) {
	const (
		eeLen      = 16 // sizeof(struct sock_extended_err)
		eeOrigin   = 4
		eeInfo     = 8
		sin4Addr   = eeLen + 4 // sockaddr_in.sin_addr
		sin6Addr   = eeLen + 8 // sockaddr_in6.sin6_addr
		sin4AddrTo = sin4Addr + net.IPv4len
		sin6AddrTo = sin6Addr + net.IPv6len
	)
	var origin byte
	switch {
	case level == unix.IPPROTO_IP && typ == unix.IP_RECVERR:
		origin = unix.SO_EE_ORIGIN_ICMP
	case level == unix.IPPROTO_IPV6 && typ == unix.IPV6_RECVERR:
		origin = unix.SO_EE_ORIGIN_ICMP6
	default:
		return 0, "", false
	}
	if len(data) < eeLen {
		return 0, "", false
	}
	if binary.NativeEndian.Uint32(data) != uint32(unix.EMSGSIZE) || data[eeOrigin] != origin {
		return 0, "", false
	}
	mtu = int(binary.NativeEndian.Uint32(data[eeInfo:]))

	if len(data) >= eeLen+2 {
		switch family := binary.NativeEndian.Uint16(data[eeLen:]); {
		case family == unix.AF_INET && len(data) >= sin4AddrTo:
			router = net.IP(data[sin4Addr:sin4AddrTo]).String()
		case family == unix.AF_INET6 && len(data) >= sin6AddrTo:
			router = net.IP(data[sin6Addr:sin6AddrTo]).String()
		}
	}
	return mtu, router, true
}
