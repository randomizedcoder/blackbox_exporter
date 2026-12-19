// Copyright The Prometheus Authors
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
)

// The origins of a struct sock_extended_err, from linux/errqueue.h.
const (
	soEEOriginICMP  = 2
	soEEOriginICMP6 = 3
)

// ignoreCachedPathMTU makes the kernel send our don't fragment packets whatever path MTU it has cached for the target.
// Without it, one "fragmentation needed" reply makes every larger probe fail on send with EMSGSIZE until the cache
// entry expires (10 minutes by default), even after the path accepts the packet again.
func ignoreCachedPathMTU(fd uintptr) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
}

// setIPv6DontFragment stops the kernel fragmenting the socket's packets.
// IPV6_PMTUDISC_PROBE also ignores the cached path MTU, as IP_PMTUDISC_PROBE does for IPv4.
func setIPv6DontFragment(fd uintptr) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER, syscall.IPV6_PMTUDISC_PROBE)
}

// setUnprivilegedIPv4DontFragment sets don't fragment on an unprivileged ICMP socket,
// and makes the kernel queue the ICMP errors for readTooBigError.
func setUnprivilegedIPv4DontFragment(fd uintptr) error {
	if err := ignoreCachedPathMTU(fd); err != nil {
		return err
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_RECVERR, 1)
}

// setUnprivilegedIPv6DontFragment is setUnprivilegedIPv4DontFragment for IPv6.
func setUnprivilegedIPv6DontFragment(fd uintptr) error {
	if err := setIPv6DontFragment(fd); err != nil {
		return err
	}
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, 1)
}

// readTooBigError empties the socket's error queue after a read failed with EMSGSIZE.
// It returns the next-hop MTU and the router that reported it. Both are zero when the queue has no such error.
func readTooBigError(fd uintptr) (mtu int, router string) {
	buf := make([]byte, 128)
	oob := make([]byte, 512)
	for {
		_, oobn, _, _, err := syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
		if err != nil {
			return mtu, router
		}
		cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
		if err != nil {
			return mtu, router
		}
		for _, cm := range cmsgs {
			if m, r, ok := parseTooBigError(cm.Header.Level, cm.Header.Type, cm.Data); ok {
				mtu, router = m, r
			}
		}
	}
}

// parseTooBigError decodes an IP_RECVERR or IPV6_RECVERR control message:
// a struct sock_extended_err followed by the address of the router that sent the error.
// ok is true only for a "packet too big" error that came from the network.
func parseTooBigError(level, typ int32, data []byte) (mtu int, router string, ok bool) {
	const (
		eeLen    = 16        // sizeof(struct sock_extended_err)
		eeOrigin = 4         // ee_origin
		eeInfo   = 8         // ee_info, which holds the MTU
		sin4Addr = eeLen + 4 // sockaddr_in.sin_addr
		sin6Addr = eeLen + 8 // sockaddr_in6.sin6_addr
	)
	var origin byte
	switch {
	case level == syscall.IPPROTO_IP && typ == syscall.IP_RECVERR:
		origin = soEEOriginICMP
	case level == syscall.IPPROTO_IPV6 && typ == syscall.IPV6_RECVERR:
		origin = soEEOriginICMP6
	default:
		return 0, "", false
	}
	if len(data) < eeLen || binary.NativeEndian.Uint32(data) != uint32(syscall.EMSGSIZE) || data[eeOrigin] != origin {
		return 0, "", false
	}
	mtu = int(binary.NativeEndian.Uint32(data[eeInfo:]))

	if len(data) >= eeLen+2 {
		switch family := binary.NativeEndian.Uint16(data[eeLen:]); {
		case family == syscall.AF_INET && len(data) >= sin4Addr+net.IPv4len:
			router = net.IP(data[sin4Addr : sin4Addr+net.IPv4len]).String()
		case family == syscall.AF_INET6 && len(data) >= sin6Addr+net.IPv6len:
			router = net.IP(data[sin6Addr : sin6Addr+net.IPv6len]).String()
		}
	}
	return mtu, router, true
}
