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

package prober

import (
	"context"
	"encoding/binary"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// enableErrorQueue makes the kernel queue the ICMP errors for the socket's packets, for readTooBig.
func enableErrorQueue(c net.PacketConn, v6 bool) error {
	return withFD(c, func(fd int) error {
		if v6 {
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, 1)
		}
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_RECVERR, 1)
	})
}

// readTooBig scans queued errors until it finds a matching reply or the queue is empty.
// ok is true when a router refused our echo request to dst: mtu is the next-hop MTU it reported.
// id is the ID of the echo request, or unknownID.
func readTooBig(ctx context.Context, c net.PacketConn, dst net.IP, id, seq int) (mtu int, router string, ok bool) {
	_ = withFD(c, func(fd int) error {
		// The data of a queued error is the packet that caused it, from the ICMP header on.
		buf := make([]byte, 8)
		oob := make([]byte, 512)
		for ctx.Err() == nil {
			n, oobn, _, from, err := syscall.Recvmsg(fd, buf, oob, syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
			if err != nil {
				return err
			}
			// A raw socket also gets the errors for other sockets' packets.
			var to net.IP
			var echoRequest byte
			switch sa := from.(type) {
			case *syscall.SockaddrInet4:
				to, echoRequest = sa.Addr[:], 8
			case *syscall.SockaddrInet6:
				to, echoRequest = sa.Addr[:], 128
			}
			if !dst.Equal(to) || !isEchoRequest(buf[:n], echoRequest, id, seq) {
				continue
			}
			cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				continue
			}
			for _, cm := range cmsgs {
				if m, r, found := parseTooBig(cm.Header.Level, cm.Header.Type, cm.Data); found {
					mtu, router, ok = m, r, true
					return nil
				}
			}
		}
		return ctx.Err()
	})
	return mtu, router, ok
}

// isEchoRequest reports whether b is the ICMP header of an echo request (type typ) with this ID and sequence number.
// It does not check an ID of unknownID: the kernel replaces ours on an unprivileged socket.
func isEchoRequest(b []byte, typ byte, id, seq int) bool {
	if len(b) < 8 || b[0] != typ || b[1] != 0 {
		return false
	}
	if id != unknownID && int(binary.BigEndian.Uint16(b[4:])) != id {
		return false
	}
	return int(binary.BigEndian.Uint16(b[6:])) == seq
}

// parseTooBig decodes an IP_RECVERR or IPV6_RECVERR control message:
// a struct sock_extended_err followed by the address of the router that sent the error.
// ok is true only for a "fragmentation needed" or "packet too big" error that came from the network.
// The layout of the struct is that of unix.SockExtendedErr in golang.org/x/sys.
func parseTooBig(level, typ int32, data []byte) (mtu int, router string, ok bool) {
	const (
		eeLen    = 16 // sizeof(struct sock_extended_err)
		eeOrigin = 4  // ee_origin
		eeType   = 5
		eeCode   = 6
		eeInfo   = 8         // ee_info, which holds the MTU
		sinAddr  = eeLen + 4 // sockaddr_in.sin_addr
		sin6Addr = eeLen + 8 // sockaddr_in6.sin6_addr
		maxInt32 = 1<<31 - 1
	)
	var origin, icmpType, code byte
	switch {
	case level == syscall.IPPROTO_IP && typ == syscall.IP_RECVERR:
		origin, icmpType, code = unix.SO_EE_ORIGIN_ICMP, 3, 4 // Destination Unreachable, Fragmentation Needed
	case level == syscall.IPPROTO_IPV6 && typ == syscall.IPV6_RECVERR:
		origin, icmpType, code = unix.SO_EE_ORIGIN_ICMP6, 2, 0 // Packet Too Big
	default:
		return 0, "", false
	}
	if len(data) < eeLen || binary.NativeEndian.Uint32(data) != uint32(syscall.EMSGSIZE) {
		return 0, "", false
	}
	if data[eeOrigin] != origin || data[eeType] != icmpType || data[eeCode] != code {
		return 0, "", false
	}
	// A value that does not fit an int on a 32-bit platform is not a valid MTU either.
	if info := binary.NativeEndian.Uint32(data[eeInfo:]); info <= maxInt32 {
		mtu = int(info)
	}
	if len(data) >= eeLen+2 {
		switch family := binary.NativeEndian.Uint16(data[eeLen:]); {
		case family == syscall.AF_INET && len(data) >= sinAddr+net.IPv4len:
			router = net.IP(data[sinAddr : sinAddr+net.IPv4len]).String()
		case family == syscall.AF_INET6 && len(data) >= sin6Addr+net.IPv6len:
			router = net.IP(data[sin6Addr : sin6Addr+net.IPv6len]).String()
		}
	}
	return mtu, router, true
}
