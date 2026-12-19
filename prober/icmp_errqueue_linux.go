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
	"encoding/binary"
	"net"
	"syscall"
)

// enableErrorQueue makes the kernel queue the ICMP errors for the socket's packets, for readFragNeeded.
func enableErrorQueue(c net.PacketConn) error {
	return withFD(c, func(fd int) error {
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_RECVERR, 1)
	})
}

// readFragNeeded empties the socket's error queue after a read failed with EMSGSIZE.
// ok is true when a router refused our echo request to dst: mtu is the next-hop MTU it reported.
func readFragNeeded(c net.PacketConn, dst net.IP, seq int) (mtu int, router string, ok bool) {
	_ = withFD(c, func(fd int) error {
		// The data of a queued error is the packet that caused it, from the ICMP header on.
		buf := make([]byte, 8)
		oob := make([]byte, 512)
		for {
			n, oobn, _, from, err := syscall.Recvmsg(fd, buf, oob, syscall.MSG_ERRQUEUE|syscall.MSG_DONTWAIT)
			if err != nil {
				return err
			}
			// A raw socket also gets the errors for other sockets' packets.
			sa, isV4 := from.(*syscall.SockaddrInet4)
			if !isV4 || !dst.Equal(sa.Addr[:]) || !isEchoRequest(buf[:n], seq) {
				continue
			}
			cmsgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
			if err != nil {
				continue
			}
			for _, cm := range cmsgs {
				if cm.Header.Level != syscall.IPPROTO_IP || cm.Header.Type != syscall.IP_RECVERR {
					continue
				}
				if m, r, found := parseFragNeeded(cm.Data); found {
					mtu, router, ok = m, r, true
				}
			}
		}
	})
	return mtu, router, ok
}

// isEchoRequest reports whether b is the ICMP header of an IPv4 echo request with sequence number seq.
// It does not check the ID: the kernel replaces ours on an unprivileged socket.
func isEchoRequest(b []byte, seq int) bool {
	return len(b) >= 8 && b[0] == 8 && b[1] == 0 && int(binary.BigEndian.Uint16(b[6:])) == seq
}

// parseFragNeeded decodes the data of an IP_RECVERR control message:
// a struct sock_extended_err followed by the address of the router that sent the error.
// ok is true only for a "fragmentation needed" error that came from the network.
func parseFragNeeded(data []byte) (mtu int, router string, ok bool) {
	const (
		eeLen      = 16        // sizeof(struct sock_extended_err)
		eeOrigin   = 4         // ee_origin
		eeInfo     = 8         // ee_info, which holds the MTU
		sinAddr    = eeLen + 4 // sockaddr_in.sin_addr
		originICMP = 2         // SO_EE_ORIGIN_ICMP
		maxInt32   = 1<<31 - 1
	)
	if len(data) < eeLen || binary.NativeEndian.Uint32(data) != uint32(syscall.EMSGSIZE) || data[eeOrigin] != originICMP {
		return 0, "", false
	}
	// A value that does not fit an int on a 32-bit platform is not a valid MTU either.
	if info := binary.NativeEndian.Uint32(data[eeInfo:]); info <= maxInt32 {
		mtu = int(info)
	}
	if len(data) >= sinAddr+net.IPv4len && binary.NativeEndian.Uint16(data[eeLen:]) == syscall.AF_INET {
		router = net.IP(data[sinAddr : sinAddr+net.IPv4len]).String()
	}
	return mtu, router, true
}
