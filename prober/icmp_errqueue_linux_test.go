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
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// extendedErr builds the data of an IP_RECVERR or IPV6_RECVERR control message.
// offender is the sockaddr of the router, after its family.
func extendedErr(errno syscall.Errno, origin byte, info uint32, family uint16, offender ...byte) []byte {
	b := make([]byte, 18, 44)
	binary.NativeEndian.PutUint32(b, uint32(errno))
	b[4] = origin
	binary.NativeEndian.PutUint32(b[8:], info)
	binary.NativeEndian.PutUint16(b[16:], family)
	return append(b, offender...)
}

func TestParseTooBig(t *testing.T) {
	type result struct {
		mtu    int
		router string
		ok     bool
	}
	const (
		local, icmp, icmp6 = 1, 2, 3
		ip, ip6            = syscall.IPPROTO_IP, syscall.IPPROTO_IPV6
		recvErr, recvErr6  = syscall.IP_RECVERR, syscall.IPV6_RECVERR
		big                = syscall.EMSGSIZE
	)
	// sockaddr_in and sockaddr_in6 after the family: port, then for IPv6 the flow info, then the address.
	router := []byte{0, 0, 192, 0, 2, 254}
	router6 := append(make([]byte, 6), net.ParseIP("2001:db8::fe")...)
	tests := []struct {
		description string
		level, typ  int32
		data        []byte
		expected    result
	}{
		// Positive.
		{"ipv4 fragmentation needed", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_INET, router...), result{1400, "192.0.2.254", true}},
		{"ipv6 packet too big", ip6, recvErr6, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6...), result{1400, "2001:db8::fe", true}},
		// Negative.
		{"host unreachable", ip, recvErr, extendedErr(syscall.EHOSTUNREACH, icmp, 0, syscall.AF_INET, router...), result{}},
		{"local error", ip, recvErr, extendedErr(big, local, 1400, syscall.AF_INET, router...), result{}},
		{"ipv6 origin in an ipv4 message", ip, recvErr, extendedErr(big, icmp6, 1400, syscall.AF_INET, router...), result{}},
		{"another control message", ip, syscall.IP_TTL, extendedErr(big, icmp, 1400, syscall.AF_INET, router...), result{}},
		{"ipv4 type at the ipv6 level", ip6, recvErr, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6...), result{}},
		// Boundary.
		{"error struct only", ip, recvErr, extendedErr(big, icmp, 1400, 0)[:16], result{1400, "", true}},
		{"one byte short of the error struct", ip, recvErr, extendedErr(big, icmp, 1400, 0)[:15], result{}},
		{"ipv4 router address one byte short", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_INET, router[:5]...), result{1400, "", true}},
		{"ipv6 router address one byte short", ip6, recvErr6, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6[:21]...), result{1400, "", true}},
		{"largest mtu", ip6, recvErr6, extendedErr(big, icmp6, 1<<31-1, syscall.AF_INET6, router6...), result{1<<31 - 1, "2001:db8::fe", true}},
		{"mtu over the int32 range", ip6, recvErr6, extendedErr(big, icmp6, 1<<31, syscall.AF_INET6, router6...), result{0, "2001:db8::fe", true}},
		// Corner.
		{"router reported no mtu", ip, recvErr, extendedErr(big, icmp, 0, syscall.AF_INET, router...), result{0, "192.0.2.254", true}},
		{"no router address", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_UNSPEC), result{1400, "", true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, router, ok := parseTooBig(tc.level, tc.typ, tc.data)
			require.Equal(t, tc.expected, result{mtu, router, ok})
		})
	}
}

func TestIsEchoRequest(t *testing.T) {
	// Type, code, checksum, ID, sequence number.
	header := func(typ, code byte, seq uint16) []byte {
		return binary.BigEndian.AppendUint16([]byte{typ, code, 0xaa, 0xbb, 0x12, 0x34}, seq)
	}
	const v4, v6 = 8, 128
	tests := []struct {
		description string
		header      []byte
		typ         byte
		id, seq     int
		expected    bool
	}{
		// Positive.
		{"our ipv4 echo request", header(v4, 0, 7), v4, 0x1234, 7, true},
		{"our ipv6 echo request", header(v6, 0, 7), v6, 0x1234, 7, true},
		// Negative.
		{"another sequence number", header(v4, 0, 8), v4, 0x1234, 7, false},
		{"another id", header(v4, 0, 7), v4, 0x1235, 7, false},
		{"ipv4 echo reply", header(0, 0, 7), v4, 0x1234, 7, false},
		{"non-zero code", header(v4, 1, 7), v4, 0x1234, 7, false},
		// Boundary.
		{"one byte short", header(v4, 0, 7)[:7], v4, 0x1234, 7, false},
		// Corner: the kernel rewrites the ID on an unprivileged socket, so it is not compared.
		{"unknown id", header(v4, 0, 7), v4, unknownID, 7, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			require.Equal(t, tc.expected, isEchoRequest(tc.header, tc.typ, tc.id, tc.seq))
		})
	}
}

// FuzzParseTooBig checks that no control message makes parseTooBig panic or return an MTU it should not.
func FuzzParseTooBig(f *testing.F) {
	f.Add(int32(syscall.IPPROTO_IP), int32(syscall.IP_RECVERR), extendedErr(syscall.EMSGSIZE, 2, 1400, syscall.AF_INET, 0, 0, 192, 0, 2, 254))
	f.Add(int32(syscall.IPPROTO_IPV6), int32(syscall.IPV6_RECVERR), extendedErr(syscall.EMSGSIZE, 3, 1400, syscall.AF_INET6))
	f.Fuzz(func(t *testing.T, level, typ int32, data []byte) {
		mtu, router, ok := parseTooBig(level, typ, data)
		if mtu < 0 || (!ok && (mtu != 0 || router != "")) {
			t.Errorf("parseTooBig(%d, %d, %x) = %d, %q, %v", level, typ, data, mtu, router, ok)
		}
	})
}

// A router's reply needs a network, which the e2e tests have. These rows cover the errors that are not one.
func TestReadTooBig(t *testing.T) {
	// From a documentation range: nothing answers.
	dst := net.ParseIP("192.0.2.1")
	tests := []struct {
		description string
		// socket is false for a connection that is not a socket.
		socket bool
		// payload of an echo request to send first. Over the interface MTU, it queues a local error.
		payload  int
		expected bool
	}{
		// Negative.
		{description: "empty error queue", socket: true, expected: false},
		{description: "local error only", socket: true, payload: 65000, expected: false},
		// Corner.
		{description: "not a socket", expected: false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var conn net.PacketConn = notASocket{}
			if tc.socket {
				c, err := icmp.ListenPacket("udp4", "0.0.0.0")
				if err != nil {
					t.Skipf("cannot open an unprivileged socket: %v", err)
				}
				defer c.Close()
				conn = c.IPv4PacketConn().PacketConn
				require.NoError(t, setDontFragment(conn, false))
				require.NoError(t, enableErrorQueue(conn, false))
				if tc.payload > 0 {
					m := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{Seq: 7, Data: make([]byte, tc.payload)}}
					b, err := m.Marshal(nil)
					require.NoError(t, err)
					_, err = c.WriteTo(b, &net.UDPAddr{IP: dst})
					require.Error(t, err)
				}
			} else {
				require.ErrorIs(t, enableErrorQueue(conn, false), errors.ErrUnsupported)
			}
			mtu, router, ok := readTooBig(conn, dst, unknownID, 7)
			require.Equal(t, tc.expected, ok)
			require.Zero(t, mtu)
			require.Empty(t, router)
		})
	}
}
