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
	"testing"

	"github.com/stretchr/testify/require"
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
		{"router reported no mtu", ip, recvErr, extendedErr(big, icmp, 0, syscall.AF_INET, router...), result{0, "192.0.2.254", true}},
		// Negative.
		{"host unreachable", ip, recvErr, extendedErr(syscall.EHOSTUNREACH, icmp, 0, syscall.AF_INET, router...), result{}},
		{"local error", ip, recvErr, extendedErr(big, local, 1400, syscall.AF_INET, router...), result{}},
		{"ipv6 origin in an ipv4 message", ip, recvErr, extendedErr(big, icmp6, 1400, syscall.AF_INET, router...), result{}},
		{"ipv4 origin in an ipv6 message", ip6, recvErr6, extendedErr(big, icmp, 1400, syscall.AF_INET6, router6...), result{}},
		{"another ipv4 control message", ip, syscall.IP_TTL, extendedErr(big, icmp, 1400, syscall.AF_INET, router...), result{}},
		{"another ipv6 control message", ip6, syscall.IPV6_HOPLIMIT, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6...), result{}},
		{"ipv6 type at the ipv4 level", ip, recvErr6, extendedErr(big, icmp, 1400, syscall.AF_INET, router...), result{}},
		{"ipv4 type at the ipv6 level", ip6, recvErr, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6...), result{}},
		// Boundary.
		{"mtu of 1", ip, recvErr, extendedErr(big, icmp, 1, syscall.AF_INET, router...), result{1, "192.0.2.254", true}},
		{"mtu of 65535", ip, recvErr, extendedErr(big, icmp, 65535, syscall.AF_INET, router...), result{65535, "192.0.2.254", true}},
		{"largest mtu", ip6, recvErr6, extendedErr(big, icmp6, 1<<31-1, syscall.AF_INET6, router6...), result{1<<31 - 1, "2001:db8::fe", true}},
		{"mtu over the int32 range", ip6, recvErr6, extendedErr(big, icmp6, 1<<31, syscall.AF_INET6, router6...), result{0, "2001:db8::fe", true}},
		{"error struct only", ip, recvErr, extendedErr(big, icmp, 1400, 0)[:16], result{1400, "", true}},
		{"one byte short of the error struct", ip, recvErr, extendedErr(big, icmp, 1400, 0)[:15], result{}},
		{"ipv4 router address one byte short", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_INET, router[:5]...), result{1400, "", true}},
		{"ipv6 router address one byte short", ip6, recvErr6, extendedErr(big, icmp6, 1400, syscall.AF_INET6, router6[:21]...), result{1400, "", true}},
		// Corner.
		{"empty", ip, recvErr, nil, result{}},
		{"no router address", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_UNSPEC), result{1400, "", true}},
		{"ipv6 router in an ipv4 message", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_INET6, router6...), result{1400, "2001:db8::fe", true}},
		{"ipv6 family with an ipv4 sized address", ip, recvErr, extendedErr(big, icmp, 1400, syscall.AF_INET6, router...), result{1400, "", true}},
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
		seq         int
		expected    bool
	}{
		// Positive.
		{"our ipv4 echo request", header(v4, 0, 7), v4, 7, true},
		{"our ipv6 echo request", header(v6, 0, 7), v6, 7, true},
		{"longer than the header", append(header(v4, 0, 7), 1, 2, 3), v4, 7, true},
		// Negative.
		{"another sequence number", header(v4, 0, 8), v4, 7, false},
		{"ipv4 echo reply", header(0, 0, 7), v4, 7, false},
		{"ipv6 echo reply", header(129, 0, 7), v6, 7, false},
		{"ipv4 type for ipv6", header(v4, 0, 7), v6, 7, false},
		{"ipv6 type for ipv4", header(v6, 0, 7), v4, 7, false},
		{"non-zero code", header(v4, 1, 7), v4, 7, false},
		// Boundary.
		{"sequence number 0", header(v4, 0, 0), v4, 0, true},
		{"sequence number 65535", header(v6, 0, 65535), v6, 65535, true},
		{"sequence number one below", header(v4, 0, 6), v4, 7, false},
		{"exactly the header", header(v6, 0, 7)[:8], v6, 7, true},
		{"one byte short", header(v4, 0, 7)[:7], v4, 7, false},
		// Corner.
		// The kernel rewrites the ID on an unprivileged socket, so it is not compared.
		{"another id", []byte{v4, 0, 0, 0, 0xff, 0xff, 0, 7}, v4, 7, true},
		{"empty", nil, v4, 0, false},
		{"empty with type 0", nil, 0, 0, false},
		{"sequence number out of range", header(v4, 0, 0), v4, 65536, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			require.Equal(t, tc.expected, isEchoRequest(tc.header, tc.typ, tc.seq))
		})
	}
}
