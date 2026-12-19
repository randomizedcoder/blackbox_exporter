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
	"testing"
)

// extendedErr builds the data of an IP_RECVERR or IPV6_RECVERR control message:
// a struct sock_extended_err followed by the offender's sockaddr.
func extendedErr(errno syscall.Errno, origin byte, mtu uint32, offender net.IP) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[0:], uint32(errno))
	b[4] = origin
	binary.NativeEndian.PutUint32(b[8:], mtu)
	switch {
	case offender == nil:
	case offender.To4() != nil:
		sa := make([]byte, 16) // sockaddr_in
		binary.NativeEndian.PutUint16(sa, syscall.AF_INET)
		copy(sa[4:], offender.To4())
		b = append(b, sa...)
	default:
		sa := make([]byte, 28) // sockaddr_in6
		binary.NativeEndian.PutUint16(sa, syscall.AF_INET6)
		copy(sa[8:], offender.To16())
		b = append(b, sa...)
	}
	return b
}

func TestParseTooBigError(t *testing.T) {
	type expected struct {
		mtu    int
		router string
		ok     bool
	}
	const (
		icmp4 = soEEOriginICMP
		icmp6 = soEEOriginICMP6
	)
	var (
		router4 = net.ParseIP("192.0.2.1")
		router6 = net.ParseIP("2001:db8::1")
		v4      = extendedErr(syscall.EMSGSIZE, icmp4, 1400, router4)
		v6      = extendedErr(syscall.EMSGSIZE, icmp6, 1400, router6)
	)

	tests := []struct {
		description string
		level, typ  int32
		data        []byte
		expected    expected
	}{
		// Positive.
		{"v4 too big with router", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4, expected{1400, "192.0.2.1", true}},
		{"v6 too big with router", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, v6, expected{1400, "2001:db8::1", true}},
		{"v4 router did not report an MTU", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EMSGSIZE, icmp4, 0, router4), expected{0, "192.0.2.1", true}},
		{"v4 no offender address", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EMSGSIZE, icmp4, 1400, nil), expected{1400, "", true}},
		{"v6 no offender address", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EMSGSIZE, icmp6, 1280, nil), expected{1280, "", true}},

		// Negative.
		{"v4 host unreachable", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EHOSTUNREACH, icmp4, 0, router4), expected{}},
		{"v6 host unreachable", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EHOSTUNREACH, icmp6, 0, router6), expected{}},
		{"v4 local origin", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EMSGSIZE, 1, 1500, nil), expected{}},
		{"v6 local origin", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EMSGSIZE, 1, 1500, nil), expected{}},
		{"v4 message with ICMPv6 origin", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EMSGSIZE, icmp6, 1400, router4), expected{}},
		{"v6 message with ICMPv4 origin", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EMSGSIZE, icmp4, 1400, router6), expected{}},
		{"v4 level with another type", syscall.IPPROTO_IP, syscall.IP_TTL, v4, expected{}},
		{"v6 level with another type", syscall.IPPROTO_IPV6, syscall.IPV6_HOPLIMIT, v6, expected{}},
		{"unrelated level", syscall.SOL_SOCKET, syscall.SO_TIMESTAMP, v4, expected{}},

		// Boundary.
		{"MTU above 16 bits", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EMSGSIZE, icmp6, 65536, router6), expected{65536, "2001:db8::1", true}},
		{"nil data", syscall.IPPROTO_IP, syscall.IP_RECVERR, nil, expected{}},
		{"one byte short of the error struct", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4[:15], expected{}},
		{"exactly the error struct", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4[:16], expected{1400, "", true}},
		{"v4 offender family only", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4[:18], expected{1400, "", true}},
		{"v4 offender address one byte short", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4[:23], expected{1400, "", true}},
		{"v4 offender address just complete", syscall.IPPROTO_IP, syscall.IP_RECVERR, v4[:24], expected{1400, "192.0.2.1", true}},
		{"v6 offender address one byte short", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, v6[:39], expected{1400, "", true}},
		{"v6 offender address just complete", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, v6[:40], expected{1400, "2001:db8::1", true}},
		{"v6 minimum MTU", syscall.IPPROTO_IPV6, syscall.IPV6_RECVERR, extendedErr(syscall.EMSGSIZE, icmp6, 1280, router6), expected{1280, "2001:db8::1", true}},
		{"v4 maximum MTU", syscall.IPPROTO_IP, syscall.IP_RECVERR, extendedErr(syscall.EMSGSIZE, icmp4, 65535, router4), expected{65535, "192.0.2.1", true}},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, router, ok := parseTooBigError(tc.level, tc.typ, tc.data)
			if got := (expected{mtu, router, ok}); got != tc.expected {
				t.Errorf("parseTooBigError() = %+v, expected %+v", got, tc.expected)
			}
		})
	}
}
