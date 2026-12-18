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
	"testing"

	"golang.org/x/sys/unix"
)

// extendedErr builds an IP_RECVERR / IPV6_RECVERR control message payload: a
// struct sock_extended_err followed by the offender's sockaddr.
func extendedErr(errno unix.Errno, origin byte, mtu uint32, offender net.IP) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[0:], uint32(errno))
	b[4] = origin
	binary.NativeEndian.PutUint32(b[8:], mtu)
	switch {
	case offender == nil:
	case offender.To4() != nil:
		sa := make([]byte, 16) // sockaddr_in
		binary.NativeEndian.PutUint16(sa, unix.AF_INET)
		copy(sa[4:], offender.To4())
		b = append(b, sa...)
	default:
		sa := make([]byte, 28) // sockaddr_in6
		binary.NativeEndian.PutUint16(sa, unix.AF_INET6)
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
		icmp4 = unix.SO_EE_ORIGIN_ICMP
		icmp6 = unix.SO_EE_ORIGIN_ICMP6
	)
	var (
		router4 = net.ParseIP("192.0.2.1")
		router6 = net.ParseIP("2001:db8::1")
		v4      = extendedErr(unix.EMSGSIZE, icmp4, 1400, router4)
		v6      = extendedErr(unix.EMSGSIZE, icmp6, 1400, router6)
	)

	tests := []struct {
		description string
		level, typ  int32
		data        []byte
		expected    expected
	}{
		// Positive.
		{"v4 too big with router", unix.IPPROTO_IP, unix.IP_RECVERR, v4, expected{1400, "192.0.2.1", true}},
		{"v6 too big with router", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, v6, expected{1400, "2001:db8::1", true}},
		{"v4 router did not report an MTU", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EMSGSIZE, icmp4, 0, router4), expected{0, "192.0.2.1", true}},
		{"v4 no offender address", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EMSGSIZE, icmp4, 1400, nil), expected{1400, "", true}},
		{"v6 no offender address", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, extendedErr(unix.EMSGSIZE, icmp6, 1280, nil), expected{1280, "", true}},

		// Negative.
		{"v4 host unreachable", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EHOSTUNREACH, icmp4, 0, router4), expected{}},
		{"v6 host unreachable", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, extendedErr(unix.EHOSTUNREACH, icmp6, 0, router6), expected{}},
		{"v4 local origin", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EMSGSIZE, unix.SO_EE_ORIGIN_LOCAL, 1500, nil), expected{}},
		{"v6 local origin", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, extendedErr(unix.EMSGSIZE, unix.SO_EE_ORIGIN_LOCAL, 1500, nil), expected{}},
		{"v4 message with ICMPv6 origin", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EMSGSIZE, icmp6, 1400, router4), expected{}},
		{"v6 message with ICMPv4 origin", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, extendedErr(unix.EMSGSIZE, icmp4, 1400, router6), expected{}},
		{"v4 level with another type", unix.IPPROTO_IP, unix.IP_TTL, v4, expected{}},
		{"v6 level with another type", unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT, v6, expected{}},
		{"unrelated level", unix.SOL_SOCKET, unix.SO_TIMESTAMP, v4, expected{}},

		// Boundary and corner cases.
		{"nil data", unix.IPPROTO_IP, unix.IP_RECVERR, nil, expected{}},
		{"one byte short of the error struct", unix.IPPROTO_IP, unix.IP_RECVERR, v4[:15], expected{}},
		{"exactly the error struct", unix.IPPROTO_IP, unix.IP_RECVERR, v4[:16], expected{1400, "", true}},
		{"v4 offender family only", unix.IPPROTO_IP, unix.IP_RECVERR, v4[:18], expected{1400, "", true}},
		{"v4 offender address one byte short", unix.IPPROTO_IP, unix.IP_RECVERR, v4[:23], expected{1400, "", true}},
		{"v4 offender address just complete", unix.IPPROTO_IP, unix.IP_RECVERR, v4[:24], expected{1400, "192.0.2.1", true}},
		{"v6 offender address one byte short", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, v6[:39], expected{1400, "", true}},
		{"v6 offender address just complete", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, v6[:40], expected{1400, "2001:db8::1", true}},
		{"v6 minimum MTU", unix.IPPROTO_IPV6, unix.IPV6_RECVERR, extendedErr(unix.EMSGSIZE, icmp6, 1280, router6), expected{1280, "2001:db8::1", true}},
		{"v4 maximum MTU", unix.IPPROTO_IP, unix.IP_RECVERR, extendedErr(unix.EMSGSIZE, icmp4, 65535, router4), expected{65535, "192.0.2.1", true}},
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
