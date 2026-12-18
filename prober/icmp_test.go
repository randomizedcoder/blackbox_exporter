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

package prober

import (
	"encoding/binary"
	"net"
	"testing"
)

const (
	testID  = 0x1234
	testSeq = 0x0042
)

var (
	testDst4 = net.ParseIP("192.0.2.10")
	testDst6 = net.ParseIP("2001:db8::10")
)

// echoHeader is the 8-byte ICMP echo request header a router quotes back.
func echoHeader(typ byte, id, seq int) []byte {
	b := make([]byte, 8)
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:6], uint16(id))
	binary.BigEndian.PutUint16(b[6:8], uint16(seq))
	return b
}

// fragNeeded4 builds an ICMPv4 type 3 message quoting an IPv4 packet with
// optLen bytes of IP options.
func fragNeeded4(code byte, mtu uint16, optLen int, proto byte, dst net.IP, echo []byte) []byte {
	ihl := 20 + optLen
	inner := make([]byte, ihl)
	inner[0] = 0x40 | byte(ihl/4)
	inner[9] = proto
	copy(inner[16:20], dst.To4())
	inner = append(inner, echo...)

	outer := make([]byte, 8)
	outer[0] = 3
	outer[1] = code
	binary.BigEndian.PutUint16(outer[6:8], mtu)
	return append(outer, inner...)
}

// tooBig6 builds an ICMPv6 type 2 message quoting an IPv6 packet.
func tooBig6(typ byte, mtu uint32, nextHeader byte, dst net.IP, echo []byte) []byte {
	inner := make([]byte, 40)
	inner[0] = 0x60
	inner[6] = nextHeader
	copy(inner[24:40], dst.To16())
	inner = append(inner, echo...)

	outer := make([]byte, 8)
	outer[0] = typ
	binary.BigEndian.PutUint32(outer[4:8], mtu)
	return append(outer, inner...)
}

func TestParseTooBig(t *testing.T) {
	type expected struct {
		mtu int
		ok  bool
	}
	echo4 := echoHeader(8, testID, testSeq)
	echo6 := echoHeader(128, testID, testSeq)
	good4 := fragNeeded4(4, 1400, 0, 1, testDst4, echo4)
	good6 := tooBig6(2, 1400, 58, testDst6, echo6)

	tests := []struct {
		description string
		msg         []byte
		v6          bool
		dst         net.IP
		id          int
		idUnknown   bool
		expected    expected
	}{
		// Positive.
		{"v4 frag needed for our probe", good4, false, testDst4, testID, false, expected{1400, true}},
		{"v4 inner header with IP options", fragNeeded4(4, 1400, 8, 1, testDst4, echo4), false, testDst4, testID, false, expected{1400, true}},
		{"v4 router did not report MTU", fragNeeded4(4, 0, 0, 1, testDst4, echo4), false, testDst4, testID, false, expected{0, true}},
		{"v4 quoted payload beyond echo header", append(append([]byte{}, good4...), make([]byte, 64)...), false, testDst4, testID, false, expected{1400, true}},
		{"v6 packet too big for our probe", good6, true, testDst6, testID, false, expected{1400, true}},
		{"v6 id unknown skips id check", good6, true, testDst6, 0x9999, true, expected{1400, true}},
		{"v4 id unknown skips id check", good4, false, testDst4, 0x9999, true, expected{1400, true}},

		// Negative.
		{"v4 other dst unreachable code", fragNeeded4(1, 1400, 0, 1, testDst4, echo4), false, testDst4, testID, false, expected{0, false}},
		{"v4 echo reply is not an error", echoHeader(0, testID, testSeq), false, testDst4, testID, false, expected{0, false}},
		{"v4 quoted echo reply not request", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(0, testID, testSeq)), false, testDst4, testID, false, expected{0, false}},
		{"v4 id mismatch", good4, false, testDst4, testID + 1, false, expected{0, false}},
		{"v4 seq mismatch", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(8, testID, testSeq+1)), false, testDst4, testID, false, expected{0, false}},
		{"v4 inner dst mismatch", good4, false, net.ParseIP("192.0.2.11"), testID, false, expected{0, false}},
		{"v4 inner proto not ICMP", fragNeeded4(4, 1400, 0, 17, testDst4, echo4), false, testDst4, testID, false, expected{0, false}},
		{"v4 message parsed as v6", good4, true, testDst4, testID, false, expected{0, false}},
		{"v6 wrong type", tooBig6(1, 1400, 58, testDst6, echo6), true, testDst6, testID, false, expected{0, false}},
		{"v6 inner next header not ICMPv6", tooBig6(2, 1400, 17, testDst6, echo6), true, testDst6, testID, false, expected{0, false}},
		{"v6 inner dst mismatch", good6, true, net.ParseIP("2001:db8::11"), testID, false, expected{0, false}},
		{"v6 seq mismatch", tooBig6(2, 1400, 58, testDst6, echoHeader(128, testID, testSeq+1)), true, testDst6, testID, false, expected{0, false}},
		{"v6 message parsed as v4", good6, false, testDst6, testID, false, expected{0, false}},

		// Boundary and corner cases.
		{"nil message", nil, false, testDst4, testID, false, expected{0, false}},
		{"v4 outer header truncated", good4[:7], false, testDst4, testID, false, expected{0, false}},
		{"v4 inner IP header truncated", good4[:8+19], false, testDst4, testID, false, expected{0, false}},
		{"v4 IHL below minimum", func() []byte { b := append([]byte{}, good4...); b[8] = 0x44; return b }(), false, testDst4, testID, false, expected{0, false}},
		{"v4 IHL beyond message", func() []byte { b := append([]byte{}, good4[:8+20]...); b[8] = 0x46; return b }(), false, testDst4, testID, false, expected{0, false}},
		{"v4 quoted echo header truncated", good4[:len(good4)-1], false, testDst4, testID, false, expected{0, false}},
		{"v4 max MTU", fragNeeded4(4, 65535, 0, 1, testDst4, echo4), false, testDst4, testID, false, expected{65535, true}},
		{"v6 inner IP header truncated", good6[:8+39], true, testDst6, testID, false, expected{0, false}},
		{"v6 quoted echo header truncated", good6[:len(good6)-1], true, testDst6, testID, false, expected{0, false}},
		{"v6 minimum MTU", tooBig6(2, 1280, 58, testDst6, echo6), true, testDst6, testID, false, expected{1280, true}},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, ok := parseTooBig(tc.msg, tc.v6, tc.dst, tc.id, testSeq, tc.idUnknown)
			if got := (expected{mtu, ok}); got != tc.expected {
				t.Errorf("parseTooBig() = %+v, expected %+v", got, tc.expected)
			}
		})
	}
}
