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

// echoHeader is the 8-byte ICMP echo header a router quotes back.
func echoHeader(typ byte, id, seq int) []byte {
	b := make([]byte, 8)
	b[0] = typ
	binary.BigEndian.PutUint16(b[4:6], uint16(id))
	binary.BigEndian.PutUint16(b[6:8], uint16(seq))
	return b
}

// fragNeeded4 builds an ICMPv4 type 3 message quoting an IPv4 packet with optLen bytes of IP options.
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

// with returns a copy of b with the byte at i set to v.
func with(b []byte, i int, v byte) []byte {
	c := append([]byte{}, b...)
	c[i] = v
	return c
}

func TestParseFragNeeded(t *testing.T) {
	type expected struct {
		mtu int
		ok  bool
	}
	echo := echoHeader(8, testID, testSeq)
	good := fragNeeded4(4, 1400, 0, 1, testDst4, echo)

	tests := []struct {
		description string
		msg         []byte
		dst         net.IP
		id, seq     int
		expected    expected
	}{
		// Positive.
		{"frag needed for our probe", good, testDst4, testID, testSeq, expected{1400, true}},
		{"quoted header has IP options", fragNeeded4(4, 1400, 8, 1, testDst4, echo), testDst4, testID, testSeq, expected{1400, true}},
		{"router did not report an MTU", fragNeeded4(4, 0, 0, 1, testDst4, echo), testDst4, testID, testSeq, expected{0, true}},
		{"quoted payload beyond the echo header", append(append([]byte{}, good...), make([]byte, 64)...), testDst4, testID, testSeq, expected{1400, true}},
		{"dst in 16-byte form", good, testDst4.To16(), testID, testSeq, expected{1400, true}},

		// Negative.
		{"other destination unreachable code", fragNeeded4(1, 1400, 0, 1, testDst4, echo), testDst4, testID, testSeq, expected{0, false}},
		{"echo reply is not an error", echoHeader(0, testID, testSeq), testDst4, testID, testSeq, expected{0, false}},
		{"time exceeded quoting our probe", with(with(good, 0, 11), 1, 0), testDst4, testID, testSeq, expected{0, false}},
		{"quotes an echo reply", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(0, testID, testSeq)), testDst4, testID, testSeq, expected{0, false}},
		{"id of another prober", good, testDst4, testID + 1, testSeq, expected{0, false}},
		{"seq of an earlier probe", good, testDst4, testID, testSeq + 1, expected{0, false}},
		{"quoted dst is another target", good, net.ParseIP("192.0.2.11"), testID, testSeq, expected{0, false}},
		{"quoted protocol is UDP", fragNeeded4(4, 1400, 0, 17, testDst4, echo), testDst4, testID, testSeq, expected{0, false}},
		{"quoted packet is IPv6", with(good, 8, 0x65), testDst4, testID, testSeq, expected{0, false}},
		{"dst is IPv6", good, net.ParseIP("2001:db8::10"), testID, testSeq, expected{0, false}},

		// Boundary.
		{"MTU 1", fragNeeded4(4, 1, 0, 1, testDst4, echo), testDst4, testID, testSeq, expected{1, true}},
		{"MTU 65535", fragNeeded4(4, 65535, 0, 1, testDst4, echo), testDst4, testID, testSeq, expected{65535, true}},
		{"largest IP header, 60 bytes", fragNeeded4(4, 1400, 40, 1, testDst4, echo), testDst4, testID, testSeq, expected{1400, true}},
		{"IHL below the minimum", with(good, 8, 0x44), testDst4, testID, testSeq, expected{0, false}},
		{"IHL beyond the message", with(good[:8+20], 8, 0x46), testDst4, testID, testSeq, expected{0, false}},
		{"ICMP header one byte short", good[:7], testDst4, testID, testSeq, expected{0, false}},
		{"ICMP header only", good[:8], testDst4, testID, testSeq, expected{0, false}},
		{"quoted IP header one byte short", good[:8+19], testDst4, testID, testSeq, expected{0, false}},
		{"quoted IP header only", good[:8+20], testDst4, testID, testSeq, expected{0, false}},
		{"quoted echo header one byte short", good[:len(good)-1], testDst4, testID, testSeq, expected{0, false}},

		// Corner.
		{"nil message", nil, testDst4, testID, testSeq, expected{0, false}},
		{"empty message", []byte{}, testDst4, testID, testSeq, expected{0, false}},
		{"nil dst", good, nil, testID, testSeq, expected{0, false}},
		{"id and seq 0", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(8, 0, 0)), testDst4, 0, 0, expected{1400, true}},
		{"id and seq 65535", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(8, 65535, 65535)), testDst4, 65535, 65535, expected{1400, true}},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, ok := parseFragNeeded(tc.msg, tc.dst, tc.id, tc.seq)
			if got := (expected{mtu, ok}); got != tc.expected {
				t.Errorf("parseFragNeeded() = %+v, expected %+v", got, tc.expected)
			}
		})
	}
}

// tooBig6 builds an ICMPv6 message of the given type quoting an IPv6 packet.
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

func TestParsePacketTooBig(t *testing.T) {
	type expected struct {
		mtu int
		ok  bool
	}
	echo := echoHeader(128, testID, testSeq)
	good := tooBig6(2, 1400, 58, testDst6, echo)

	tests := []struct {
		description string
		msg         []byte
		dst         net.IP
		id, seq     int
		expected    expected
	}{
		// Positive.
		{"packet too big for our probe", good, testDst6, testID, testSeq, expected{1400, true}},
		{"quoted payload beyond the echo header", append(append([]byte{}, good...), make([]byte, 1184)...), testDst6, testID, testSeq, expected{1400, true}},

		// Negative.
		{"destination unreachable", tooBig6(1, 1400, 58, testDst6, echo), testDst6, testID, testSeq, expected{0, false}},
		{"time exceeded", tooBig6(3, 1400, 58, testDst6, echo), testDst6, testID, testSeq, expected{0, false}},
		{"echo reply is not an error", echoHeader(129, testID, testSeq), testDst6, testID, testSeq, expected{0, false}},
		{"quotes an echo reply", tooBig6(2, 1400, 58, testDst6, echoHeader(129, testID, testSeq)), testDst6, testID, testSeq, expected{0, false}},
		{"quotes an IPv4 echo request type", tooBig6(2, 1400, 58, testDst6, echoHeader(8, testID, testSeq)), testDst6, testID, testSeq, expected{0, false}},
		{"id of another prober", good, testDst6, testID + 1, testSeq, expected{0, false}},
		{"seq of an earlier probe", good, testDst6, testID, testSeq + 1, expected{0, false}},
		{"quoted dst is another target", good, net.ParseIP("2001:db8::11"), testID, testSeq, expected{0, false}},
		{"quoted next header is UDP", tooBig6(2, 1400, 17, testDst6, echo), testDst6, testID, testSeq, expected{0, false}},
		{"quoted next header is a fragment header", tooBig6(2, 1400, 44, testDst6, echo), testDst6, testID, testSeq, expected{0, false}},
		{"quoted packet is IPv4", with(good, 8, 0x45), testDst6, testID, testSeq, expected{0, false}},
		{"dst is IPv4", good, testDst4, testID, testSeq, expected{0, false}},
		{"IPv4 frag needed message", fragNeeded4(4, 1400, 0, 1, testDst4, echoHeader(8, testID, testSeq)), testDst6, testID, testSeq, expected{0, false}},

		// Boundary.
		{"IPv6 minimum MTU", tooBig6(2, 1280, 58, testDst6, echo), testDst6, testID, testSeq, expected{1280, true}},
		{"MTU 0", tooBig6(2, 0, 58, testDst6, echo), testDst6, testID, testSeq, expected{0, true}},
		{"MTU above 16 bits", tooBig6(2, 65536, 58, testDst6, echo), testDst6, testID, testSeq, expected{65536, true}},
		{"MTU 2^31-1", tooBig6(2, 0x7fffffff, 58, testDst6, echo), testDst6, testID, testSeq, expected{0x7fffffff, true}},
		{"ICMP header one byte short", good[:7], testDst6, testID, testSeq, expected{0, false}},
		{"ICMP header only", good[:8], testDst6, testID, testSeq, expected{0, false}},
		{"quoted IP header one byte short", good[:8+39], testDst6, testID, testSeq, expected{0, false}},
		{"quoted IP header only", good[:8+40], testDst6, testID, testSeq, expected{0, false}},
		{"quoted echo header one byte short", good[:len(good)-1], testDst6, testID, testSeq, expected{0, false}},

		// Corner.
		{"nil message", nil, testDst6, testID, testSeq, expected{0, false}},
		{"empty message", []byte{}, testDst6, testID, testSeq, expected{0, false}},
		{"nil dst", good, nil, testID, testSeq, expected{0, false}},
		{"id and seq 0", tooBig6(2, 1400, 58, testDst6, echoHeader(128, 0, 0)), testDst6, 0, 0, expected{1400, true}},
		{"id and seq 65535", tooBig6(2, 1400, 58, testDst6, echoHeader(128, 65535, 65535)), testDst6, 65535, 65535, expected{1400, true}},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, ok := parsePacketTooBig(tc.msg, tc.dst, tc.id, tc.seq)
			if got := (expected{mtu, ok}); got != tc.expected {
				t.Errorf("parsePacketTooBig() = %+v, expected %+v", got, tc.expected)
			}
		})
	}
}

func TestValidNextHopMTU(t *testing.T) {
	tests := []struct {
		description string
		mtu, size   int
		expected    bool
	}{
		// Positive.
		{"smaller than the packet", 1400, 1500, true},
		{"IPv4 minimum MTU", 68, 1500, true},

		// Negative.
		{"router did not report an MTU", 0, 1500, false},
		{"larger than the packet", 9000, 1500, false},
		{"negative", -1, 1500, false},

		// Boundary.
		{"one byte smaller than the packet", 1499, 1500, true},
		{"same as the packet", 1500, 1500, false},
		{"one byte larger than the packet", 1501, 1500, false},
		{"1", 1, 1500, true},

		// Corner.
		{"largest field value against the largest packet", 65535, 65535, false},
		{"MTU 2^31-1", 0x7fffffff, 1500, false},
		{"zero size", 0, 0, false},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := validNextHopMTU(tc.mtu, tc.size); got != tc.expected {
				t.Errorf("validNextHopMTU(%d, %d) = %v, expected %v", tc.mtu, tc.size, got, tc.expected)
			}
		})
	}
}
