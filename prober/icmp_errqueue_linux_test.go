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
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// extendedErr builds the data of an IP_RECVERR control message.
func extendedErr(errno syscall.Errno, origin byte, info uint32, family uint16, addr ...byte) []byte {
	b := make([]byte, 20, 24)
	binary.NativeEndian.PutUint32(b, uint32(errno))
	b[4] = origin
	binary.NativeEndian.PutUint32(b[8:], info)
	binary.NativeEndian.PutUint16(b[16:], family)
	return append(b, addr...)
}

func TestParseFragNeeded(t *testing.T) {
	type result struct {
		mtu    int
		router string
		ok     bool
	}
	const icmp, local, icmp6 = 2, 1, 3
	router := []byte{192, 0, 2, 254}
	tests := []struct {
		description string
		data        []byte
		expected    result
	}{
		// Positive.
		{"fragmentation needed", extendedErr(syscall.EMSGSIZE, icmp, 1400, syscall.AF_INET, router...), result{1400, "192.0.2.254", true}},
		{"router reported no mtu", extendedErr(syscall.EMSGSIZE, icmp, 0, syscall.AF_INET, router...), result{0, "192.0.2.254", true}},
		// Negative.
		{"host unreachable", extendedErr(syscall.EHOSTUNREACH, icmp, 0, syscall.AF_INET, router...), result{}},
		{"local error", extendedErr(syscall.EMSGSIZE, local, 1400, syscall.AF_INET, router...), result{}},
		{"icmpv6 origin", extendedErr(syscall.EMSGSIZE, icmp6, 1400, syscall.AF_INET, router...), result{}},
		// Boundary.
		{"smallest mtu", extendedErr(syscall.EMSGSIZE, icmp, 1, syscall.AF_INET, router...), result{1, "192.0.2.254", true}},
		{"largest mtu", extendedErr(syscall.EMSGSIZE, icmp, 1<<31-1, syscall.AF_INET, router...), result{1<<31 - 1, "192.0.2.254", true}},
		{"mtu over the int32 range", extendedErr(syscall.EMSGSIZE, icmp, 1<<31, syscall.AF_INET, router...), result{0, "192.0.2.254", true}},
		{"error struct only", extendedErr(syscall.EMSGSIZE, icmp, 1400, 0)[:16], result{1400, "", true}},
		{"one byte short of the error struct", extendedErr(syscall.EMSGSIZE, icmp, 1400, 0)[:15], result{}},
		// Corner.
		{"empty", nil, result{}},
		{"router address cut short", extendedErr(syscall.EMSGSIZE, icmp, 1400, syscall.AF_INET, router[:3]...), result{1400, "", true}},
		{"router address of another family", extendedErr(syscall.EMSGSIZE, icmp, 1400, syscall.AF_INET6, router...), result{1400, "", true}},
		{"no router address", extendedErr(syscall.EMSGSIZE, icmp, 1400, syscall.AF_UNSPEC), result{1400, "", true}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			mtu, router, ok := parseFragNeeded(tc.data)
			require.Equal(t, tc.expected, result{mtu, router, ok})
		})
	}
}

func TestIsEchoRequest(t *testing.T) {
	// Type, code, checksum, ID, sequence number.
	header := func(typ, code byte, seq uint16) []byte {
		return binary.BigEndian.AppendUint16([]byte{typ, code, 0xaa, 0xbb, 0x12, 0x34}, seq)
	}
	tests := []struct {
		description string
		header      []byte
		seq         int
		expected    bool
	}{
		// Positive.
		{"our echo request", header(8, 0, 7), 7, true},
		{"longer than the header", append(header(8, 0, 7), 1, 2, 3), 7, true},
		// Negative.
		{"another sequence number", header(8, 0, 8), 7, false},
		{"echo reply", header(0, 0, 7), 7, false},
		{"non-zero code", header(8, 1, 7), 7, false},
		// Boundary.
		{"sequence number 0", header(8, 0, 0), 0, true},
		{"sequence number 65535", header(8, 0, 65535), 65535, true},
		{"one byte short", header(8, 0, 7)[:7], 7, false},
		// Corner.
		{"empty", nil, 0, false},
		{"sequence number out of range", header(8, 0, 0), 65536, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			require.Equal(t, tc.expected, isEchoRequest(tc.header, tc.seq))
		})
	}
}
