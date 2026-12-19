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
	"math"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidNextHopMTU(t *testing.T) {
	tests := []struct {
		description string
		mtu, size   int
		expected    bool
	}{
		// Positive.
		{"mtu below the packet size", 1400, 1500, true},
		{"minimum ipv4 mtu", 68, 1500, true},
		{"minimum ipv6 mtu", 1280, 1500, true},
		// Negative.
		{"router reported no mtu", 0, 1500, false},
		{"mtu above the packet size", 9000, 1500, false},
		{"negative mtu", -1, 1500, false},
		// Boundary.
		{"one below the packet size", 1499, 1500, true},
		{"equal to the packet size", 1500, 1500, false},
		{"mtu of 1", 1, 1500, true},
		// Corner.
		{"largest ipv4 packet", 65534, 65535, true},
		{"largest int32", 1<<31 - 1, 1500, false},
		{"zero size with an mtu", 1400, 0, false},
		{"zero size", 0, 0, false},
		{"one below the largest int", math.MaxInt - 1, math.MaxInt, true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			require.Equal(t, tc.expected, validNextHopMTU(tc.mtu, tc.size))
		})
	}
}
