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
	"errors"
	"net"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
)

func TestSetDontFragment(t *testing.T) {
	// failed is the expected value of a row where setDontFragment must return an error.
	const failed = -1
	tests := []struct {
		description string
		// network and address for icmp.ListenPacket. An empty network means a connection that is not a socket.
		network, address string
		closed           bool
		// calls is how many times the row calls setDontFragment.
		calls int
		// expected is the socket's IP_MTU_DISCOVER afterwards, or failed.
		expected int
		// expectedErr is the error a failed row must return, if it is a specific one.
		expectedErr error
	}{
		// Positive.
		{description: "unprivileged socket", network: "udp4", address: "0.0.0.0", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
		{description: "raw socket", network: "ip4:icmp", address: "0.0.0.0", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
		// Negative.
		{description: "not a socket", calls: 1, expected: failed, expectedErr: errors.ErrUnsupported},
		{description: "closed unprivileged socket", network: "udp4", address: "0.0.0.0", closed: true, calls: 1, expected: failed},
		{description: "closed raw socket", network: "ip4:icmp", address: "0.0.0.0", closed: true, calls: 1, expected: failed},
		// Boundary: without the call the socket keeps the default of the net.ipv4.ip_no_pmtu_disc=0 sysctl,
		// which follows the cached path MTU.
		{description: "system default without the call", network: "udp4", address: "0.0.0.0", calls: 0, expected: syscall.IP_PMTUDISC_WANT},
		// Corner.
		{description: "set twice", network: "udp4", address: "0.0.0.0", calls: 2, expected: syscall.IP_PMTUDISC_PROBE},
		{description: "bound to a source address", network: "udp4", address: "127.0.0.1", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var conn net.PacketConn = notASocket{}
			if tc.network != "" {
				c, err := icmp.ListenPacket(tc.network, tc.address)
				if err != nil {
					t.Skipf("cannot open a %s socket: %v", tc.network, err)
				}
				defer c.Close()
				conn = c.IPv4PacketConn().PacketConn
			}
			if tc.closed {
				require.NoError(t, conn.Close())
			}

			for range tc.calls {
				err := setDontFragment(conn)
				if tc.expected == failed {
					require.Error(t, err)
					if tc.expectedErr != nil {
						require.ErrorIs(t, err, tc.expectedErr)
					}
					return
				}
				require.NoError(t, err)
			}

			rc, err := conn.(syscall.Conn).SyscallConn()
			require.NoError(t, err)
			var got int
			var gerr error
			require.NoError(t, rc.Control(func(fd uintptr) {
				got, gerr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER)
			}))
			require.NoError(t, gerr)
			require.Equal(t, tc.expected, got)
		})
	}
}

type notASocket struct{ net.PacketConn }
