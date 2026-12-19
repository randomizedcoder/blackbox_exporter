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
		// v6 is the family setDontFragment is asked to set. The socket's own family follows from network.
		v6     bool
		closed bool
		// calls is how many times the row calls setDontFragment.
		calls int
		// expected is the socket's IP_MTU_DISCOVER afterwards, or IPV6_MTU_DISCOVER for an IPv6 socket, or failed.
		expected int
		// expectedErr is the error a failed row must return, if it is a specific one.
		expectedErr error
	}{
		// Positive.
		{description: "unprivileged socket", network: "udp4", address: "0.0.0.0", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
		{description: "raw socket", network: "ip4:icmp", address: "0.0.0.0", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
		{description: "unprivileged ipv6 socket", network: "udp6", address: "::", v6: true, calls: 1, expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "raw ipv6 socket", network: "ip6:ipv6-icmp", address: "::", v6: true, calls: 1, expected: syscall.IPV6_PMTUDISC_PROBE},
		// Negative.
		{description: "ipv6 option on an ipv4 socket", network: "udp4", address: "0.0.0.0", v6: true, calls: 1, expected: failed},
		{description: "closed ipv6 socket", network: "udp6", address: "::", v6: true, closed: true, calls: 1, expected: failed},
		{description: "not a socket", calls: 1, expected: failed, expectedErr: errors.ErrUnsupported},
		{description: "closed unprivileged socket", network: "udp4", address: "0.0.0.0", closed: true, calls: 1, expected: failed},
		{description: "closed raw socket", network: "ip4:icmp", address: "0.0.0.0", closed: true, calls: 1, expected: failed},
		// Boundary: without the call the socket keeps the default of the net.ipv4.ip_no_pmtu_disc=0 sysctl,
		// which follows the cached path MTU.
		{description: "system default without the call", network: "udp4", address: "0.0.0.0", calls: 0, expected: syscall.IP_PMTUDISC_WANT},
		{description: "ipv6 system default without the call", network: "udp6", address: "::", v6: true, calls: 0, expected: syscall.IPV6_PMTUDISC_WANT},
		// Corner.
		{description: "ipv4 option leaves an ipv6 socket at its default", network: "udp6", address: "::", v6: false, calls: 1, expected: syscall.IPV6_PMTUDISC_WANT},
		{description: "ipv6 set twice", network: "udp6", address: "::", v6: true, calls: 2, expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "ipv6 bound to a source address", network: "udp6", address: "::1", v6: true, calls: 1, expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "set twice", network: "udp4", address: "0.0.0.0", calls: 2, expected: syscall.IP_PMTUDISC_PROBE},
		{description: "bound to a source address", network: "udp4", address: "127.0.0.1", calls: 1, expected: syscall.IP_PMTUDISC_PROBE},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var conn net.PacketConn = notASocket{}
			level, option := syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER
			if tc.network != "" {
				c, err := icmp.ListenPacket(tc.network, tc.address)
				if err != nil {
					t.Skipf("cannot open a %s socket: %v", tc.network, err)
				}
				defer c.Close()
				if c6 := c.IPv6PacketConn(); c6 != nil {
					conn, level, option = c6.PacketConn, syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER
				} else {
					conn = c.IPv4PacketConn().PacketConn
				}
			}
			if tc.closed {
				require.NoError(t, conn.Close())
			}

			for range tc.calls {
				err := setDontFragment(conn, tc.v6)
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
				got, gerr = syscall.GetsockoptInt(int(fd), level, option)
			}))
			require.NoError(t, gerr)
			require.Equal(t, tc.expected, got)
		})
	}
}

type notASocket struct{ net.PacketConn }
