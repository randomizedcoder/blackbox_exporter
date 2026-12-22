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
	// The option is on or off, so there is no boundary to test.
	tests := []struct {
		description string
		// network and address for icmp.ListenPacket. An empty network means a connection that is not a socket.
		network, address string
		// v6 is the family setDontFragment is asked to set. The socket's own family follows from network.
		v6     bool
		closed bool
		// expected is the socket's IP_MTU_DISCOVER afterwards, or IPV6_MTU_DISCOVER for an IPv6 socket, or failed.
		expected int
		// expectedErr is the error a failed row must return, if it is a specific one.
		expectedErr error
	}{
		// Positive.
		{description: "unprivileged socket", network: "udp4", address: "0.0.0.0", expected: syscall.IP_PMTUDISC_PROBE},
		{description: "raw socket", network: "ip4:icmp", address: "0.0.0.0", expected: syscall.IP_PMTUDISC_PROBE},
		{description: "unprivileged ipv6 socket", network: "udp6", address: "::", v6: true, expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "raw ipv6 socket", network: "ip6:ipv6-icmp", address: "::", v6: true, expected: syscall.IPV6_PMTUDISC_PROBE},
		// Negative.
		{description: "not a socket", expected: failed, expectedErr: errors.ErrUnsupported},
		{description: "closed socket", network: "udp4", address: "0.0.0.0", closed: true, expected: failed},
		{description: "ipv6 option on an ipv4 socket", network: "udp4", address: "0.0.0.0", v6: true, expected: failed},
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

			err := setDontFragment(conn, tc.v6)
			if tc.expected == failed {
				require.Error(t, err)
				if tc.expectedErr != nil {
					require.ErrorIs(t, err, tc.expectedErr)
				}
				return
			}
			require.NoError(t, err)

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
