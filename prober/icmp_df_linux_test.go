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
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
)

func TestSetDontFragment(t *testing.T) {
	tests := []struct {
		description string
		// network for icmp.ListenPacket. Empty means a connection that is not a socket.
		network string
		closed  bool
		// expected is the socket's IP_MTU_DISCOVER or IPV6_MTU_DISCOVER afterwards, or -1 when setDontFragment must fail.
		expected int
	}{
		{description: "unprivileged ipv4 socket", network: "udp4", expected: syscall.IP_PMTUDISC_PROBE},
		{description: "raw ipv4 socket", network: "ip4:icmp", expected: syscall.IP_PMTUDISC_PROBE},
		{description: "unprivileged ipv6 socket", network: "udp6", expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "raw ipv6 socket", network: "ip6:ipv6-icmp", expected: syscall.IPV6_PMTUDISC_PROBE},
		{description: "closed ipv4 socket", network: "udp4", closed: true, expected: -1},
		{description: "closed ipv6 socket", network: "udp6", closed: true, expected: -1},
		{description: "not a socket", expected: -1},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var conn net.PacketConn = notASocket{}
			v6 := strings.HasSuffix(tc.network, "6") || strings.HasPrefix(tc.network, "ip6")
			level, option := syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER
			if tc.network != "" {
				address := "0.0.0.0"
				if v6 {
					address, level, option = "::", syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER
				}
				c, err := icmp.ListenPacket(tc.network, address)
				if err != nil {
					t.Skipf("cannot open a %s socket: %v", tc.network, err)
				}
				defer c.Close()
				if v6 {
					conn = c.IPv6PacketConn().PacketConn
				} else {
					conn = c.IPv4PacketConn().PacketConn
				}
			}
			if tc.closed {
				require.NoError(t, conn.Close())
			}

			err := setDontFragment(conn, v6)
			if tc.expected < 0 {
				require.Error(t, err)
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
