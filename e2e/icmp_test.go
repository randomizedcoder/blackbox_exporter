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

//go:build e2e

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestICMP(t *testing.T) {
	runCases(t, []probeCase{
		{
			prober:  "icmp",
			name:    "ipv4",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip4}`,
			want:    1,
			metrics: []metricWant{{name: "probe_ip_protocol", value: 4}},
		},
		// The nobody user has no raw socket permission, so these pass only if the prober uses unprivileged ICMP sockets.
		{
			prober:     "icmp",
			name:       "ipv4 as nobody",
			exporter:   "nobody",
			dockerArgs: []string{"--user", "nobody"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4}`,
			want:       1,
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 4}},
		},
		{
			prober:     "icmp",
			name:       "ipv6 as nobody",
			exporter:   "nobody",
			dockerArgs: []string{"--user", "nobody"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip6, ip_protocol_fallback: false}`,
			want:       1,
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 6}},
		},
		// Turning off unprivileged ICMP sockets makes the prober fall back to raw sockets.
		{
			prober:     "icmp",
			name:       "ipv4 privileged",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4}`,
			want:       1,
			wantLog:    "will attempt privileged",
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 4}},
		},
		{
			prober:     "icmp",
			name:       "ipv6 privileged",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip6, ip_protocol_fallback: false}`,
			want:       1,
			wantLog:    "will attempt privileged",
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 6}},
		},
		// The raw socket the fallback uses needs privileges, so this fails as nobody.
		{
			prober:     "icmp",
			name:       "raw socket as nobody",
			exporter:   "icmp_nobody",
			dockerArgs: []string{"--user", "nobody", "--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4}`,
			want:       0,
			wantLog:    "operation not permitted",
		},
		// Don't fragment is a socket option, so it needs no raw socket.
		{
			prober:  "icmp",
			name:    "dont fragment",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:    1,
			metrics: []metricWant{{name: "probe_ip_protocol", value: 4}},
		},
		{
			prober:     "icmp",
			name:       "dont fragment as nobody",
			exporter:   "nobody",
			dockerArgs: []string{"--user", "nobody"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:       1,
		},
		{
			prober:     "icmp",
			name:       "dont fragment privileged",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:       1,
			wantLog:    "will attempt privileged",
		},
		// The kernel rejects a packet over the interface MTU.
		{
			prober:  "icmp",
			name:    "dont fragment over mtu",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip4, dont_fragment: true, payload_size: 1500}`,
			want:    0,
			wantLog: "message too long",
			metrics: []metricWant{{name: "probe_icmp_packet_too_big", value: 1}},
		},
	})
}

const (
	// From the documentation ranges, so they never clash with the subnets Docker picks.
	pathMTUTargetV4 = "192.0.2.1"
	pathMTUTargetV6 = "2001:db8::1"
	pathMTU         = 1400
)

// TestICMPPathMTU probes a target behind a router whose route to it has a smaller MTU:
//
//	exporter --(1500)--> router --(1400)--> target
func TestICMPPathMTU(t *testing.T) {
	require.NoError(t, goBuild(runDir+"/pathmtu", "./pathmtu", os.Getenv("E2E_ARCH")))

	// Each case runs for IPv4 and IPv6, on an unprivileged socket and on a raw socket.
	// size is the size of the packet: payload_size is less the IP and ICMP headers.
	onEach := func(name string, size int, dontFragment bool, c probeCase) []probeCase {
		var out []probeCase
		for _, ip := range []struct {
			name, target, protocol string
			headers                int
		}{
			{"ipv4", pathMTUTargetV4, "ip4", 28},
			{"ipv6", pathMTUTargetV6, "ip6", 48},
		} {
			c.prober, c.target, c.exporter = "icmp", ip.target, ""
			c.name = ip.name + " " + name
			c.module = fmt.Sprintf(`{preferred_ip_protocol: %s, ip_protocol_fallback: false, dont_fragment: %t, payload_size: %d}`,
				ip.protocol, dontFragment, size-ip.headers)
			// The test adds a route in the exporter's container.
			c.dockerArgs = []string{"--cap-add", "NET_ADMIN", "-v", runDir + "/pathmtu:/pathmtu:ro"}
			out = append(out, c)
			c.name, c.exporter = c.name+" raw", "raw"
			c.dockerArgs = append(c.dockerArgs, "--sysctl", "net.ipv4.ping_group_range=1 0")
			out = append(out, c)
		}
		return out
	}
	const (
		tooBig     = "probe_icmp_packet_too_big"
		nextHopMTU = "probe_icmp_next_hop_mtu_bytes"
	)
	success := probeCase{
		want:          1,
		metrics:       []metricWant{{name: tooBig, value: 0}},
		absentMetrics: []string{nextHopMTU},
	}
	cases := slices.Concat(
		onEach("at path mtu", pathMTU, true, success),
		// The router's reply makes the exporter's kernel cache a path MTU of 1400.
		onEach("over path mtu", pathMTU+1, true, probeCase{
			want: 0, wantLog: "Packet too big for the path", fastFailure: true,
			metrics: []metricWant{
				{name: tooBig, value: 1},
				{name: nextHopMTU, value: pathMTU},
			},
		}),
		onEach("over interface mtu", 1501, true, probeCase{
			want: 0, wantLog: "message too long", fastFailure: true,
			metrics:       []metricWant{{name: tooBig, value: 1}},
			absentMetrics: []string{nextHopMTU},
		}),
		onEach("over path mtu may fragment", 1500, false, probeCase{want: 1, absentMetrics: []string{tooBig, nextHopMTU}}),
	)

	// The path now takes the packet. The prober must ignore the path MTU of 1400 the kernel cached.
	raised := onEach("after path mtu raised", 1500, true, success)

	router := startPathMTURouter(t)
	bases := startCaseExporters(t, slices.Concat(cases, raised))
	for name := range bases {
		exporter := project + "-" + strings.ToLower(t.Name()) + "-" + name
		docker(t, "exec", "-u", "0", exporter, "ip", "route", "add", pathMTUTargetV4+"/32", "via", router.v4)
		docker(t, "exec", "-u", "0", exporter, "ip", "-6", "route", "add", pathMTUTargetV6+"/128", "via", router.v6)
	}
	checkCases(t, bases, cases)
	// Recovery only exercises the regression if the old MTU is still cached.
	for name := range bases {
		exporter := project + "-" + strings.ToLower(t.Name()) + "-" + name
		for _, target := range []string{pathMTUTargetV4, pathMTUTargetV6} {
			mtu := docker(t, "exec", exporter, "/pathmtu", target)
			require.Equal(t, strconv.Itoa(pathMTU), strings.TrimSpace(mtu), "%s cached MTU for %s", name, target)
		}
	}
	router.setMTU(t, 1500)
	checkCases(t, bases, raised)
}

type pathMTURouter struct {
	container, v4, v6 string
}

// setMTU sets the MTU of the router's routes to the target.
func (r pathMTURouter) setMTU(t *testing.T, mtu int) {
	t.Helper()
	docker(t, "exec", r.container, "ip", "route", "replace", pathMTUTargetV4+"/32", "dev", "eth0", "mtu", strconv.Itoa(mtu))
	docker(t, "exec", r.container, "ip", "-6", "route", "replace", pathMTUTargetV6+"/128", "dev", "eth0", "mtu", strconv.Itoa(mtu))
}

// startPathMTURouter starts the target and the router, with the routes' MTU at pathMTU.
func startPathMTURouter(t *testing.T) pathMTURouter {
	t.Helper()
	target, router := project+"-pathmtu-target", project+"-pathmtu-router"
	// The exporter image has busybox, which has sleep and ip.
	run := func(name string, args ...string) {
		t.Helper()
		require.False(t, closing.Load(), "e2e is shutting down")
		docker(t, append(append([]string{
			"run", "-d", "--name", name, "--user", "0", "--cap-add", "NET_ADMIN", "--entrypoint", "sleep",
			"--label", projectLabel(), "--network", project + "_default",
		}, args...), image, "infinity")...)
		t.Cleanup(func() {
			if os.Getenv("E2E_KEEP") == "" {
				exec.Command("docker", "rm", "-f", name).Run()
			}
		})
	}
	// Without duplicate address detection the new IPv6 address answers at once.
	run(target, "--sysctl", "net.ipv6.conf.all.accept_dad=0", "--sysctl", "net.ipv6.conf.default.accept_dad=0")
	run(router, "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1")
	docker(t, "exec", target, "ip", "addr", "add", pathMTUTargetV4+"/32", "dev", "eth0")
	docker(t, "exec", target, "ip", "-6", "addr", "add", pathMTUTargetV6+"/128", "dev", "eth0")

	addrs := strings.Fields(docker(t, "inspect", "-f",
		`{{with index .NetworkSettings.Networks "`+project+`_default"}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}`, router))
	require.Len(t, addrs, 2, "router addresses")
	r := pathMTURouter{container: router, v4: addrs[0], v6: addrs[1]}
	r.setMTU(t, pathMTU)
	return r
}
