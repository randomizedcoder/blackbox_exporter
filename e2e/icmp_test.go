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
	// From a documentation range, so it never clashes with the subnets Docker picks.
	pathMTUTarget = "192.0.2.1"
	pathMTU       = 1400
)

// TestICMPPathMTU probes a target behind a router whose route to it has a smaller MTU:
//
//	exporter --(1500)--> router --(1400)--> target
func TestICMPPathMTU(t *testing.T) {
	// payload_size is the packet size less the 28 bytes of IP and ICMP headers.
	const atMTU, overMTU = `payload_size: 1372`, `payload_size: 1472`
	const df = `{preferred_ip_protocol: ip4, dont_fragment: true, `

	// Each case runs on an unprivileged socket and on a raw socket.
	onEach := func(cases ...probeCase) []probeCase {
		var out []probeCase
		for _, c := range cases {
			c.prober, c.target = "icmp", pathMTUTarget
			c.dockerArgs = []string{"--cap-add", "NET_ADMIN"}
			out = append(out, c)
			c.name, c.exporter = c.name+" raw", "raw"
			c.dockerArgs = append(c.dockerArgs, "--sysctl", "net.ipv4.ping_group_range=1 0")
			out = append(out, c)
		}
		return out
	}
	cases := onEach(
		probeCase{
			name: "at path mtu", module: df + atMTU + `}`, want: 1,
			metrics: []metricWant{{name: "probe_icmp_packet_too_big", value: 0}},
		},
		// The router's reply makes the exporter's kernel cache a path MTU of 1400.
		probeCase{
			name: "over path mtu", module: df + overMTU + `}`, want: 0, wantLog: "Packet too big for the path",
			metrics: []metricWant{
				{name: "probe_icmp_packet_too_big", value: 1},
				{name: "probe_icmp_next_hop_mtu_bytes", value: pathMTU},
			},
		},
		probeCase{name: "over path mtu may fragment", module: `{preferred_ip_protocol: ip4, ` + overMTU + `}`, want: 1},
	)
	// The path now takes the packet. The prober must ignore the cached 1400.
	raised := onEach(
		probeCase{name: "after path mtu raised", module: df + overMTU + `}`, want: 1},
	)

	router := startPathMTURouter(t)
	bases := startCaseExporters(t, slices.Concat(cases, raised))
	for name := range bases {
		exporter := project + "-" + strings.ToLower(t.Name()) + "-" + name
		docker(t, "exec", "-u", "0", exporter, "ip", "route", "add", pathMTUTarget+"/32", "via", router.addr)
	}
	checkCases(t, bases, cases)
	router.setMTU(t, 1500)
	checkCases(t, bases, raised)
}

type pathMTURouter struct {
	container, addr string
}

// setMTU sets the MTU of the router's route to the target.
func (r pathMTURouter) setMTU(t *testing.T, mtu int) {
	t.Helper()
	docker(t, "exec", r.container, "ip", "route", "replace", pathMTUTarget+"/32", "dev", "eth0", "mtu", strconv.Itoa(mtu))
}

// startPathMTURouter starts the target and the router, with the route's MTU at pathMTU.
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
	run(target)
	run(router, "--sysctl", "net.ipv4.ip_forward=1")
	docker(t, "exec", target, "ip", "addr", "add", pathMTUTarget+"/32", "dev", "eth0")

	addr := strings.TrimSpace(docker(t, "inspect", "-f",
		`{{with index .NetworkSettings.Networks "`+project+`_default"}}{{.IPAddress}}{{end}}`, router))
	require.NotEmpty(t, addr, "router address")
	r := pathMTURouter{container: router, addr: addr}
	r.setMTU(t, pathMTU)
	return r
}
