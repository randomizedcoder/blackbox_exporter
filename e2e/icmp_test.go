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
	"time"

	"github.com/stretchr/testify/assert"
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
		// Don't fragment needs no raw socket where unprivileged ICMP sockets are allowed.
		{
			prober:  "icmp",
			name:    "dont fragment",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:    1,
			metrics: []metricWant{{name: "probe_ip_protocol", value: 4}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		{
			prober:  "icmp",
			name:    "ipv6 dont fragment",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip6, ip_protocol_fallback: false, dont_fragment: true}`,
			want:    1,
			metrics: []metricWant{{name: "probe_ip_protocol", value: 6}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		{
			prober:     "icmp",
			name:       "dont fragment as nobody",
			exporter:   "nobody",
			dockerArgs: []string{"--user", "nobody"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:       1,
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 4}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		{
			prober:     "icmp",
			name:       "ipv6 dont fragment as nobody",
			exporter:   "nobody",
			dockerArgs: []string{"--user", "nobody"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip6, ip_protocol_fallback: false, dont_fragment: true}`,
			want:       1,
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 6}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		// Without unprivileged ICMP sockets, don't fragment falls back to raw sockets.
		{
			prober:     "icmp",
			name:       "dont fragment privileged",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:       1,
			wantLog:    "will attempt privileged",
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 4}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		{
			prober:     "icmp",
			name:       "ipv6 dont fragment privileged",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip6, ip_protocol_fallback: false, dont_fragment: true}`,
			want:       1,
			wantLog:    "will attempt privileged",
			metrics:    []metricWant{{name: "probe_ip_protocol", value: 6}, {name: "probe_icmp_packet_too_big", value: 0}},
		},
		// With neither socket type allowed, the probe fails.
		{
			prober:     "icmp",
			name:       "dont fragment without any socket",
			exporter:   "nobody_no_ping",
			dockerArgs: []string{"--user", "nobody", "--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true}`,
			want:       0,
			wantLog:    "operation not permitted",
		},
		{
			prober:     "icmp",
			name:       "ipv6 dont fragment without any socket",
			exporter:   "nobody_no_ping",
			dockerArgs: []string{"--user", "nobody", "--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip6, ip_protocol_fallback: false, dont_fragment: true}`,
			want:       0,
			wantLog:    "operation not permitted",
		},
		// A packet over the interface MTU is rejected on send, on both socket types. This does not check the DF bit.
		{
			prober:  "icmp",
			name:    "over mtu",
			target:  "testserver",
			module:  `{preferred_ip_protocol: ip4, dont_fragment: true, payload_size: 1500}`,
			want:    0,
			wantLog: "message too long",
			metrics: []metricWant{{name: "probe_icmp_packet_too_big", value: 1}},
		},
		{
			prober:     "icmp",
			name:       "raw socket over mtu",
			exporter:   "icmp_privileged",
			dockerArgs: []string{"--sysctl", "net.ipv4.ping_group_range=1 0"},
			target:     "testserver",
			module:     `{preferred_ip_protocol: ip4, dont_fragment: true, payload_size: 1500}`,
			want:       0,
			wantLog:    "message too long",
			metrics:    []metricWant{{name: "probe_icmp_packet_too_big", value: 1}},
		},
	})
}

// Addresses from the documentation ranges, so they never clash with the subnets Docker picks.
const (
	pathMTUTargetV4 = "192.0.2.1"
	pathMTUTargetV6 = "2001:db8::1"
	// pathMTU is the MTU of the router's route to the target. The network itself has 1500.
	pathMTU = 1400
)

// TestICMPPathMTU probes a target behind a router whose route to the target has a smaller MTU than the network:
//
//	exporter --(1500)--> router --(1400)--> target
//
// All three are on the default network. The exporter reaches the target's extra addresses through the router,
// so a packet over 1400 bytes with don't fragment set makes the router answer with fragmentation needed (IPv4)
// or packet too big (IPv6).
func TestICMPPathMTU(t *testing.T) {
	const (
		v4 = `preferred_ip_protocol: ip4, dont_fragment: true`
		v6 = `preferred_ip_protocol: ip6, ip_protocol_fallback: false, dont_fragment: true`
	)
	tooBig := []metricWant{{name: "probe_icmp_packet_too_big", value: 1}, {name: "probe_icmp_next_hop_mtu_bytes", value: pathMTU}}
	fits := []metricWant{{name: "probe_icmp_packet_too_big", value: 0}}
	// The route changes below need NET_ADMIN. It does not allow raw sockets.
	admin := []string{"--cap-add", "NET_ADMIN"}
	// Every case runs on each socket type the prober can use for don't fragment.
	exporters := []struct {
		// suffix is added to the case names.
		exporter, suffix string
		dockerArgs       []string
	}{
		// Root with unprivileged ICMP sockets allowed, which the prober tries first.
		{exporter: "", suffix: "", dockerArgs: admin},
		// No raw socket permission, so only unprivileged ICMP sockets work.
		{exporter: "nobody", suffix: " as nobody", dockerArgs: append([]string{"--user", "nobody"}, admin...)},
		// No unprivileged ICMP sockets, so only raw sockets work.
		{exporter: "raw", suffix: " raw socket", dockerArgs: append([]string{"--sysctl", "net.ipv4.ping_group_range=1 0"}, admin...)},
	}
	onEach := func(cases []probeCase) []probeCase {
		var all []probeCase
		for _, e := range exporters {
			for _, c := range cases {
				c.name += e.suffix
				c.exporter, c.dockerArgs = e.exporter, e.dockerArgs
				all = append(all, c)
			}
		}
		return all
	}

	// payload_size is the packet size less the IP and ICMP headers: 28 bytes for IPv4 and 48 for IPv6.
	cases := onEach([]probeCase{
		{
			prober: "icmp", name: "ipv4 over path mtu", target: pathMTUTargetV4,
			module: `{` + v4 + `, payload_size: 1472}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		// The router's reply made the exporter's kernel cache a path MTU of 1400 for the target.
		// The prober must still send the packet, so that the router reports its MTU again.
		{
			prober: "icmp", name: "ipv4 over path mtu again", target: pathMTUTargetV4,
			module: `{` + v4 + `, payload_size: 1472}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		{
			prober: "icmp", name: "ipv4 one byte over path mtu", target: pathMTUTargetV4,
			module: `{` + v4 + `, payload_size: 1373}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		{
			prober: "icmp", name: "ipv4 at path mtu", target: pathMTUTargetV4,
			module: `{` + v4 + `, payload_size: 1372}`,
			want:   1, metrics: fits,
		},
		// Without don't fragment the packet is fragmented and gets through.
		{
			prober: "icmp", name: "ipv4 over path mtu may fragment", target: pathMTUTargetV4,
			module: `{preferred_ip_protocol: ip4, payload_size: 1472}`,
			want:   1,
		},
		{
			prober: "icmp", name: "ipv6 over path mtu", target: pathMTUTargetV6,
			module: `{` + v6 + `, payload_size: 1452}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		{
			prober: "icmp", name: "ipv6 over path mtu again", target: pathMTUTargetV6,
			module: `{` + v6 + `, payload_size: 1452}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		{
			prober: "icmp", name: "ipv6 one byte over path mtu", target: pathMTUTargetV6,
			module: `{` + v6 + `, payload_size: 1353}`,
			want:   0, wantLog: "Packet too big for the path", metrics: tooBig,
		},
		{
			prober: "icmp", name: "ipv6 at path mtu", target: pathMTUTargetV6,
			module: `{` + v6 + `, payload_size: 1352}`,
			want:   1, metrics: fits,
		},
	})
	// These run after the router's MTU is back at 1500. The kernel still has 1400 cached, which the prober must ignore.
	raised := onEach([]probeCase{
		{
			prober: "icmp", name: "ipv4 after path mtu raised", target: pathMTUTargetV4,
			module: `{` + v4 + `, payload_size: 1472}`,
			want:   1, metrics: fits,
		},
		{
			prober: "icmp", name: "ipv6 after path mtu raised", target: pathMTUTargetV6,
			module: `{` + v6 + `, payload_size: 1452}`,
			want:   1, metrics: fits,
		},
	})

	router := startPathMTURouter(t)
	bases := startCaseExporters(t, slices.Concat(cases, raised))
	for name := range bases {
		exporter := project + "-" + strings.ToLower(t.Name()) + "-" + name
		docker(t, "exec", "-u", "0", exporter, "ip", "route", "add", pathMTUTargetV4+"/32", "via", router.v4)
		docker(t, "exec", "-u", "0", exporter, "ip", "-6", "route", "add", pathMTUTargetV6+"/128", "via", router.v6)
	}
	checkCases(t, bases, cases)
	router.setMTU(t, 1500)
	checkCases(t, bases, raised)
}

type pathMTURouter struct {
	container string
	v4, v6    string
}

// setMTU sets the MTU of the router's routes to the target.
func (r pathMTURouter) setMTU(t *testing.T, mtu int) {
	t.Helper()
	docker(t, "exec", r.container, "ip", "route", "replace", pathMTUTargetV4+"/32", "dev", "eth0", "mtu", strconv.Itoa(mtu))
	docker(t, "exec", r.container, "ip", "-6", "route", "replace", pathMTUTargetV6+"/128", "dev", "eth0", "mtu", strconv.Itoa(mtu))
}

// startPathMTURouter starts the target and the router of TestICMPPathMTU, with the path MTU at pathMTU.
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
	run(router, "--sysctl", "net.ipv4.ip_forward=1", "--sysctl", "net.ipv6.conf.all.forwarding=1")

	docker(t, "exec", target, "ip", "addr", "add", pathMTUTargetV4+"/32", "dev", "eth0")
	docker(t, "exec", target, "ip", "-6", "addr", "add", pathMTUTargetV6+"/128", "dev", "eth0")
	// A new IPv6 address answers nothing until duplicate address detection ends.
	require.EventuallyWithT(t, func(ct *assert.CollectT) {
		out, err := exec.Command("docker", "exec", target, "ip", "-6", "addr", "show", "dev", "eth0").CombinedOutput()
		require.NoError(ct, err, string(out))
		require.Contains(ct, string(out), pathMTUTargetV6)
		require.NotContains(ct, string(out), "tentative")
	}, 30*time.Second, 200*time.Millisecond, "%s stays tentative", pathMTUTargetV6)

	addrs := strings.Fields(docker(t, "inspect", "-f",
		`{{with index .NetworkSettings.Networks "`+project+`_default"}}{{.IPAddress}} {{.GlobalIPv6Address}}{{end}}`, router))
	require.Len(t, addrs, 2, "router addresses")
	r := pathMTURouter{container: router, v4: addrs[0], v6: addrs[1]}
	r.setMTU(t, pathMTU)
	return r
}
