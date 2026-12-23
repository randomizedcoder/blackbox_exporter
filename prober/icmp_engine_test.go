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
	"context"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

// skipWithoutICMPEngine skips the test where the system does not let this
// process open an unprivileged ICMP socket for addr.
func skipWithoutICMPEngine(t *testing.T, addr string) {
	t.Helper()
	module := config.Module{ICMP: config.ICMPProbe{
		IPProtocol:     "ip4",
		TTL:            config.DefaultICMPTTL,
		Implementation: config.ICMPImplementationEngine,
	}}
	if netip.MustParseAddr(addr).Is6() {
		module.ICMP.IPProtocol = "ip6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !ProbeICMP(ctx, addr, module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
		t.Skipf("no unprivileged ICMP to %s (see net.ipv4.ping_group_range)", addr)
	}
}

func TestProbeICMPEngine(t *testing.T) {
	const (
		v4, v6 = "127.0.0.1", "::1"
		// The largest payload icmpengine accepts.
		maxPayload = 65500
	)

	tests := []struct {
		description string
		target      string
		icmp        config.ICMPProbe
		// timeout is the probe's deadline; 0 is one second, negative is a
		// deadline that has already passed.
		timeout  time.Duration
		expected bool
	}{
		{description: "positive: ipv4", target: v4, expected: true},
		{description: "positive: ipv6", target: v6, expected: true},
		{description: "positive: payload", target: v4, icmp: config.ICMPProbe{PayloadSize: 56}, expected: true},
		{description: "positive: source address", target: v4, icmp: config.ICMPProbe{SourceIPAddress: v4}, expected: true},
		{description: "positive: dont fragment", target: v4, icmp: config.ICMPProbe{DontFragment: true, PayloadSize: 1400}, expected: true},
		{description: "positive: dont fragment ipv6", target: v6, icmp: config.ICMPProbe{DontFragment: true, PayloadSize: 1400}, expected: true},

		{description: "negative: no reply", target: "192.0.2.1", timeout: 200 * time.Millisecond, expected: false},
		{description: "negative: source address is not an address", target: v4, icmp: config.ICMPProbe{SourceIPAddress: "localhost"}, expected: false},
		{description: "negative: source address is not local", target: v4, icmp: config.ICMPProbe{SourceIPAddress: "192.0.2.1"}, expected: false},
		{description: "negative: unresolvable target", target: "invalid.invalid.", timeout: 200 * time.Millisecond, expected: false},

		{description: "boundary: largest payload", target: v4, icmp: config.ICMPProbe{PayloadSize: maxPayload}, expected: true},
		{description: "boundary: payload one over the largest", target: v4, icmp: config.ICMPProbe{PayloadSize: maxPayload + 1}, expected: false},
		{description: "boundary: ttl 1 reaches loopback", target: v4, icmp: config.ICMPProbe{TTL: 1}, expected: true},
		{description: "boundary: ttl 255", target: v4, icmp: config.ICMPProbe{TTL: 255}, expected: true},

		{description: "corner: deadline already passed", target: v4, timeout: -1, expected: false},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if tc.icmp.DontFragment && runtime.GOOS != "linux" {
				t.Skip("icmpengine only sets dont fragment on linux")
			}
			if tc.expected {
				skipWithoutICMPEngine(t, tc.target)
			}

			module := config.Module{Prober: "icmp", ICMP: tc.icmp}
			module.ICMP.Implementation = config.ICMPImplementationEngine
			module.ICMP.IPProtocolFallback = true
			if module.ICMP.TTL == 0 {
				module.ICMP.TTL = config.DefaultICMPTTL
			}
			timeout := tc.timeout
			if timeout == 0 {
				timeout = time.Second
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()

			registry := prometheus.NewRegistry()
			if got := ProbeICMP(ctx, tc.target, module, registry, promslog.NewNopLogger()); got != tc.expected {
				t.Fatalf("ProbeICMP() = %t, want %t", got, tc.expected)
			}
			if !tc.expected {
				return
			}

			mfs, err := registry.Gather()
			if err != nil {
				t.Fatal(err)
			}
			checkMetrics(map[string]map[string]map[string]struct{}{
				"probe_icmp_duration_seconds": {"phase": {"resolve": {}, "setup": {}, "rtt": {}}},
			}, mfs, t)
			// icmpengine only reports the hop limit on Linux.
			if runtime.GOOS == "linux" {
				if hopLimit, ok := getMetricValue(mfs, "probe_icmp_reply_hop_limit"); !ok || hopLimit < 1 {
					t.Errorf("probe_icmp_reply_hop_limit = %v (set: %t), want at least 1", hopLimit, ok)
				}
			}
		})
	}
}

// TestProbeICMPEngineSameAddress checks that probes of one address run at the
// same time: all of them get their reply, and probes that get none do not hold
// each other up.
func TestProbeICMPEngineSameAddress(t *testing.T) {
	const live = "127.0.0.1"
	skipWithoutICMPEngine(t, live)

	tests := []struct {
		description string
		target      string
		probes      int
		timeout     time.Duration
		expected    int           // Successful probes.
		within      time.Duration // All probes are over by then.
	}{
		{description: "boundary: one probe", target: live, probes: 1, timeout: 5 * time.Second, expected: 1, within: 2 * time.Second},
		{description: "positive: two probes", target: live, probes: 2, timeout: 5 * time.Second, expected: 2, within: 2 * time.Second},
		{description: "corner: many probes", target: live, probes: 200, timeout: 5 * time.Second, expected: 200, within: 2 * time.Second},
		// One after the other, 16 probes of 300 ms each would take 4.8 s.
		{description: "negative: probes without a reply time out together", target: "192.0.2.1", probes: 16, timeout: 300 * time.Millisecond, expected: 0, within: 2 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			module := config.Module{Prober: "icmp", ICMP: config.ICMPProbe{
				IPProtocol:     "ip4",
				TTL:            config.DefaultICMPTTL,
				Implementation: config.ICMPImplementationEngine,
			}}
			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()

			var (
				wg sync.WaitGroup
				mu sync.Mutex
				ok int
			)
			start := time.Now()
			for range tc.probes {
				wg.Go(func() {
					if ProbeICMP(ctx, tc.target, module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
						mu.Lock()
						ok++
						mu.Unlock()
					}
				})
			}
			wg.Wait()

			if ok != tc.expected {
				t.Errorf("%d probes succeeded, want %d", ok, tc.expected)
			}
			if took := time.Since(start); took > tc.within {
				t.Errorf("probes took %v, want at most %v", took, tc.within)
			}
		})
	}
}

func TestICMPEnginePayloadSize(t *testing.T) {
	tests := []struct {
		description string
		configured  int
		expected    int
	}{
		{description: "positive: unset, the native implementation's size", configured: 0, expected: 28},
		{description: "boundary: 1 byte is kept", configured: 1, expected: 1},
		{description: "boundary: 7 bytes, too small for a nonce, is kept", configured: 7, expected: 7},
		{description: "boundary: 8 bytes", configured: 8, expected: 8},
		{description: "positive: 56 bytes", configured: 56, expected: 56},
		{description: "boundary: largest payload", configured: 65507, expected: 65507},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := icmpEnginePayloadSize(tc.configured); got != tc.expected {
				t.Errorf("icmpEnginePayloadSize(%d) = %d, want %d", tc.configured, got, tc.expected)
			}
		})
	}
}

func TestICMPEnginePoolGet(t *testing.T) {
	skipWithoutICMPEngine(t, "127.0.0.1")
	base := engineKey{ttl: config.DefaultICMPTTL}

	tests := []struct {
		description string
		key         engineKey
		expected    bool // The same engine as for base.
	}{
		{description: "positive: same settings", key: base, expected: true},
		{description: "negative: another ttl", key: engineKey{ttl: 1}, expected: false},
		{description: "negative: dont fragment", key: engineKey{ttl: base.ttl, dontFragment: true}, expected: false},
		{description: "negative: source address", key: engineKey{ttl: base.ttl, source: netip.MustParseAddr("127.0.0.1")}, expected: false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if tc.key.dontFragment && runtime.GOOS != "linux" {
				t.Skip("icmpengine only sets dont fragment on linux")
			}
			pool := newICMPEnginePool()
			t.Cleanup(func() {
				for _, eng := range pool.engines {
					_ = eng.Close()
				}
			})
			first, err := pool.get(base)
			if err != nil {
				t.Fatal(err)
			}
			second, err := pool.get(tc.key)
			if err != nil {
				t.Fatal(err)
			}
			if got := first == second; got != tc.expected {
				t.Errorf("same engine = %t, want %t", got, tc.expected)
			}
		})
	}
}
