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

// TestProbeICMPEngineSameAddress checks that probes of one address at the same
// time wait for each other instead of failing, and leave no lock behind.
func TestProbeICMPEngineSameAddress(t *testing.T) {
	const target = "127.0.0.1"
	skipWithoutICMPEngine(t, target)

	tests := []struct {
		description string
		probes      int
		expected    int // Successful probes.
	}{
		{description: "boundary: one probe", probes: 1, expected: 1},
		{description: "positive: two probes", probes: 2, expected: 2},
		{description: "corner: many probes", probes: 64, expected: 64},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			module := config.Module{Prober: "icmp", ICMP: config.ICMPProbe{
				IPProtocol:     "ip4",
				TTL:            config.DefaultICMPTTL,
				Implementation: config.ICMPImplementationEngine,
			}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var (
				wg sync.WaitGroup
				mu sync.Mutex
				ok int
			)
			for range tc.probes {
				wg.Go(func() {
					if ProbeICMP(ctx, target, module, prometheus.NewRegistry(), promslog.NewNopLogger()) {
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
			icmpEngines.mu.Lock()
			defer icmpEngines.mu.Unlock()
			if n := len(icmpEngines.locks); n != 0 {
				t.Errorf("%d address locks left, want 0", n)
			}
		})
	}
}

func TestICMPEnginePoolLock(t *testing.T) {
	key := addrKey{addr: netip.MustParseAddr("192.0.2.1")}
	other := addrKey{addr: netip.MustParseAddr("192.0.2.2")}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		description string
		held        *addrKey // Locked before the attempt, if set.
		ctx         context.Context
		key         addrKey
		expected    bool // The attempt gets the lock.
	}{
		{description: "positive: free address", ctx: context.Background(), key: key, expected: true},
		{description: "positive: another address is held", held: &other, ctx: context.Background(), key: key, expected: true},
		{description: "negative: held address and the context ends", held: &key, ctx: cancelled, key: key, expected: false},
		{description: "corner: same address on another engine", held: &addrKey{engine: engineKey{ttl: 1}, addr: key.addr}, ctx: context.Background(), key: key, expected: true},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			pool := newICMPEnginePool()
			if tc.held != nil {
				unlock, err := pool.lock(context.Background(), *tc.held)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
			}

			unlock, err := pool.lock(tc.ctx, tc.key)
			if got := err == nil; got != tc.expected {
				t.Fatalf("lock() error = %v, want locked = %t", err, tc.expected)
			}
			if unlock != nil {
				unlock()
			}

			want := 0
			if tc.held != nil {
				want = 1
			}
			if n := len(pool.locks); n != want {
				t.Errorf("%d address locks left, want %d", n, want)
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
