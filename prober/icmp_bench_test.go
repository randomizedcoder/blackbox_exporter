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
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/promslog"

	"github.com/prometheus/blackbox_exporter/config"
)

// BenchmarkProbeICMP compares the ICMP implementations with a number of probes
// in flight at once, each to its own loopback address. An operation is one
// probe, so ns/op is the inverse of the probe rate. It also reports the share
// of probes that failed and the most file descriptors open at once.
func BenchmarkProbeICMP(b *testing.B) {
	const timeout = 5 * time.Second

	for _, implementation := range []string{config.ICMPImplementationNative, config.ICMPImplementationEngine} {
		for _, concurrency := range []int{1, 100, 1000, 10000} {
			b.Run(fmt.Sprintf("%s/concurrency=%d", implementation, concurrency), func(b *testing.B) {
				module := config.Module{Prober: "icmp", ICMP: config.ICMPProbe{
					IPProtocol:     "ip4",
					TTL:            config.DefaultICMPTTL,
					Implementation: implementation,
				}}
				logger := promslog.NewNopLogger()
				probe := func(target string) bool {
					ctx, cancel := context.WithTimeout(context.Background(), timeout)
					defer cancel()
					return ProbeICMP(ctx, target, module, prometheus.NewRegistry(), logger)
				}
				if !probe("127.0.0.1") {
					b.Skip("cannot ping 127.0.0.1")
				}

				var (
					wg             sync.WaitGroup
					started        atomic.Int64
					failed         atomic.Int64
					done           = make(chan struct{})
					peakFDs        int
					fdSamplerEnded = make(chan struct{})
				)
				go func() {
					defer close(fdSamplerEnded)
					for {
						peakFDs = max(peakFDs, openFDs())
						select {
						case <-done:
							return
						case <-time.After(5 * time.Millisecond):
						}
					}
				}()

				b.ResetTimer()
				for worker := range concurrency {
					// 127.1.0.0/16 and up: one address for each worker.
					target := netip.AddrFrom4([4]byte{127, byte(1 + worker>>16), byte(worker >> 8), byte(worker)}).String()
					wg.Go(func() {
						for started.Add(1) <= int64(b.N) {
							if !probe(target) {
								failed.Add(1)
							}
						}
					})
				}
				wg.Wait()
				b.StopTimer()
				close(done)
				<-fdSamplerEnded

				b.ReportMetric(float64(failed.Load())/float64(b.N), "failed/op")
				b.ReportMetric(float64(peakFDs), "peak-fds")
			})
		}
	}
}

// openFDs returns the number of file descriptors this process has open, or 0
// where /proc is not available.
func openFDs() int {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return len(entries)
}
