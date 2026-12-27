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
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/randomizedcoder/icmpengine"

	"github.com/prometheus/blackbox_exporter/config"
)

// engineKey holds the module settings icmpengine applies to its sockets. Probes
// whose modules agree on them share an engine.
type engineKey struct {
	ttl          int
	source       netip.Addr
	dontFragment bool
}

// icmpEngineDefaultPayloadSize is the payload of an echo request when the
// module sets no payload_size: the size the native implementation sends. It
// leaves room for the nonce that icmpengine puts in the payload and checks in
// the reply, which it cannot do in a payload of less than 8 bytes.
const icmpEngineDefaultPayloadSize = len("Prometheus Blackbox Exporter")

// icmpEnginePayloadSize returns the payload size to send for the module's
// payload_size.
func icmpEnginePayloadSize(configured int) int {
	if configured == 0 {
		return icmpEngineDefaultPayloadSize
	}
	return configured
}

// icmpEnginePool holds the engines, one per engineKey. An engine is started on
// first use and lives until the process exits. It has one socket per address
// family, and opens up to three more while probes queue for them.
type icmpEnginePool struct {
	mu      sync.Mutex
	engines map[engineKey]*icmpengine.Engine
}

var icmpEngines = newICMPEnginePool()

func newICMPEnginePool() *icmpEnginePool {
	return &icmpEnginePool{engines: make(map[engineKey]*icmpengine.Engine)}
}

// get returns the engine for key, starting it on first use.
func (p *icmpEnginePool) get(key engineKey) (*icmpengine.Engine, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if eng, ok := p.engines[key]; ok {
		return eng, nil
	}
	opts := []icmpengine.Option{
		icmpengine.WithTTL(key.ttl),
		icmpengine.WithDontFragment(key.dontFragment),
	}
	if key.source.IsValid() {
		opts = append(opts, icmpengine.WithSource(key.source))
	}
	eng, err := icmpengine.New(opts...)
	if err != nil {
		return nil, err
	}
	// The engine outlives the probe that starts it.
	if err := eng.Start(context.Background()); err != nil {
		return nil, err
	}
	p.engines[key] = eng
	return eng, nil
}

// probeICMPEngine sends one echo request through an engine from icmpEngines.
// The engine's sockets are unprivileged, so it needs no CAP_NET_RAW.
func probeICMPEngine(ctx context.Context, target string, module config.Module, registry *prometheus.Registry, logger *slog.Logger) bool {
	durationGaugeVec := prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "probe_icmp_duration_seconds",
		Help: "Duration of icmp request by phase",
	}, []string{"phase"})
	for _, lv := range []string{"resolve", "setup", "rtt"} {
		durationGaugeVec.WithLabelValues(lv)
	}
	registry.MustRegister(durationGaugeVec)

	dstIPAddr, lookupTime, err := chooseProtocol(ctx, module.ICMP.IPProtocol, module.ICMP.IPProtocolFallback, target, registry, logger)
	if err != nil {
		logger.Error("Error resolving address", "err", err)
		return false
	}
	durationGaugeVec.WithLabelValues("resolve").Add(lookupTime)

	addr, ok := netip.AddrFromSlice(dstIPAddr.IP)
	if !ok {
		logger.Error("Error converting resolved address", "ip", dstIPAddr.IP)
		return false
	}
	addr = addr.Unmap()

	key := engineKey{ttl: module.ICMP.TTL, dontFragment: module.ICMP.DontFragment}
	if module.ICMP.SourceIPAddress != "" {
		source, err := netip.ParseAddr(module.ICMP.SourceIPAddress)
		if err != nil {
			logger.Error("Error parsing source ip address", "srcIP", module.ICMP.SourceIPAddress)
			return false
		}
		key.source = source.Unmap()
	}

	setupStart := time.Now()
	eng, err := icmpEngines.get(key)
	if err != nil {
		logger.Error("Error starting icmpengine", "err", err)
		return false
	}

	opts := []icmpengine.PingOption{icmpengine.PayloadSize(icmpEnginePayloadSize(module.ICMP.PayloadSize))}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			logger.Warn("Timeout before sending the echo request")
			return false
		}
		opts = append(opts, icmpengine.PingTimeout(remaining))
	}
	durationGaugeVec.WithLabelValues("setup").Add(time.Since(setupStart).Seconds())

	logger.Debug("Sending echo request", "addr", addr)
	res, err := eng.Ping(ctx, addr, 1, 0, opts...)
	if err != nil {
		if ctx.Err() != nil {
			logger.Warn("Timeout waiting for the echo reply", "err", err)
		} else {
			logger.Error("Error sending echo request", "err", err)
		}
		return false
	}
	for _, icmpErr := range res.ICMPErrors {
		logger.Warn("Echo request failed", "err", icmpErr)
	}
	if res.Successes != 1 || len(res.RTTs) != 1 {
		if len(res.ICMPErrors) == 0 {
			logger.Warn("Timeout waiting for the echo reply")
		}
		return false
	}
	durationGaugeVec.WithLabelValues("rtt").Add(res.RTTs[0].Seconds())
	logger.Debug("Found matching reply packet")

	// The hop limit is -1 where the system does not report it.
	if len(res.HopLimits) == 1 && res.HopLimits[0] >= 0 {
		hopLimitGauge := prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_icmp_reply_hop_limit",
			Help: "Replied packet hop limit (TTL for ipv4)",
		})
		hopLimitGauge.Set(float64(res.HopLimits[0]))
		registry.MustRegister(hopLimitGauge)
	}
	return true
}
