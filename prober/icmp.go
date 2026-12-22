// Copyright 2016 The Prometheus Authors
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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"

	"github.com/prometheus/blackbox_exporter/config"
)

var (
	icmpSequence      uint16
	icmpSequenceMutex sync.Mutex
)

func init() {
	// Start the ICMP echo sequence at a random offset to prevent them from
	// being in sync when several blackbox_exporter instances are restarted
	// at the same time. See #411.
	icmpSequence = uint16(rand.IntN(1 << 16))
}

func getRandomICMPID() int {
	// Generate a random ICMP ID for each probe to avoid potential clashes
	// with other blackbox_exporter instances or concurrent probes.
	return rand.IntN(1 << 16)
}

func getICMPSequence() uint16 {
	icmpSequenceMutex.Lock()
	defer icmpSequenceMutex.Unlock()
	icmpSequence++
	return icmpSequence
}

func ProbeICMP(ctx context.Context, target string, module config.Module, registry *prometheus.Registry, logger *slog.Logger) (success bool) {
	var (
		requestType     icmp.Type
		replyType       icmp.Type
		icmpConn        icmpPacketConn
		v4RawConn       *ipv4.RawConn
		errorQueue      net.PacketConn
		tooBigGauge     prometheus.Gauge
		hopLimitFlagSet = true
		// connected is true for a raw socket connected to the target.
		connected bool
		// icmpErr is the last ICMP error the connected socket reported.
		icmpErr error

		durationGaugeVec = prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "probe_icmp_duration_seconds",
			Help: "Duration of icmp request by phase",
		}, []string{"phase"})

		hopLimitGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_icmp_reply_hop_limit",
			Help: "Replied packet hop limit (TTL for ipv4)",
		})
	)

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

	var srcIP net.IP
	if len(module.ICMP.SourceIPAddress) > 0 {
		if srcIP = net.ParseIP(module.ICMP.SourceIPAddress); srcIP == nil {
			logger.Error("Error parsing source ip address", "srcIP", module.ICMP.SourceIPAddress)
			return false
		}
		logger.Debug("Using source address", "srcIP", srcIP)
	}

	setupStart := time.Now()
	logger.Debug("Creating socket")

	privileged := true
	// Unprivileged sockets are supported on Darwin and Linux only.
	tryUnprivileged := runtime.GOOS == "darwin" || runtime.GOOS == "linux"

	v6 := dstIPAddr.IP.To4() == nil
	if v6 {
		requestType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply

		if srcIP == nil {
			srcIP = net.ParseIP("::")
		}

		if tryUnprivileged {
			// "udp" here means unprivileged -- not the protocol "udp".
			c, err := icmp.ListenPacket("udp6", srcIP.String())
			if err != nil {
				logger.Debug("Unable to do unprivileged listen on socket, will attempt privileged", "err", err)
			} else {
				icmpConn = c
				privileged = false
			}
		}

		if privileged {
			c, err := listenRawICMP(ctx, "ip6:ipv6-icmp", srcIP, dstIPAddr, logger)
			if err != nil {
				logger.Error("Error listening to socket", "err", err)
				return
			}
			icmpConn = c
			connected = c.connected != nil
		}
		defer icmpConn.Close()

		if err := icmpConn.IPv6PacketConn().SetControlMessage(ipv6.FlagHopLimit, true); err != nil {
			logger.Debug("Failed to set Control Message for retrieving Hop Limit", "err", err)
			hopLimitFlagSet = false
		}
	} else {
		requestType = ipv4.ICMPTypeEcho
		replyType = ipv4.ICMPTypeEchoReply

		if srcIP == nil {
			srcIP = net.ParseIP("0.0.0.0")
		}

		// Outside Linux, set DF in a manually constructed IPv4 header.
		if module.ICMP.DontFragment && runtime.GOOS != "linux" {
			netConn, err := net.ListenPacket("ip4:icmp", srcIP.String())
			if err != nil {
				logger.Error("Error listening to socket", "err", err)
				return
			}
			defer netConn.Close()

			v4RawConn, err = ipv4.NewRawConn(netConn)
			if err != nil {
				logger.Error("Error creating raw connection", "err", err)
				return
			}
			defer v4RawConn.Close()

			if err := v4RawConn.SetControlMessage(ipv4.FlagTTL, true); err != nil {
				logger.Debug("Failed to set Control Message for retrieving TTL", "err", err)
				hopLimitFlagSet = false
			}
		} else {
			if tryUnprivileged {
				c, err := icmp.ListenPacket("udp4", srcIP.String())
				if err != nil {
					logger.Debug("Unable to do unprivileged listen on socket, will attempt privileged", "err", err)
				} else {
					icmpConn = c
					privileged = false
				}
			}

			if privileged {
				c, err := listenRawICMP(ctx, "ip4:icmp", srcIP, dstIPAddr, logger)
				if err != nil {
					logger.Error("Error listening to socket", "err", err)
					return
				}
				icmpConn = c
				connected = c.connected != nil
			}
			defer icmpConn.Close()

			if err := icmpConn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true); err != nil {
				logger.Debug("Failed to set Control Message for retrieving TTL", "err", err)
				hopLimitFlagSet = false
			}
		}
	}

	if module.ICMP.DontFragment && runtime.GOOS == "linux" {
		var sock net.PacketConn
		if v6 {
			sock = icmpConn.IPv6PacketConn().PacketConn
		} else {
			sock = icmpConn.IPv4PacketConn().PacketConn
		}
		if err := setDontFragment(sock, v6); err != nil {
			logger.Error("Error setting don't fragment", "err", err)
			return
		}
		if err := enableErrorQueue(sock, v6); err != nil {
			logger.Debug("Cannot receive ICMP errors from the socket", "err", err)
		} else {
			errorQueue = sock
		}
	}
	// The prober implements IPv6 dont_fragment only on Linux.
	if module.ICMP.DontFragment && v6 && runtime.GOOS != "linux" {
		logger.Debug("dont_fragment is not supported for IPv6 on this platform")
	}
	if module.ICMP.DontFragment && (!v6 || runtime.GOOS == "linux") {
		tooBigGauge = prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "probe_icmp_packet_too_big",
			Help: "Whether the don't fragment probe was too big for the interface or the path (1) or not (0)",
		})
		registry.MustRegister(tooBigGauge)
	}

	var dst net.Addr = dstIPAddr
	if !privileged {
		dst = &net.UDPAddr{IP: dstIPAddr.IP, Zone: dstIPAddr.Zone}
	}

	var data []byte
	if module.ICMP.PayloadSize != 0 {
		data = make([]byte, module.ICMP.PayloadSize)
		copy(data, "Prometheus Blackbox Exporter")
	} else {
		data = []byte("Prometheus Blackbox Exporter")
	}

	body := &icmp.Echo{
		ID:   getRandomICMPID(),
		Seq:  int(getICMPSequence()),
		Data: data,
	}
	logger.Debug("Creating ICMP packet", "seq", body.Seq, "id", body.ID)
	wm := icmp.Message{
		Type: requestType,
		Code: 0,
		Body: body,
	}

	wb, err := wm.Marshal(nil)
	if err != nil {
		logger.Error("Error marshalling packet", "err", err)
		return
	}

	durationGaugeVec.WithLabelValues("setup").Add(time.Since(setupStart).Seconds())
	logger.Debug("Writing out packet")
	rttStart := time.Now()

	if icmpConn != nil {
		ttl := module.ICMP.TTL
		if ttl > 0 {
			if c4 := icmpConn.IPv4PacketConn(); c4 != nil {
				logger.Debug("Setting TTL (IPv4 unprivileged)", "ttl", ttl)
				c4.SetTTL(ttl)
			}
			if c6 := icmpConn.IPv6PacketConn(); c6 != nil {
				logger.Debug("Setting TTL (IPv6 unprivileged)", "ttl", ttl)
				c6.SetHopLimit(ttl)
			}
		}
		_, err = icmpConn.WriteTo(wb, dst)
	} else {
		ttl := config.DefaultICMPTTL
		if module.ICMP.TTL > 0 {
			logger.Debug("Overriding TTL (raw IPv4)", "ttl", ttl)
			ttl = module.ICMP.TTL
		}
		// Only for IPv4 raw. Needed for setting DontFragment flag.
		header := &ipv4.Header{
			Version:  ipv4.Version,
			Len:      ipv4.HeaderLen,
			Protocol: 1,
			TotalLen: ipv4.HeaderLen + len(wb),
			TTL:      ttl,
			Dst:      dstIPAddr.IP,
			Src:      srcIP,
		}

		header.Flags |= ipv4.DontFragment

		err = v4RawConn.WriteTo(header, wb, nil)
	}
	if err != nil {
		if tooBigGauge != nil && errors.Is(err, syscall.EMSGSIZE) {
			tooBigGauge.Set(1)
		}
		logger.Warn("Error writing to socket", "err", err)
		return
	}

	// Reply should be the same except for the message type and ID if
	// unprivileged sockets were used and the kernel used its own.
	wm.Type = replyType
	// Unprivileged cannot set IDs on Linux.
	idUnknown := !privileged && runtime.GOOS == "linux"
	if idUnknown {
		body.ID = 0
	}
	wb, err = wm.Marshal(nil)
	if err != nil {
		logger.Error("Error marshalling packet", "err", err)
		return
	}

	if idUnknown {
		// If the ID is unknown (due to unprivileged sockets) we also cannot know
		// the checksum in userspace.
		wb[2] = 0
		wb[3] = 0
	}

	rb := make([]byte, 65536)
	deadline, _ := ctx.Deadline()
	if icmpConn != nil {
		err = icmpConn.SetReadDeadline(deadline)
	} else {
		err = v4RawConn.SetReadDeadline(deadline)
	}
	if err != nil {
		logger.Error("Error setting socket deadline", "err", err)
		return
	}
	logger.Debug("Waiting for reply packets")
	for {
		var n int
		var peer net.Addr
		var err error
		var hopLimit float64 = -1

		if v6 {
			var cm *ipv6.ControlMessage
			n, cm, peer, err = icmpConn.IPv6PacketConn().ReadFrom(rb)
			// HopLimit == 0 is valid for IPv6, although go initialize it as 0.
			if cm != nil && hopLimitFlagSet {
				hopLimit = float64(cm.HopLimit)
			} else {
				logger.Debug("Cannot get Hop Limit from the received packet. 'probe_icmp_reply_hop_limit' will be missing.")
			}
		} else {
			var cm *ipv4.ControlMessage
			if icmpConn != nil {
				n, cm, peer, err = icmpConn.IPv4PacketConn().ReadFrom(rb)
			} else {
				var h *ipv4.Header
				var p []byte
				h, p, cm, err = v4RawConn.ReadFrom(rb)
				if err == nil {
					copy(rb, p)
					n = len(p)
					peer = &net.IPAddr{IP: h.Src}
				}
			}
			if cm != nil && hopLimitFlagSet {
				// Not really Hop Limit, but it is in practice.
				hopLimit = float64(cm.TTL)
			} else {
				logger.Debug("Cannot get TTL from the received packet. 'probe_icmp_reply_hop_limit' will be missing.")
			}
		}
		if err != nil {
			if nerr, ok := err.(net.Error); ok && nerr.Timeout() {
				attrs := []any{"err", err}
				if icmpErr != nil {
					attrs = append(attrs, "icmp_err", icmpErr)
				}
				logger.Warn("Timeout reading from socket", attrs...)
				return
			}
			// The pending socket error can refer to a different packet.
			// Check the queue even if the read failed with another errno.
			if errorQueue != nil {
				// body.ID is 0 when the kernel chose the ID.
				id := body.ID
				if idUnknown {
					id = unknownID
				}
				if mtu, router, ok := readTooBig(ctx, errorQueue, dstIPAddr.IP, id, body.Seq); ok {
					headerLen := ipv4.HeaderLen
					if v6 {
						headerLen = ipv6.HeaderLen
					}
					tooBigGauge.Set(1)
					if size := headerLen + len(wb); validNextHopMTU(mtu, size) {
						nextHopMTUGauge := prometheus.NewGauge(prometheus.GaugeOpts{
							Name: "probe_icmp_next_hop_mtu_bytes",
							Help: "Next-hop MTU reported by the router that refused the don't fragment probe",
						})
						registry.MustRegister(nextHopMTUGauge)
						nextHopMTUGauge.Set(float64(mtu))
					}
					logger.Warn("Packet too big for the path", "router", router, "mtu", mtu)
					return
				}
			}
			if connected || errorQueue != nil {
				// The kernel reports an ICMP error about a request to the
				// target, such as destination unreachable, as an error on a
				// connected socket or one with an error queue. It matches the
				// error to the socket by address only, so it may be about
				// another probe of the same target: keep waiting for the reply.
				logger.Debug("ICMP error for a request to the target", "err", err)
				icmpErr = err
				continue
			}
			logger.Error("Error reading from socket", "err", err)
			continue
		}
		if peer.String() != dst.String() {
			continue
		}
		if idUnknown {
			// Clear the ID from the packet, as the kernel will have replaced it (and
			// kept track of our packet for us, hence clearing is safe).
			rb[4] = 0
			rb[5] = 0
		}
		if idUnknown || replyType == ipv6.ICMPTypeEchoReply {
			// Clear checksum to make comparison succeed.
			rb[2] = 0
			rb[3] = 0
		}
		if bytes.Equal(rb[:n], wb) {
			durationGaugeVec.WithLabelValues("rtt").Add(time.Since(rttStart).Seconds())
			if hopLimit >= 0 {
				hopLimitGauge.Set(hopLimit)
				registry.MustRegister(hopLimitGauge)
			}
			logger.Debug("Found matching reply packet")
			return true
		}
	}
}

// unknownID is the ID of an echo request whose ID the kernel chose.
const unknownID = -1

// validNextHopMTU reports whether a router could have refused a packet of size bytes for the MTU it reported.
// The value comes from the network, so anything else is not exported.
func validNextHopMTU(mtu, size int) bool {
	return mtu > 0 && mtu < size
}
