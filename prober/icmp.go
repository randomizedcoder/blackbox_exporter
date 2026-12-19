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
	"encoding/binary"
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
		icmpConn        *icmp.PacketConn
		v4RawConn       *ipv4.RawConn
		hopLimitFlagSet = true
		// tooBigGauge is nil unless the probe sets don't fragment.
		tooBigGauge prometheus.Gauge
		// errQueue is the socket of a don't fragment probe on an unprivileged socket.
		// Such a socket gets the router's "packet too big" reply on its error queue, not as a packet.
		errQueue net.PacketConn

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

	if dstIPAddr.IP.To4() == nil {
		requestType = ipv6.ICMPTypeEchoRequest
		replyType = ipv6.ICMPTypeEchoReply

		if srcIP == nil {
			srcIP = net.ParseIP("::")
		}

		if tryUnprivileged {
			// "udp" here means unprivileged -- not the protocol "udp".
			icmpConn, err = icmp.ListenPacket("udp6", srcIP.String())
			if err == nil && module.ICMP.DontFragment {
				// Only Linux supports don't fragment on this socket. Elsewhere this fails and the raw socket is used.
				if err = controlFD(icmpConn.IPv6PacketConn().PacketConn, setUnprivilegedIPv6DontFragment); err != nil {
					icmpConn.Close()
				}
			}
			if err != nil {
				logger.Debug("Unable to do unprivileged listen on socket, will attempt privileged", "err", err)
			} else {
				privileged = false
			}
		}

		if privileged {
			icmpConn, err = icmp.ListenPacket("ip6:ipv6-icmp", srcIP.String())
			if err != nil {
				logger.Error("Error listening to socket", "err", err)
				return
			}
		}
		defer icmpConn.Close()

		if module.ICMP.DontFragment {
			if privileged {
				if err := controlFD(icmpConn.IPv6PacketConn().PacketConn, setIPv6DontFragment); err != nil {
					logger.Error("Error setting don't fragment on socket", "err", err)
					return
				}
			} else {
				errQueue = icmpConn.IPv6PacketConn().PacketConn
			}
			tooBigGauge = newTooBigGauge(registry)
		}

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

		if module.ICMP.DontFragment && tryUnprivileged {
			// Only Linux supports don't fragment on this socket. Elsewhere this fails and the raw socket is used.
			icmpConn, err = icmp.ListenPacket("udp4", srcIP.String())
			if err == nil {
				if err = controlFD(icmpConn.IPv4PacketConn().PacketConn, setUnprivilegedIPv4DontFragment); err != nil {
					icmpConn.Close()
					icmpConn = nil
				}
			}
			if err != nil {
				logger.Debug("Unable to do unprivileged listen on socket with don't fragment, will attempt privileged", "err", err)
			} else {
				privileged = false
				defer icmpConn.Close()
				errQueue = icmpConn.IPv4PacketConn().PacketConn
				tooBigGauge = newTooBigGauge(registry)

				if err := icmpConn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true); err != nil {
					logger.Debug("Failed to set Control Message for retrieving TTL", "err", err)
					hopLimitFlagSet = false
				}
			}
		}

		if module.ICMP.DontFragment && privileged {
			// The raw socket lets the prober write the IP header, to set the don't fragment flag.
			lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
				var serr error
				if err := c.Control(func(fd uintptr) { serr = ignoreCachedPathMTU(fd) }); err != nil {
					return err
				}
				return serr
			}}
			netConn, err := lc.ListenPacket(ctx, "ip4:icmp", srcIP.String())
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

			tooBigGauge = newTooBigGauge(registry)

			if err := v4RawConn.SetControlMessage(ipv4.FlagTTL, true); err != nil {
				logger.Debug("Failed to set Control Message for retrieving TTL", "err", err)
				hopLimitFlagSet = false
			}
		} else if !module.ICMP.DontFragment {
			if tryUnprivileged {
				icmpConn, err = icmp.ListenPacket("udp4", srcIP.String())
				if err != nil {
					logger.Debug("Unable to do unprivileged listen on socket, will attempt privileged", "err", err)
				} else {
					privileged = false
				}
			}

			if privileged {
				icmpConn, err = icmp.ListenPacket("ip4:icmp", srcIP.String())
				if err != nil {
					logger.Error("Error listening to socket", "err", err)
					return
				}
			}
			defer icmpConn.Close()

			if err := icmpConn.IPv4PacketConn().SetControlMessage(ipv4.FlagTTL, true); err != nil {
				logger.Debug("Failed to set Control Message for retrieving TTL", "err", err)
				hopLimitFlagSet = false
			}
		}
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
	sentID, sentSeq := body.ID, body.Seq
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
	// The size on the wire, as the probe has no IP options or extension headers.
	packetSize := ipv4.HeaderLen + len(wb)
	if dstIPAddr.IP.To4() == nil {
		packetSize = ipv6.HeaderLen + len(wb)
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
			logger.Warn("Packet exceeds the local interface MTU", "size", packetSize, "err", err)
			return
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
	reportTooBig := func(mtu int, router string) {
		tooBigGauge.Set(1)
		if validNextHopMTU(mtu, packetSize) {
			nextHopMTUGauge := prometheus.NewGauge(prometheus.GaugeOpts{
				Name: "probe_icmp_next_hop_mtu_bytes",
				Help: "Next-hop MTU reported by the router that refused the don't fragment probe",
			})
			registry.MustRegister(nextHopMTUGauge)
			nextHopMTUGauge.Set(float64(mtu))
		}
		logger.Warn("Packet too big for the path", "router", router, "mtu", mtu, "size", packetSize)
	}

	logger.Debug("Waiting for reply packets")
	for {
		var n int
		var peer net.Addr
		var err error
		var hopLimit float64 = -1

		if dstIPAddr.IP.To4() == nil {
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
				logger.Warn("Timeout reading from socket", "err", err)
				return
			}
			if errQueue != nil && errors.Is(err, syscall.EMSGSIZE) {
				var mtu int
				var router string
				_ = controlFD(errQueue, func(fd uintptr) error {
					mtu, router = readTooBigError(fd)
					return nil
				})
				reportTooBig(mtu, router)
				return false
			}
			logger.Error("Error reading from socket", "err", err)
			continue
		}
		if tooBigGauge != nil {
			// The error comes from a router on the path, so check for it before the peer filter drops it.
			parse := parseFragNeeded
			if dstIPAddr.IP.To4() == nil {
				parse = parsePacketTooBig
			}
			if mtu, ok := parse(rb[:n], dstIPAddr.IP, sentID, sentSeq); ok {
				reportTooBig(mtu, peer.String())
				return false
			}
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

// parseFragNeeded reports whether msg is an ICMP "fragmentation needed" error (type 3 code 4)
// about the echo request sent to dst with the given id and seq.
// mtu is the next-hop MTU the router reported. It is 0 when the router did not say, as before RFC 1191.
func parseFragNeeded(msg []byte, dst net.IP, id, seq int) (mtu int, ok bool) {
	// The ICMP header is 8 bytes. The start of the refused packet follows.
	if len(msg) < 8 || msg[0] != byte(ipv4.ICMPTypeDestinationUnreachable) || msg[1] != 4 {
		return 0, false
	}
	inner := msg[8:]
	if len(inner) < ipv4.HeaderLen || inner[0]>>4 != 4 {
		return 0, false
	}
	ihl := int(inner[0]&0x0f) * 4
	// Byte 9 is the protocol and bytes 16 to 20 the destination.
	if ihl < ipv4.HeaderLen || len(inner) < ihl || inner[9] != 1 || !net.IP(inner[16:20]).Equal(dst) {
		return 0, false
	}
	if !isEchoRequest(inner[ihl:], byte(ipv4.ICMPTypeEcho), id, seq) {
		return 0, false
	}
	return int(binary.BigEndian.Uint16(msg[6:8])), true
}

// parsePacketTooBig is parseFragNeeded for ICMPv6, where the error is "packet too big" (type 2).
func parsePacketTooBig(msg []byte, dst net.IP, id, seq int) (mtu int, ok bool) {
	if len(msg) < 8 || msg[0] != byte(ipv6.ICMPTypePacketTooBig) {
		return 0, false
	}
	inner := msg[8:]
	// Byte 6 is the next header and bytes 24 to 40 the destination.
	if len(inner) < ipv6.HeaderLen || inner[0]>>4 != 6 || inner[6] != 58 || !net.IP(inner[24:40]).Equal(dst) {
		return 0, false
	}
	if !isEchoRequest(inner[ipv6.HeaderLen:], byte(ipv6.ICMPTypeEchoRequest), id, seq) {
		return 0, false
	}
	// The field is 32 bits. validNextHopMTU drops a value that is larger than the packet, or negative on a 32-bit platform.
	return int(binary.BigEndian.Uint32(msg[4:8])), true
}

// isEchoRequest reports whether b starts with the header of the echo request with the given type, id and seq.
// A router quotes at least these 8 bytes of the packet it refused.
func isEchoRequest(b []byte, typ byte, id, seq int) bool {
	return len(b) >= 8 && b[0] == typ &&
		int(binary.BigEndian.Uint16(b[4:6])) == id &&
		int(binary.BigEndian.Uint16(b[6:8])) == seq
}

// validNextHopMTU reports whether a router could have refused a packet of size bytes for the MTU it reported.
// The value comes from the network, so anything else is not exported.
func validNextHopMTU(mtu, size int) bool {
	return mtu > 0 && mtu < size
}

func newTooBigGauge(registry *prometheus.Registry) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "probe_icmp_packet_too_big",
		Help: "Whether the don't fragment probe was too big for the path (1) or not (0)",
	})
	registry.MustRegister(g)
	return g
}

// controlFD runs f on the file descriptor of c.
func controlFD(c any, f func(fd uintptr) error) error {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.ErrUnsupported
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = f(fd) }); err != nil {
		return err
	}
	return ferr
}
