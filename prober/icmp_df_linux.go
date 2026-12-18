// Copyright 2026 The Prometheus Authors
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

//go:build linux

package prober

import "golang.org/x/sys/unix"

// setIPv6DontFragment stops the kernel fragmenting outgoing IPv6 packets.
// IPV6_PMTUDISC_PROBE also ignores the cached path MTU, so every probe goes
// out on the wire and a router answers with a fresh "packet too big",
// instead of the send failing locally once the kernel has learned the PMTU.
func setIPv6DontFragment(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
}

// setIPv4DontFragment makes the kernel ignore the cached path MTU for our
// raw IP_HDRINCL sends (we set DF in the header ourselves). Without it, once
// a router has reported "fragmentation needed", later probes fail locally
// with EMSGSIZE until the PMTU cache expires, and the MTU is no longer seen.
func setIPv4DontFragment(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
}
