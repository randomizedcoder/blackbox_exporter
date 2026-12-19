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

//go:build linux

package prober

import "syscall"

// ignoreCachedPathMTU makes the kernel send our don't fragment packets whatever path MTU it has cached for the target.
// Without it, one "fragmentation needed" reply makes every larger probe fail on send with EMSGSIZE until the cache
// entry expires (10 minutes by default), even after the path accepts the packet again.
func ignoreCachedPathMTU(fd uintptr) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
}

// setIPv6DontFragment stops the kernel fragmenting the socket's packets.
// IPV6_PMTUDISC_PROBE also ignores the cached path MTU, as IP_PMTUDISC_PROBE does for IPv4.
func setIPv6DontFragment(fd uintptr) error {
	return syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MTU_DISCOVER, syscall.IPV6_PMTUDISC_PROBE)
}
