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

//go:build unix && !linux

package prober

import (
	"errors"

	"golang.org/x/sys/unix"
)

// ignoreCachedPathMTU does nothing here: the option is specific to Linux.
func ignoreCachedPathMTU(uintptr) error {
	return nil
}

// setIPv6DontFragment stops the kernel fragmenting the socket's packets.
func setIPv6DontFragment(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
}

// Don't fragment on an unprivileged ICMP socket is specific to Linux. Other systems use the raw socket.

func setUnprivilegedIPv4DontFragment(uintptr) error {
	return errors.ErrUnsupported
}

func setUnprivilegedIPv6DontFragment(uintptr) error {
	return errors.ErrUnsupported
}

func readTooBigError(uintptr) (mtu int, router string) {
	return 0, ""
}
