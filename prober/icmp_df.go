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

// Keep the build tags in sync with dontFragmentSupported in config/config.go.
//
//go:build darwin || freebsd || linux

package prober

import (
	"errors"
	"net"
	"syscall"
)

// setDontFragment makes the socket set the don't fragment bit on the IPv4 packets it sends.
// IPv6 has no such bit: there the socket stops fragmenting the packets itself.
func setDontFragment(c net.PacketConn, v6 bool) error {
	return withFD(c, func(fd int) error {
		if v6 {
			return syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, dontFragmentOptionV6, dontFragmentValueV6)
		}
		return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, dontFragmentOption, dontFragmentValue)
	})
}

// withFD runs f on the file descriptor of c.
func withFD(c net.PacketConn, f func(fd int) error) error {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return errors.ErrUnsupported
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = f(int(fd)) }); err != nil {
		return err
	}
	return ferr
}
