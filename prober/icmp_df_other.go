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

//go:build !unix

package prober

import (
	"errors"
	"syscall"
)

func setIPv6DontFragment(uintptr) error {
	return errors.New("don't fragment is not supported for IPv6 on this platform")
}

// setIPv4DontFragment is a no-op here: DF is set in the IPv4 header we write.
func setIPv4DontFragment(uintptr) error {
	return nil
}

// Unprivileged don't fragment is only implemented for Linux; other platforms
// use the raw socket.
func enableUnprivilegedDontFragment(syscall.Conn, bool) error {
	return errors.ErrUnsupported
}

func readTooBigError(syscall.Conn) (mtu int, router string) {
	return 0, ""
}
