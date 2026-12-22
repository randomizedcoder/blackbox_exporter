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

// Command pathmtu reads the cached path MTU in the exporter container.
// BusyBox ip route get omits it. Connecting a UDP socket sends no packets.
package main

import (
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
)

func main() {
	ip := net.ParseIP(os.Args[1])
	level, option := syscall.IPPROTO_IP, syscall.IP_MTU
	if ip.To4() == nil {
		level, option = syscall.IPPROTO_IPV6, syscall.IPV6_MTU
	}
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: 9})
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		log.Fatal(err)
	}
	var mtu int
	if e := raw.Control(func(fd uintptr) {
		mtu, err = syscall.GetsockoptInt(int(fd), level, option)
	}); e != nil {
		log.Fatal(e)
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(mtu)
}
