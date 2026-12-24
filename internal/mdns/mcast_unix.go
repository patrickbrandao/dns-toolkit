//go:build unix

package mdns

import (
	"net"
	"syscall"
)

// multicastFrom makes multicast leave by the interface that has addr.
func multicastFrom(c *net.UDPConn, addr [4]byte) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, addr)
	}); err != nil {
		return err
	}
	return serr
}
