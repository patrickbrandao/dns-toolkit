package capture

import (
	"context"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Live reads the traffic of an interface until ctx ends; an empty name means
// all of them. It needs root or CAP_NET_RAW.
func Live(ctx context.Context, name string, ports []uint16, f func(Event)) (Counters, error) {
	d := newDecoder(ports, f)
	const all = 0x0300 // ETH_P_ALL in network order
	// SOCK_DGRAM leaves out the link layer, whatever it is.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, all)
	if err != nil {
		return d.Counters, fmt.Errorf("opening the capture (it needs root or CAP_NET_RAW): %w", err)
	}
	defer syscall.Close(fd)
	if name != "" {
		iface, err := net.InterfaceByName(name)
		if err != nil {
			return d.Counters, err
		}
		if err := syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: all, Ifindex: iface.Index}); err != nil {
			return d.Counters, err
		}
	}
	loopback := map[int]bool{}
	ifaces, _ := net.Interfaces()
	for _, i := range ifaces {
		loopback[i.Index] = i.Flags&net.FlagLoopback != 0
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	// Wake up often enough to notice the end.
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return d.Counters, err
	}
	buf := make([]byte, 1<<16)
	for ctx.Err() == nil {
		n, from, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EINTR {
				continue
			}
			return d.Counters, err
		}
		// On the loopback every packet is seen leaving and arriving.
		if ll, ok := from.(*syscall.SockaddrLinklayer); ok && ll.Pkttype == syscall.PACKET_OUTGOING && loopback[ll.Ifindex] {
			continue
		}
		d.packet(time.Now(), linkRaw, buf[:n], false)
	}
	return d.finish(), nil
}
