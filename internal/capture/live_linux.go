package capture

import (
	"context"
	"encoding/binary"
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
	// The kernel cuts SO_RCVBUF to net.core.rmem_max without saying so. Going over it
	// takes CAP_NET_ADMIN.
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUFFORCE, 8<<20) != nil {
		_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<20)
	}
	// Wake up often enough to notice the end.
	tv := syscall.NsecToTimeval(int64(200 * time.Millisecond))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		return d.Counters, err
	}
	drops(fd) // what came before the options above does not count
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
	d.Dropped = drops(fd)
	return d.finish(), nil
}

// drops returns how many packets the kernel discarded since the last call because
// they were not read in time, or 0 when it does not say. It fills a struct
// tpacket_stats, which is two numbers of 32 bits, tp_packets and tp_drops: the size of
// an IPMreq, used here only as a buffer.
func drops(fd int) int {
	s, err := syscall.GetsockoptIPMreq(fd, syscall.SOL_PACKET, syscall.PACKET_STATISTICS)
	if err != nil {
		return 0
	}
	return int(binary.NativeEndian.Uint32(s.Interface[:]))
}
