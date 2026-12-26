package capture

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// flood sends n packets to a port of the loopback where nobody has to answer.
func flood(t *testing.T, n int) {
	t.Helper()
	sink, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	conn, err := net.Dial("udp", sink.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < n; i++ {
		_, _ = conn.Write(make([]byte, 1000))
	}
}

func TestDrops(t *testing.T) {
	const all = 0x0300
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, all)
	if errors.Is(err, syscall.EPERM) {
		t.Skip("it needs root or CAP_NET_RAW")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096); err != nil {
		t.Fatal(err)
	}
	const sent = 500 // each one is seen leaving and arriving
	drops(fd)
	flood(t, sent)
	if n := drops(fd); n < sent || n > 2*sent+100 {
		t.Errorf("%d packets dropped of %d", n, 2*sent)
	}
	if n := drops(fd); n > 100 {
		t.Errorf("%d packets dropped after the count was read", n)
	}
}

func TestLiveWithoutDrops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	time.AfterFunc(200*time.Millisecond, func() {
		if conn, err := net.Dial("udp", "127.0.0.1:9"); err == nil {
			_, _ = conn.Write([]byte("x"))
			conn.Close()
		}
	})
	c, err := Live(ctx, "lo", []uint16{53}, func(Event) {})
	if errors.Is(err, syscall.EPERM) {
		t.Skip("it needs root or CAP_NET_RAW")
	}
	if err != nil || c.Packets == 0 || c.Dropped != 0 {
		t.Errorf("%+v, %v", c, err)
	}
}
