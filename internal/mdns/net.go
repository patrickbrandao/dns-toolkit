// Package mdns asks the local network with multicast DNS (RFC 6762) and
// discovers its services (RFC 6763).
package mdns

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Packet is a message that arrived.
type Packet struct {
	From netip.Addr
	Data []byte
}

// Network sends queries and returns what arrives within wait.
type Network interface {
	Ask(queries [][]byte, wait time.Duration) ([]Packet, error)
	Close()
}

type socket struct {
	conn *net.UDPConn
	to   *net.UDPAddr
	name string
}

type sockets []socket

// Port is the port of multicast DNS.
const Port = 5353

// Open prepares one socket for each interface and address family. The queries
// leave from other ports than 5353, so every responder answers directly to us
// (RFC 6762 section 6.7) and nothing has to be shared with the system's own
// responder. An empty name means every interface.
func Open(name string, v4, v6 bool) (Network, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out sockets
	var last error
	for _, i := range ifaces {
		if name != "" && i.Name != name || i.Flags&net.FlagUp == 0 || i.Flags&net.FlagMulticast == 0 || name == "" && i.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			last = err
			continue
		}
		have := map[bool]bool{}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil {
				continue
			}
			ip := p.Addr().Unmap()
			is4 := ip.Is4()
			if have[is4] || is4 && !v4 || !is4 && (!v6 || !ip.IsLinkLocalUnicast()) {
				continue
			}
			s := socket{name: i.Name}
			if is4 {
				s.to = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: Port}
				s.conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice()})
				if err == nil {
					err = multicastFrom(s.conn, ip.As4())
				}
			} else {
				s.to = &net.UDPAddr{IP: net.ParseIP("ff02::fb"), Port: Port, Zone: i.Name}
				s.conn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: ip.AsSlice(), Zone: i.Name})
			}
			if err != nil {
				last = err
				if s.conn != nil {
					s.conn.Close()
				}
				continue
			}
			have[is4] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		if last != nil {
			return nil, fmt.Errorf("no interface to use: %w", last)
		}
		if name != "" {
			return nil, fmt.Errorf("%s is not an interface in use with multicast", name)
		}
		return nil, errors.New("no interface with multicast")
	}
	return out, nil
}

// Unicast asks a single address, for labs and for tests.
func Unicast(addr netip.AddrPort) (Network, error) {
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return sockets{{conn: conn, to: net.UDPAddrFromAddrPort(addr)}}, nil
}

func (s sockets) Close() {
	for _, x := range s {
		x.conn.Close()
	}
}

func (s sockets) Ask(queries [][]byte, wait time.Duration) ([]Packet, error) {
	var mu sync.Mutex
	var out []Packet
	var errs []string
	blocked := false
	var wg sync.WaitGroup
	for _, x := range s {
		wg.Add(1)
		go func(x socket) {
			defer wg.Done()
			got, err := x.ask(queries, wait)
			mu.Lock()
			defer mu.Unlock()
			out = append(out, got...)
			if err != nil {
				blocked = blocked || errors.Is(err, syscall.EHOSTUNREACH) && runtime.GOOS == "darwin"
				errs = append(errs, strings.TrimPrefix(x.name+": ", ": ")+err.Error())
			}
		}(x)
	}
	wg.Wait()
	if len(errs) == len(s) {
		if blocked {
			errs = append(errs, "macOS answers like this when the terminal is not allowed in System Settings, Privacy & Security, Local Network")
		}
		return nil, errors.New(strings.Join(errs, "; "))
	}
	return out, nil
}

// maxPackets bounds what one question may bring.
const maxPackets = 4096

func (x socket) send(queries [][]byte) error {
	for _, q := range queries {
		if _, err := x.conn.WriteTo(q, x.to); err != nil {
			return err
		}
	}
	return nil
}

func (x socket) ask(queries [][]byte, wait time.Duration) ([]Packet, error) {
	if err := x.send(queries); err != nil {
		return nil, err
	}
	end := time.Now().Add(wait)
	// A second copy halfway, since multicast is lost often on wireless networks.
	again := time.Now().Add(wait / 2)
	var out []Packet
	buf := make([]byte, 65535)
	for len(out) < maxPackets {
		next := end
		if !again.IsZero() {
			next = again
		}
		_ = x.conn.SetReadDeadline(next)
		n, from, err := x.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() {
				if time.Now().Before(end) && !errors.Is(err, net.ErrClosed) {
					time.Sleep(10 * time.Millisecond) // as when nobody listens on a unicast port
					continue
				}
				return out, nil
			}
			if again.IsZero() {
				return out, nil
			}
			again = time.Time{}
			_ = x.send(queries)
			continue
		}
		// Answers come from the port that was asked, and others must be ignored
		// (RFC 6762 section 6).
		if int(from.Port()) != x.to.Port {
			continue
		}
		out = append(out, Packet{from.Addr().Unmap(), append([]byte(nil), buf[:n]...)})
	}
	return out, nil
}
