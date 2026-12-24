package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
)

// counter is a DNS server that counts the queries that really arrive and
// leaves every drop-th one without an answer, or only the one numbered lose.
type counter struct {
	lose     int64
	port     int
	received int64
	conn     net.PacketConn
}

func startCounter(drop, lose int64) (*counter, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	_ = conn.(*net.UDPConn).SetReadBuffer(4 << 20)
	c := &counter{lose: lose, conn: conn, port: conn.LocalAddr().(*net.UDPAddr).Port}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if i := atomic.AddInt64(&c.received, 1); n < 12 || drop > 0 && i%drop == 0 || i == c.lose {
				continue
			}
			binary.BigEndian.PutUint16(buf[2:], binary.BigEndian.Uint16(buf[2:])|0x8080) // QR and RA
			_, _ = conn.WriteTo(buf[:n], from)
		}
	}()
	return c, nil
}

// inbox keeps what a syslog or webhook receiver got.
type inbox struct {
	mu   sync.Mutex
	msgs []string
}

func (b *inbox) add(s string) { b.mu.Lock(); b.msgs = append(b.msgs, s); b.mu.Unlock() }
func (b *inbox) all() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.msgs...)
}

func startSyslog(b *inbox) (net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			b.add(string(buf[:n]))
		}
	}()
	return conn, nil
}

// startWebhook refuses the first request, to see it repeated, and any without
// the token.
func startWebhook(b *inbox, refused *int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Header.Get("Authorization") != "Bearer homologation":
			w.WriteHeader(http.StatusUnauthorized)
		case atomic.AddInt64(refused, 1) == 1:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			b.add(string(body))
		}
	}))
}
