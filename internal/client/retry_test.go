package client

import (
	"net"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
)

// lossyServer echoes queries as responses, except the first ones.
func lossyServer(t *testing.T, lose int) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for i := 0; ; i++ {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if i >= lose {
				buf[2] |= 0x80 // QR
				_, _ = conn.WriteTo(buf[:n], from)
			}
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

func TestUDPRetries(t *testing.T) {
	for _, tc := range []struct {
		lose, retries, resent int
		ok                    bool
	}{{0, 1, 0, true}, {1, 0, 0, false}, {1, 1, 1, true}, {2, 1, 1, false}} {
		c := &Client{Server: "127.0.0.1", Port: lossyServer(t, tc.lose), Timeout: 200 * time.Millisecond, UDPRetries: tc.retries}
		_, _, lat, err := c.ExchangeUDP(QuerySpec{Name: "a.test", Type: dnsmsg.TypeA})
		if (err == nil) != tc.ok || c.Resent != tc.resent {
			t.Errorf("%+v: resent %d, %v", tc, c.Resent, err)
		}
		if tc.ok && lat >= 200*time.Millisecond {
			t.Errorf("%+v: the latency %s includes the lost query", tc, lat)
		}
	}
}
