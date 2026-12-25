package client

import (
	"crypto/x509"
	"errors"
	"net"
	"strings"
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

// Certificates and HTTP status lines are the server's text.
func TestDescribeErrIsSafeToPrint(t *testing.T) {
	if got := DescribeErr(errors.New("a\x1b]0;x\x07b\nc é")); got != "a?]0;x?b?c é" {
		t.Errorf("%q", got)
	}
	cert := &x509.Certificate{DNSNames: []string{"\x1b[2Jx.test"}, Raw: []byte{1}}
	if got := DescribeErr(x509.HostnameError{Certificate: cert, Host: "a.test"}); got == "" || strings.ContainsRune(got, '\x1b') {
		t.Errorf("%q", got)
	}
}
