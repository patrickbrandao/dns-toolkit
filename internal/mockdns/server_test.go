package mockdns

import (
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// Clients that keep a connection open do not hold Stop.
func TestStopClosesConnections(t *testing.T) {
	srv, err := Start(Options{TCP: true, DoT: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{srv.TCPAddr, srv.DoTAddr} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	c, err := tls.Dial("tcp", srv.DoTAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	srv.Stop()
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("stopped after %s", took)
	}
}
