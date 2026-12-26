package client

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestRefuse(t *testing.T) {
	Refuse = func(a netip.Addr) error {
		if a == netip.MustParseAddr("127.0.0.1") {
			return errors.New("closed")
		}
		return nil
	}
	defer func() { Refuse = nil }()
	for _, tr := range []string{"udp", "tcp", "dot", "doh"} {
		for _, host := range []string{"127.0.0.1", "::ffff:127.0.0.1"} {
			url := "https://" + host + ":9/dns-query"
			if strings.Contains(host, ":") {
				url = "https://[" + host + "]:9/dns-query"
			}
			c := &Client{Server: host, Port: 9, TLSPort: 9, DoHURL: url, Timeout: time.Second}
			if _, _, err := c.Exchange(tr, QuerySpec{Name: "x.test", Type: 1}); err == nil || !strings.Contains(err.Error(), "closed") {
				t.Errorf("%s to %s: %v", tr, host, err)
			}
		}
	}
}
