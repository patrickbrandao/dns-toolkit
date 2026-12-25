package bench

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"dnstoolkit/internal/answer"
)

// Pin resolves the server's name once, so that every query goes to the
// address that was checked. It returns an address outside private networks if
// the name has any.
func Pin(ctx context.Context, srv *answer.Server, timeout time.Duration) (outside netip.Addr, err error) {
	host := srv.Client.Server
	if srv.Transport == "doh" {
		u, err := url.Parse(srv.Client.DoHURL)
		if err != nil || u.Hostname() == "" {
			return outside, fmt.Errorf("invalid DoH URL %q", srv.Client.DoHURL)
		}
		host = u.Hostname()
	}
	addrs := []netip.Addr{}
	if addr, perr := netip.ParseAddr(host); perr == nil {
		addrs = append(addrs, addr)
	} else {
		ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
		defer cancel()
		if addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
			return outside, fmt.Errorf("cannot resolve %s: %w", host, err)
		}
	}
	if len(addrs) == 0 {
		return outside, fmt.Errorf("%s has no address", host)
	}
	for _, a := range addrs {
		if !IsLocal(a) {
			outside = a.Unmap()
		}
	}
	if addr := addrs[0].Unmap().String(); srv.Transport == "doh" { // HTTP needs the name in the URL
		srv.Client.DoHAddr = addr
	} else {
		srv.Client.TLSServerName = host
		srv.Client.Server = addr
	}
	return outside, nil
}
