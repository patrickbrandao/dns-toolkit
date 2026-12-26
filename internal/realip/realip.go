// Package realip finds the address of a client behind reverse proxies. The fields that
// a proxy adds only count when the connection comes from a proxy that is trusted,
// because anyone can send them.
package realip

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// Where the address of a client came from.
const (
	TCP       = "tcp"
	Forwarded = "x-forwarded-for"
	RealIP    = "x-real-ip"
)

// private is trusted when the operator does not say which proxies there are.
var private = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
	"192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
	"2001:db8::/32", "4000::/2", "8000::/1",
}

// Proxies are the proxies that are trusted.
type Proxies struct {
	Mode string // default or env
	List []netip.Prefix
}

// Load reads the value of TRUSTED_PROXIES: networks and addresses with commas between
// them. When there is one, nothing else is trusted.
func Load(env string) (Proxies, error) {
	p, items := Proxies{Mode: "env"}, strings.Split(env, ",")
	if strings.TrimSpace(env) == "" {
		p.Mode, items = "default", private
	}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if a, err := netip.ParseAddr(item); err == nil && a.Zone() == "" {
			a = a.Unmap()
			p.List = append(p.List, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		n, err := netip.ParsePrefix(item)
		if err != nil {
			return p, fmt.Errorf("TRUSTED_PROXIES: %q is not an address nor a network", item)
		}
		p.List = append(p.List, n.Masked())
	}
	return p, nil
}

func (p Proxies) trusts(a netip.Addr) bool {
	for _, n := range p.List {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// Client is who made a request.
type Client struct {
	IP     string
	Source string
	Peer   string // the other side of the connection, which nobody can forge
	// Silent says that a trusted proxy did not tell the address of the client.
	Silent bool
}

func parse(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	a, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return a, false
		}
		a = ap.Addr()
	}
	return a.WithZone("").Unmap(), true
}

// Resolve finds the client of a request.
func (p Proxies) Resolve(r *http.Request) Client {
	peer, ok := parse(r.RemoteAddr)
	if !ok {
		return Client{IP: r.RemoteAddr, Source: TCP, Peer: r.RemoteAddr}
	}
	c := Client{IP: peer.String(), Source: TCP, Peer: peer.String()}
	if !p.trusts(peer) {
		return c
	}
	if a, ok := p.forwarded(strings.Join(r.Header.Values("X-Forwarded-For"), ",")); ok {
		c.IP, c.Source = a.String(), Forwarded
	} else if a, ok := parse(r.Header.Get("X-Real-IP")); ok {
		c.IP, c.Source = a.String(), RealIP
	} else {
		c.Silent = true
	}
	return c
}

// forwarded reads the list from the right, where the last proxy wrote, to the first
// address that is not of a proxy. What is to the left of it was sent by the client.
func (p Proxies) forwarded(list string) (netip.Addr, bool) {
	if strings.TrimSpace(list) == "" {
		return netip.Addr{}, false
	}
	const maxText, maxHops = 2048, 30
	if len(list) > maxText {
		list = list[len(list)-maxText:]
		if _, rest, ok := strings.Cut(list, ","); ok { // the first one was cut in half
			list = rest
		}
	}
	hops := strings.Split(list, ",")
	if len(hops) > maxHops {
		hops = hops[len(hops)-maxHops:]
	}
	var a netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		var ok bool
		if a, ok = parse(hops[i]); !ok {
			return a, false
		}
		if !p.trusts(a) {
			break
		}
	}
	return a, true
}
