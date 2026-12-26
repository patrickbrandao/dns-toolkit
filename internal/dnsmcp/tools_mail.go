package dnsmcp

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/maildns"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/netinfo"
	"dnstoolkit/internal/pool"
)

// mail runs the checks of the mail of a domain. Policies over HTTPS are only fetched
// when the operator lets this server reach third parties.
func (c *call) mail(cfg maildns.Config) (map[string]any, error) {
	if c.s.enabled(byName["cert_transparency"]) {
		cfg.Fetch = c.web(nil).Policy
	}
	rep, found := maildns.Check(c.ctx, cfg)
	return document(rep, map[string]any{"mail": found})
}

func argIP(desc string) *mcp.Schema { return mcp.Str(desc).Max(50).Match(`^[0-9a-fA-F:.]+$`) }

func mailTools() []*tool {
	return []*tool{
		{
			name: "mail_health", title: "Mail DNS check", group: "mail", target: "domain", ttl: 2 * time.Minute, max: 3 * time.Minute,
			desc: "Checks everything that mail needs from the DNS: MX, SPF with its lookups counted, DKIM keys, DMARC (RFC 9989) with its report addresses, MTA-STS, TLS reports and BIMI. " +
				"DKIM selectors cannot be listed: give those in use (header DKIM-Signature, s=), or the common ones are tried.",
			in: props{
				"domain":    argZone(),
				"selectors": argNames("DKIM selectors", 20),
				"only":      mailParts(),
				"server":    argServer("resolver to ask"),
			},
			required: []string{"domain"},
			run: func(c *call) (map[string]any, error) {
				d, err := c.domain("domain")
				if err != nil {
					return nil, err
				}
				r, _, err := c.lookups(600)
				if err != nil {
					return nil, err
				}
				return c.mail(maildns.Config{Domain: d, Selectors: c.strs("selectors"), Resolver: r, Only: c.strs("only")})
			},
		},
		{
			name: "mail_spf_test", title: "SPF of a sender", group: "mail", target: "sender", ttl: time.Minute,
			desc: "Evaluates SPF (RFC 7208) as a receiver does: may this address send mail for this domain? Shows each mechanism on the way. For mail that is rejected or goes to spam.",
			in: props{
				"ip": argIP("address of the server that sends"), "sender": mcp.Str("envelope sender, or only its domain").Max(320).Match(`^[^\s\-][^\s]*$`),
				"helo": argName("name that the server gives in EHLO"), "server": argServer("resolver to ask"),
			},
			required: []string{"ip", "sender"},
			run: func(c *call) (map[string]any, error) {
				ip, err := netip.ParseAddr(c.str("ip"))
				if err != nil {
					return nil, errors.New("ip is not an address")
				}
				sender := c.str("sender")
				if !strings.Contains(sender, "@") {
					sender = "postmaster@" + sender
				}
				r, _, err := c.lookups(200)
				if err != nil {
					return nil, err
				}
				res := maildns.Evaluate(r, ip, sender, c.str("helo"))
				d, err := plain(res)
				if err != nil {
					return nil, err
				}
				m := d.(map[string]any)
				m["problem"] = res.Result != "pass"
				m["summary"] = fmt.Sprintf("SPF %s: %s", res.Result, res.Reason)
				return m, nil
			},
		},
		{
			name: "mail_blocklist", title: "Blocklists", group: "mail", target: "what", ttl: 5 * time.Minute,
			desc: "Asks the public blocklists (Spamhaus, SpamCop, Barracuda, SURBL and others) about an address or a domain, and tests each list first, because they refuse questions that come through public resolvers.",
			in:   props{"what": mcp.Str("IP address of a mail server, or a domain").Max(255).Match(nameLike), "server": argServer("resolver to ask; the lists want one that is not public")}, required: []string{"what"},
			run: func(c *call) (map[string]any, error) {
				r, _, err := c.lookups(100)
				if err != nil {
					return nil, err
				}
				rep, list := diagnose.Blocked(r, c.str("what"))
				return document(rep, map[string]any{"lists": list})
			},
		},
		{
			name: "mail_servers", title: "Mail servers of a domain", group: "mail", target: "domain", ttl: 2 * time.Minute, max: 2 * time.Minute,
			desc: "Connects to each MX of a domain on port 25: greeting, extensions, STARTTLS and certificate, and whether address and name agree in both directions. Many networks block port 25; the result says so.",
			in:   props{"domain": argZone(), "server": argServer("resolver to ask")}, required: []string{"domain"},
			run: mailServers,
		},
	}
}

func mailParts() *mcp.Schema {
	s := mcp.Strs("parts to check; default all", 6)
	s.Items = mcp.Enum("", "MX", "SPF", "DKIM", "DMARC", "Transport", "Brand")
	return s
}

func mailServers(c *call) (map[string]any, error) {
	d, err := c.domain("domain")
	if err != nil {
		return nil, err
	}
	r, _, err := c.lookups(300)
	if err != nil {
		return nil, err
	}
	_, found := maildns.Check(c.ctx, maildns.Config{Domain: d, Resolver: r, Only: []string{"MX"}})
	if len(found.MX) == 0 {
		return map[string]any{"problem": true, "summary": d + " has no mail server", "servers": []any{}}, nil
	}
	type server struct {
		Host    string   `json:"host"`
		Reverse []string `json:"reverse,omitempty"`
		Agrees  bool     `json:"reverse_agrees"`
		netinfo.TLSResult
	}
	list := []server{}
	for _, x := range found.MX {
		addrs, err := c.addresses(r, x.Host)
		if err != nil {
			list = append(list, server{Host: x.Host, TLSResult: netinfo.TLSResult{Error: err.Error()}})
			continue
		}
		for i, a := range addrs {
			if i < 2 && len(list) < 12 {
				list = append(list, server{Host: x.Host, TLSResult: netinfo.TLSResult{Address: a.String()}})
			}
		}
	}
	pool.Run(len(list), 6, func(i int) {
		s := &list[i]
		a, err := netip.ParseAddr(s.Address)
		if err != nil {
			return
		}
		s.Reverse, s.Agrees = reverse(r, a)
		s.TLSResult = netinfo.TLS(c.ctx, strings.TrimSuffix(s.Host, "."), netip.AddrPortFrom(a, 25), true)
	})
	silent, bad := 0, []string{}
	for _, s := range list {
		switch {
		case s.Banner == "":
			silent++
			bad = append(bad, s.Host+": "+s.Error)
		case s.Error != "":
			bad = append(bad, s.Host+": "+s.Error)
		case !s.Agrees:
			bad = append(bad, fmt.Sprintf("%s: the reverse name of %s does not lead back to it", s.Host, s.Address))
		}
	}
	out, err := plain(list)
	if err != nil {
		return nil, err
	}
	res := map[string]any{"domain": d, "servers": out, "problem": len(bad) > 0}
	switch {
	case silent == len(list):
		res["problem"] = false
		res["summary"] = "no server could be reached on port 25; most probably this network blocks it, so this says nothing about them"
	case len(bad) > 0:
		res["summary"] = strings.Join(bad, "; ")
	default:
		res["summary"] = fmt.Sprintf("the %d servers answer, with STARTTLS and matching names", len(list))
	}
	return res, nil
}

// reverse returns the names of an address, and whether one of them leads back to it.
func reverse(r *lookup.Resolver, a netip.Addr) (names []string, agrees bool) {
	names = r.Reverse(a)
	for _, n := range names {
		back, _, _ := r.Addresses(n)
		for _, b := range back {
			agrees = agrees || b.Unmap() == a.Unmap()
		}
	}
	return names, agrees
}
