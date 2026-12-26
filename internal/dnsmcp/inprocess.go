package dnsmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/lookup"
	"dnstoolkit/internal/netinfo"
	"dnstoolkit/internal/report"
)

// What the tools that are not one of the programs share.

// byName has every tool, for those that use others.
var byName map[string]*tool

func init() {
	byName, groupOf = map[string]*tool{}, map[string]string{}
	for _, t := range catalog() {
		byName[t.name], groupOf[t.name] = t, t.group
	}
}

// sub runs another tool as a part of this one.
func (c *call) sub(name string, args map[string]any) (map[string]any, error) {
	t := byName[name]
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	if args, err = c.s.describe(t).Input.Check(raw); err != nil {
		return nil, err
	}
	n := &call{ctx: c.ctx, s: c.s, tool: t, args: args, who: c.who}
	defer func() {
		if n.dir != "" {
			_ = os.RemoveAll(n.dir)
		}
	}()
	return t.run(n)
}

// ask returns the server named by the argument server, or the resolver.
func (c *call) ask() (answer.Server, error) {
	name, err := c.server(c.str("server"))
	if err != nil {
		return answer.Server{}, err
	}
	return answer.ParseServer(name, time.Duration(c.s.cfg.DNS.Timeout), c.yes("insecure"))
}

// lookups returns a resolver for at most max questions.
func (c *call) lookups(max int) (*lookup.Resolver, answer.Server, error) {
	srv, err := c.ask()
	if err != nil {
		return nil, srv, err
	}
	return lookup.New(c.ctx, func(spec client.QuerySpec) (*dnsmsg.Message, error) {
		m, _, err := srv.Send(spec)
		return m, err
	}, max), srv, nil
}

// exchange sends to a server over UDP or TCP or, when it was given with an encrypted
// transport, always over that one.
func exchange(ctx context.Context, srv answer.Server) diagnose.Exchange {
	return func(transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		cl := srv.Client
		if srv.Transport == "dot" || srv.Transport == "doh" {
			return cl.Exchange(srv.Transport, spec)
		}
		if transport == "tcp" || srv.Transport == "tcp" {
			return cl.Exchange("tcp", spec)
		}
		m, _, d, err := cl.ExchangeUDP(spec)
		if client.IsTimeout(err) && spec.UDPSize == 0 {
			m, _, d, err = cl.ExchangeUDP(spec)
		}
		return m, d, err
	}
}

// walker goes from the root servers.
func (c *call) walker() *iterate.Walker {
	d := c.s.cfg.DNS
	roots := iterate.RootServers()
	if d.Root != "" {
		roots, _ = iterate.ParseRoots(d.Root) // checked in the configuration
	}
	end := time.Now().Add(2 * time.Minute)
	if t, ok := c.ctx.Deadline(); ok {
		end = t.Add(-time.Second)
	}
	ex := iterate.Until(end, iterate.NetExchanger(d.Port, time.Duration(d.Timeout)))
	return &iterate.Walker{Roots: roots, Exchange: ex, IPv6: !d.IPv4Only && iterate.UseIPv6(d.Root)}
}

// web reaches the services of third parties.
func (c *call) web(r *lookup.Resolver) *netinfo.Client {
	n := &netinfo.Client{Denied: c.s.cfg.denied, Timeout: 25 * time.Second}
	for _, u := range []string{c.s.cfg.Services.RDAP, c.s.cfg.Services.RIPEstat, c.s.cfg.Services.CT, c.s.cfg.Services.Globalping} {
		if p, err := url.Parse(u); err == nil {
			port := p.Port()
			if port == "" {
				port = map[string]string{"http": "80"}[p.Scheme]
			}
			if port == "" {
				port = "443"
			}
			n.Trusted = append(n.Trusted, p.Hostname()+":"+port)
		}
	}
	if r != nil {
		n.Lookup = func(_ context.Context, name string) ([]string, error) {
			t, res := r.TXT(name)
			return t, res.Err
		}
	}
	return n
}

// document turns a report into the same JSON that the programs write, with more
// members.
func document(r *report.Report, extra map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var d map[string]any
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	delete(d, "schema_version")
	delete(d, "tool_version")
	for k, v := range extra {
		if d[k], err = plain(v); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// plain turns a value into maps, lists, texts and numbers, as if read from JSON.
func plain(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	return out, json.Unmarshal(raw, &out)
}

// domain is an argument written in any way that people write one: with letters
// outside ASCII, as a URL or with a final dot.
func (c *call) domain(arg string) (string, error) {
	s := strings.TrimSpace(c.str(arg))
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s, _, _ = strings.Cut(rest, "/")
	}
	s, _ = diagnose.IDN(s)
	if s == "." {
		return s, nil
	}
	s = strings.TrimSuffix(s, ".")
	if _, err := dnsmsg.PackName(s); err != nil {
		return "", fmt.Errorf("%q is not a name: %w", clip(c.str(arg), 100), err)
	}
	return strings.TrimSuffix(dnsmsg.LowerName(s), "."), nil
}

// zoneOf returns the zone that a name is in, as the resolver tells.
func zoneOf(r *lookup.Resolver, name string) string {
	labels := dnsmsg.Labels(name)
	for i := range labels {
		at := strings.Join(labels[i:], ".")
		res := r.GetUnchecked(at, dnsmsg.TypeSOA)
		if len(res.Records) > 0 && len(res.CNAMEs) == 0 {
			return at
		}
	}
	return ""
}

func recordType(s string) (uint16, error) {
	t, ok := dnsmsg.TypeByName(strings.ToUpper(s))
	if !ok {
		return 0, fmt.Errorf("there is no record type %q", clip(s, 30))
	}
	if t >= 251 && t <= 255 {
		return 0, errors.New("that is a type of question, not of record")
	}
	return t, nil
}

// addresses returns those of a host, leaving out those that the operator closed.
func (c *call) addresses(r *lookup.Resolver, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	list, err, nx := r.Addresses(host)
	if nx {
		return nil, fmt.Errorf("%s does not exist", host)
	}
	list = slices.DeleteFunc(list, c.s.cfg.denied)
	if len(list) == 0 {
		if err != nil {
			return nil, fmt.Errorf("the addresses of %s: %w", host, err)
		}
		return nil, fmt.Errorf("%s has no address", host)
	}
	return list, nil
}
