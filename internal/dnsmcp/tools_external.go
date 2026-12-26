package dnsmcp

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/mcp"
	"dnstoolkit/internal/netinfo"
	"dnstoolkit/internal/pool"
)

func externalTools() []*tool {
	return []*tool{
		{
			name: "rdap_lookup", title: "Registration (RDAP)", group: "external", target: "object", ttl: time.Hour,
			desc: "Registration of a domain, address, network or AS: status (clientHold, pendingDelete), expiry, registrar, nameservers and DS that the registry has, and where to complain. " +
				"For a domain that stopped resolving, look here for expiry and hold.",
			in:       props{"object": mcp.Str("example.com, 192.0.2.1, 192.0.2.0/24 or AS64500").Max(255).Match(nameLike)},
			required: []string{"object"},
			run:      rdap,
		},
		{
			name: "whois_lookup", title: "WHOIS", group: "external", target: "object", ttl: time.Hour,
			desc: "The text of the registry over the old WHOIS protocol. Only for what rdap_lookup does not know, such as some country domains.",
			in:   props{"object": mcp.Str("domain, address or AS").Max(255).Match(nameLike)}, required: []string{"object"},
			run: func(c *call) (map[string]any, error) {
				obj, _ := diagnose.IDN(c.str("object"))
				server, text, err := c.web(nil).Whois(c.ctx, "whois.iana.org:43", obj)
				if err != nil {
					return nil, err
				}
				return map[string]any{"server": server, "text": text, "summary": "answer of " + server + "; it is text of a third party"}, nil
			},
		},
		{
			name: "ip_info", title: "Address information", group: "external", target: "ips", ttl: 10 * time.Minute, max: time.Minute,
			desc: "Who announces an address: network, AS, holder and RPKI state, and its reverse name, checked in both directions (FCrDNS). For the servers of a zone, or an address from a log.",
			in: props{"ips": func() *mcp.Schema {
				s := mcp.Strs("addresses", 20)
				s.Items = argIP("")
				return s
			}(), "server": argServer("resolver to ask for the reverse names")},
			required: []string{"ips"},
			run:      ipInfo,
		},
		{
			name: "cert_transparency", title: "Certificates issued", group: "external", target: "domain", ttl: 30 * time.Minute, max: 2 * time.Minute, long: true,
			desc: "Certificates of the public logs for a domain and below it: names in use (also forgotten ones), authorities, and those about to expire. Give the names to dns_dangling to look for takeovers.",
			in:   props{"domain": argZone()}, required: []string{"domain"},
			run: certificates,
		},
		{
			name: "dns_global_check", title: "Check from around the world", group: "external", target: "name", max: 2 * time.Minute, long: true,
			desc: "Asks probes of Globalping in many countries for a name, and groups the answers: shows geographic differences, blocking and propagation as users see them. " +
				"The name is sent to a public service with a limit of questions per hour; dns_propagation asks public resolvers from here instead.",
			in: props{
				"name": argName("domain name"), "type": mcp.Enum("record type", "A", "AAAA", "CNAME", "DNSKEY", "DS", "HTTPS", "MX", "NS", "PTR", "SOA", "SRV", "SVCB", "TXT").Def("A"),
				"from":     argNamesOf("where the probes are: country codes, cities, networks or AS numbers, such as BR, Tokyo or AS13335; default: anywhere", 10),
				"probes":   mcp.Int("number of probes", 1, 50).Def(15),
				"resolver": argName("resolver that every probe asks, instead of its own; an authoritative server too"),
				"protocol": mcp.Enum("transport", "UDP", "TCP").Def("UDP"),
			},
			required: []string{"name"},
			run:      global,
		},
		{
			name: "tls_check", title: "TLS certificate of a service", group: "server", target: "host", ttl: 5 * time.Minute, max: time.Minute,
			desc: "Makes a TLS handshake with every address of a host and shows version, certificate names, issuer, expiry and whether clients would trust it. For HTTPS, DNS over TLS (port 853) and, with STARTTLS, mail (25, 587).",
			in: props{
				"host": argName("name of the server, as in the certificate"), "port": mcp.Int("port", 1, 65535).Def(443),
				"address":  argIP("connect to this address instead of those of the host"),
				"starttls": mcp.Enum("how TLS starts; auto is smtp on ports 25 and 587", "auto", "none", "smtp").Def("auto"), "server": argServer("resolver to ask"),
			},
			required: []string{"host"},
			run:      tlsCheck,
		},
	}
}

func argNamesOf(desc string, max int) *mcp.Schema {
	s := mcp.Strs(desc, max)
	s.Items.Max(100).Match(`^[^\x00-\x1f]+$`)
	return s
}

func rdap(c *call) (map[string]any, error) {
	obj := strings.TrimSpace(c.str("object"))
	kind := "domain"
	if n, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(obj), "AS"), 10, 32); err == nil {
		kind, obj = "autnum", strconv.FormatUint(n, 10)
	} else if p, err := netip.ParsePrefix(obj); err == nil {
		kind, obj = "ip", p.Masked().String()
	} else if a, err := netip.ParseAddr(obj); err == nil && a.Zone() == "" {
		kind, obj = "ip", a.Unmap().String()
	} else {
		name, err := c.domain("object")
		if err != nil {
			return nil, err
		}
		if reg := diagnose.Registrable(name); reg != "" {
			name = reg
		}
		obj = name
	}
	r, err := c.web(nil).RDAP(c.ctx, c.s.cfg.Services.RDAP, kind, obj)
	if err != nil {
		return nil, fmt.Errorf("RDAP: %w; whois_lookup may know it", err)
	}
	if !r.Registered {
		text := obj + " is not registered, or its registry has no RDAP; whois_lookup may tell"
		return map[string]any{"registration": map[string]any{"object": obj, "registered": false}, "problem": true, "summary": text}, nil
	}
	reg, err := plain(r)
	if err != nil {
		return nil, err
	}
	notes := []string{}
	for _, s := range r.Status {
		switch l := strings.ToLower(strings.ReplaceAll(s, " ", "")); {
		case strings.HasSuffix(l, "hold"):
			notes = append(notes, "it is on hold ("+s+"): the registry took it out of the DNS")
		case l == "inactive":
			notes = append(notes, "it is inactive: the registry has no nameservers for it")
		case l == "redemptionperiod" || l == "pendingdelete":
			notes = append(notes, "it is being deleted ("+s+"): renew it at the registrar at once")
		}
	}
	if r.ExpiresIn != nil && *r.ExpiresIn < 0 {
		notes = append(notes, "it expired")
	} else if r.ExpiresIn != nil && *r.ExpiresIn < 30 {
		notes = append(notes, fmt.Sprintf("it expires in %d days", *r.ExpiresIn))
	}
	d := map[string]any{"registration": reg, "problem": len(notes) > 0, "summary": strings.Join(notes, "; ")}
	if len(notes) == 0 {
		d["summary"] = "registered, with nothing strange in its state"
	}
	return d, nil
}

func ipInfo(c *call) (map[string]any, error) {
	r, _, err := c.lookups(400)
	if err != nil {
		return nil, err
	}
	type one struct {
		IP      string         `json:"ip"`
		Error   string         `json:"error,omitempty"`
		Kind    string         `json:"kind"`
		Reverse []string       `json:"reverse"`
		Agrees  bool           `json:"reverse_agrees"`
		Route   *netinfo.Route `json:"route,omitempty"`
	}
	list := make([]one, len(c.strs("ips")))
	web := c.web(r)
	pool.Run(len(list), 4, func(i int) {
		o := &list[i]
		o.IP = c.strs("ips")[i]
		a, err := netip.ParseAddr(o.IP)
		if err != nil {
			o.Error, o.Kind = "not an address", "invalid"
			return
		}
		o.Reverse, o.Agrees = reverse(r, a)
		if o.Kind = "public"; !netinfo.Public(a) {
			o.Kind = "private or special"
			return
		}
		if o.Route, err = web.Route(c.ctx, c.s.cfg.Services.RIPEstat, a); err != nil {
			o.Error = err.Error()
		}
	})
	bad := []string{}
	for _, o := range list {
		if o.Route != nil && strings.HasPrefix(o.Route.RPKI, "invalid") {
			bad = append(bad, fmt.Sprintf("%s is in %s, whose announcement by %s is invalid in RPKI: many networks drop it", o.IP, o.Route.Prefix, strings.Join(o.Route.ASNs, ", ")))
		}
		if o.Route != nil && !o.Route.Announced {
			bad = append(bad, o.IP+" is not announced on the Internet")
		}
	}
	v, err := plain(list)
	if err != nil {
		return nil, err
	}
	s := strings.Join(bad, "; ")
	if s == "" && len(list) == 1 && list[0].Route != nil {
		s = fmt.Sprintf("%s: %s, %s, RPKI %s", list[0].IP, strings.Join(list[0].Route.ASNs, ", "), list[0].Route.Holder, list[0].Route.RPKI)
	} else if s == "" {
		s = fmt.Sprintf("%d addresses, nothing strange", len(list))
	}
	return map[string]any{"addresses": v, "problem": len(bad) > 0, "summary": s}, nil
}

func certificates(c *call) (map[string]any, error) {
	d, err := c.domain("domain")
	if err != nil {
		return nil, err
	}
	list, source, err := c.web(nil).Certificates(c.ctx, c.s.cfg.Services.CT, d)
	if err != nil {
		return nil, fmt.Errorf("the certificate logs did not answer: %w", err)
	}
	names, issuers, soon := map[string]string{}, map[string]int{}, []any{}
	for _, x := range list {
		issuers[x.Issuer]++
		for _, n := range x.Names {
			if n = strings.ToLower(n); x.To > names[n] {
				names[n] = x.To // the last one that covers it
			}
		}
	}
	all := []string{}
	limit := time.Now().AddDate(0, 0, 14).UTC().Format("2006-01-02T15:04:05")
	for n, to := range names {
		all = append(all, n)
		if to < limit {
			soon = append(soon, map[string]any{"name": n, "expires": to})
		}
	}
	sort.Strings(all)
	v, err := plain(map[string]any{"names": all, "issuers": issuers, "recent": list[:min(len(list), 25)]})
	if err != nil {
		return nil, err
	}
	m := v.(map[string]any)
	m["source"], m["total"], m["ending_soon"] = source, len(list), soon
	m["summary"] = fmt.Sprintf("%d valid certificates with %d names, by %d authorities; %d names have none beyond 14 days", len(list), len(all), len(issuers), len(soon))
	return m, nil
}

func global(c *call) (map[string]any, error) {
	name, err := c.domain("name")
	if err != nil {
		return nil, err
	}
	if c.s.cfg.Services.Globalping == "" {
		return nil, errors.New("Globalping is not configured")
	}
	c.say("waiting for the probes")
	seen, err := c.web(nil).Global(c.ctx, c.s.cfg.Services.Globalping, netinfo.GlobalQuery{Name: name, Type: c.str("type"), Resolver: c.str("resolver"),
		Protocol: c.str("protocol"), From: c.strs("from"), Probes: c.num("probes")})
	if err != nil {
		return nil, err
	}
	if len(seen) == 0 {
		return nil, errors.New("no probe answered")
	}
	groups := map[string][]string{}
	for _, s := range seen {
		k := s.Rcode
		if len(s.Answers) > 0 {
			k += ": " + strings.Join(s.Answers, ", ")
		}
		groups[k] = append(groups[k], s.Where)
	}
	type group struct {
		Answer string   `json:"answer"`
		Probes int      `json:"probes"`
		Where  []string `json:"where"`
	}
	list := []group{}
	failed := 0
	for k, w := range groups {
		list = append(list, group{k, len(w), w})
		if !strings.HasPrefix(k, "NOERROR") && !strings.HasPrefix(k, "NXDOMAIN") {
			failed += len(w)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Probes != list[j].Probes {
			return list[i].Probes > list[j].Probes
		}
		return list[i].Answer < list[j].Answer
	})
	v, err := plain(map[string]any{"groups": list, "probes": seen})
	if err != nil {
		return nil, err
	}
	m := v.(map[string]any)
	m["problem"] = failed > 0
	m["summary"] = fmt.Sprintf("%d probes, %d different answers, %d failures; most see %s", len(seen), len(list), failed, clip(list[0].Answer, 200))
	return m, nil
}

func tlsCheck(c *call) (map[string]any, error) {
	host, err := c.domain("host")
	if err != nil {
		return nil, err
	}
	r, _, err := c.lookups(60)
	if err != nil {
		return nil, err
	}
	target := host
	if c.str("address") != "" {
		target = c.str("address")
	}
	addrs, err := c.addresses(r, target)
	if err != nil {
		return nil, err
	}
	addrs = addrs[:min(len(addrs), 8)]
	port := uint16(c.num("port"))
	smtp := c.str("starttls") == "smtp" || c.str("starttls") == "auto" && (port == 25 || port == 587)
	list := make([]netinfo.TLSResult, len(addrs))
	pool.Run(len(addrs), 8, func(i int) { list[i] = netinfo.TLS(c.ctx, host, netip.AddrPortFrom(addrs[i], port), smtp) })
	bad, unseen, good := []string{}, []string{}, -1
	for i, x := range list {
		switch {
		case strings.HasPrefix(x.Address, "[") && (strings.Contains(x.Error, "no route to host") || strings.Contains(x.Error, "network is unreachable")):
			unseen = append(unseen, x.Address) // it says that this computer has no IPv6, and nothing about the host
		case x.Error != "":
			bad = append(bad, x.Address+": "+x.Error)
		case !x.Trusted:
			bad = append(bad, x.Address+": "+x.Problem)
		case x.DaysLeft < 14:
			bad = append(bad, fmt.Sprintf("%s: the certificate ends in %d days", x.Address, x.DaysLeft))
		case x.Version < "TLS 1.2":
			bad = append(bad, x.Address+": "+x.Version+" is obsolete")
		case good < 0:
			good = i
		}
	}
	v, err := plain(list)
	if err != nil {
		return nil, err
	}
	s := strings.Join(bad, "; ")
	switch {
	case s == "" && good >= 0:
		s = fmt.Sprintf("trusted by clients, %s, %d days left", list[good].Version, list[good].DaysLeft)
	case s == "":
		s = "nothing could be checked"
	}
	d := map[string]any{"host": host, "port": int(port), "servers": v, "problem": len(bad) > 0}
	if len(unseen) > 0 {
		s += fmt.Sprintf("; %d addresses were not checked, because this server has no IPv6", len(unseen))
		d["not_checked"] = unseen
	}
	d["summary"] = s
	return d, nil
}
