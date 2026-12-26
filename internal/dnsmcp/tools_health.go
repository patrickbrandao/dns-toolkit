package dnsmcp

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"dnstoolkit/internal/diagnose"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/maildns"
	"dnstoolkit/internal/mcp"
)

func healthTools() []*tool {
	return []*tool{
		{
			name: "dns_health", title: "DNS health of a domain", group: "query", target: "name", ttl: 2 * time.Minute, max: 6 * time.Minute, long: true,
			desc: "START HERE for \"what is wrong with this domain\". Runs in parallel the checks of delegation, DNSSEC, records, certificate authorization and mail, and returns the problems ordered by cause, " +
				"with the most probable root cause first, how to fix it and which tool shows more. Works for a zone or for a name inside one.",
			in: props{
				"name":           argName("domain, such as example.com or www.example.com"),
				"skip":           partsOfHealth(),
				"dkim_selectors": argNames("DKIM selectors in use, to check them", 10),
			},
			required: []string{"name"},
			run:      health,
		},
		{
			name: "dns_overview", title: "Overview of a name", group: "query", target: "name", ttl: time.Minute,
			desc: "Everything that a name publishes, in one call: SOA, NS, A, AAAA, MX, TXT, CAA, HTTPS, DS and DNSKEY with TTLs, who hosts its DNS and mail, wildcard, and mistakes in the content of each record, with a score from 0 to 100 by record. Fast; dns_health goes deeper.",
			in:   props{"name": argName("domain name"), "server": argServer("resolver to ask; default: that of this server")}, required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				name, err := c.domain("name")
				if err != nil {
					return nil, err
				}
				r, srv, err := c.lookups(200)
				if err != nil {
					return nil, err
				}
				rep, o := diagnose.Look(r, name)
				rep.Server = srv.String()
				return document(rep, map[string]any{"overview": o})
			},
		},
	}
}

func partsOfHealth() *mcp.Schema {
	s := mcp.Strs("parts to leave out", 5)
	s.Items = mcp.Enum("", "delegation", "dnssec", "records", "mail", "dangling")
	return s
}

// finding is a problem in the order in which a person should look at it.
type finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"` // critical, error or warning
	Layer    string `json:"layer"`
	Check    string `json:"check"`
	Name     string `json:"name,omitempty"`
	Detail   string `json:"detail"`
	Times    int    `json:"times,omitempty"`
	RFC      string `json:"rfc,omitempty"`

	rank int
}

// layers go from what everything depends on to what depends on everything.
var layers = []struct {
	name     string
	prefixes []string
}{
	{"registration and delegation", []string{"delegation.", "live.parent", "name.exists"}},
	{"nameservers", []string{"ns.", "consistency.", "live.", "transport."}},
	{"DNSSEC", []string{"chain.", "dnssec.", "answer.", "keys.", "name.dnssec", "dane."}},
	{"zone", []string{"soa.", "zone.", "caa.", "dangling."}},
	{"records", []string{"name.", "https.", "record."}},
	{"mail", []string{"mail.", "spf.", "dkim.", "dmarc.", "mta-sts.", "tls-rpt.", "bimi."}},
}

func layerOf(id string) (int, string) {
	best, at := 0, len(layers)
	for i, l := range layers {
		for _, p := range l.prefixes {
			if strings.HasPrefix(id, p) && len(p) > best {
				best, at = len(p), i
			}
		}
	}
	if at == len(layers) {
		return at, "other"
	}
	return at, layers[at].name
}

// findings gathers the problems of the reports in a document.
func findings(sections map[string]any) []finding {
	kept := map[string]*finding{}
	order := []*finding{}
	var walk func(any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			id, _ := v["id"].(string)
			status, _ := v["status"].(string)
			if check, _ := v["check"].(string); id != "" && check != "" && (status == "FAIL" || status == "WARN") {
				f := &finding{ID: id, Check: check, Times: 1}
				f.Name, _ = v["name"].(string)
				f.Detail, _ = v["detail"].(string)
				f.RFC, _ = v["rfc"].(string)
				var depth int
				depth, f.Layer = layerOf(id)
				switch {
				case status == "WARN":
					f.Severity, f.rank = "warning", 200
				case v["required"] == true:
					f.Severity, f.rank = "critical", 0
				default:
					f.Severity, f.rank = "error", 100
				}
				f.rank += depth
				if o := kept[id+f.Severity]; o != nil {
					o.Times++ // the same thing at another server
					return
				}
				kept[id+f.Severity] = f
				order = append(order, f)
				return
			}
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(v[k])
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(sections)
	sort.SliceStable(order, func(i, j int) bool { return order[i].rank < order[j].rank })
	out := []finding{}
	for _, f := range order {
		f.Detail = clip(f.Detail, 400)
		out = append(out, *f)
	}
	return out
}

// once leaves out of the findings about the content of the records what the parts about
// mail and certificates say better.
func once(list []finding) []finding {
	has := func(prefix string) bool {
		return slices.ContainsFunc(list, func(f finding) bool { return strings.HasPrefix(f.ID, prefix) })
	}
	spf, caa := has("spf."), has("caa.")
	return slices.DeleteFunc(list, func(f finding) bool {
		return f.ID == "record.txt" && spf || f.ID == "record.caa" && caa
	})
}

func health(c *call) (map[string]any, error) {
	name, err := c.domain("name")
	if err != nil {
		return nil, err
	}
	r, _, err := c.lookups(3000)
	if err != nil {
		return nil, err
	}
	leaveOut := map[string]bool{}
	for _, s := range c.strs("skip") {
		leaveOut[s] = true
	}
	rep, over := diagnose.Look(r, name)
	look, err := document(rep, map[string]any{"overview": over})
	if err != nil {
		return nil, err
	}
	zone := zoneOf(r, name)
	guess := zone == "" || !strings.Contains(zone, ".") && zone != name
	if guess { // nothing answers for it, or only the TLD does
		zone = diagnose.Registrable(name)
	}
	if zone == "" {
		zone = name
	}
	sections := map[string]any{}
	failed := map[string]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	left := []string{}
	part := func(section string, f func() (map[string]any, error)) {
		if leaveOut[section] {
			return
		}
		mu.Lock()
		left = append(left, section)
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := f()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed[section] = err.Error()
			} else {
				sections[section] = d
			}
			for i, s := range left {
				if s == section {
					left = append(left[:i], left[i+1:]...)
					break
				}
			}
			c.say("still running: %s", strings.Join(left, ", "))
		}()
	}
	if !leaveOut["records"] {
		sections["records"] = look
	}
	part("delegation", func() (map[string]any, error) { return c.sub("dns_delegation", map[string]any{"zone": zone}) })
	part("dnssec", func() (map[string]any, error) {
		// Large providers sign at each answer, for a day or two: only the last day is news.
		return c.sub("dns_validate", map[string]any{"name": name, "types": []string{"A", "SOA"}, "expires_days": 1})
	})
	alive := lives(over)
	if alive && !guess {
		part("certificates", func() (map[string]any, error) {
			rep, caa := diagnose.CheckCAA(r, name, diagnose.CAARequest{})
			return document(rep, map[string]any{"caa": caa})
		})
		part("mail", func() (map[string]any, error) {
			return c.mail(maildns.Config{Domain: name, Selectors: c.strs("dkim_selectors"), Resolver: r})
		})
		if name == zone {
			part("dangling", func() (map[string]any, error) { return document(diagnose.Dangling(r, zone, nil), nil) })
		}
	}
	wg.Wait()
	if c.ctx.Err() != nil {
		return nil, c.ctx.Err()
	}
	if len(sections) == 0 && len(failed) > 0 {
		return nil, fmt.Errorf("no part could run: %v", failed)
	}
	list := once(findings(sections))
	bad, warnings := 0, 0
	for _, f := range list {
		if f.Severity == "warning" {
			warnings++
		} else {
			bad++
		}
	}
	cause := rootCause(name, zone, over, list)
	summary := fmt.Sprintf("%s: %d problems and %d warnings. %s", name, bad, warnings, cause)
	d := map[string]any{"name": name, "zone": zone, "problem": bad > 0, "summary": summary, "root_cause": cause, "sections": sections}
	if d["findings"], err = plain(list); err != nil {
		return nil, err
	}
	if s := look["record_scores"]; s != nil && !leaveOut["records"] {
		d["record_scores"] = s
		delete(look, "record_scores")
	}
	if len(failed) > 0 {
		d["not_checked"] = failed
	}
	if o := (map[string]any{"records": over.Records, "dns_providers": over.DNSProvider, "mail_providers": over.MailProvider, "dnssec_signed": over.Signed}); alive {
		if d["overview"], err = plain(o); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// lives reports whether the name has records of its own, and not only the DS that its
// parent keeps.
func lives(o diagnose.Overview) bool {
	for t := range o.Records {
		if t != "DS" {
			return true
		}
	}
	return false
}

// rootCause says in a sentence what most probably explains what was seen.
func rootCause(name, zone string, o diagnose.Overview, list []finding) string {
	has := func(id string) *finding {
		for i := range list {
			if list[i].ID == id && list[i].Severity != "warning" {
				return &list[i]
			}
		}
		return nil
	}
	resolves := lives(o)
	exists := has("name.exists")
	parent := has("delegation.parent")
	switch {
	case parent != nil && !resolves:
		return fmt.Sprintf("Root cause: %s is not delegated by its parent (%s). Nothing else matters until it is: check with rdap_lookup whether the domain is registered, expired or on hold.", zone, parent.Detail)
	case exists != nil && strings.Contains(exists.Detail, "NXDOMAIN") && name != zone:
		return fmt.Sprintf("Root cause: the zone %s works, but %s is not in it. Create the record, or look for a spelling mistake.", zone, name)
	case has("chain.zone") != nil || has("answer.secure") != nil || exists != nil && strings.Contains(exists.Detail, "checking off it resolves"):
		return "Root cause: DNSSEC. Resolvers that validate refuse the answers and say SERVFAIL; the others work. " + firstOf(list, "DNSSEC")
	case !resolves && (has("ns.udp") != nil || has("ns.authoritative") != nil):
		return fmt.Sprintf("Root cause: the nameservers of %s do not answer for it. %s", zone, firstOf(list, "nameservers"))
	}
	for _, f := range list {
		if f.Severity != "warning" {
			return fmt.Sprintf("Most important: %s — %s", f.Check, f.Detail)
		}
	}
	if len(list) > 0 {
		return "It works; the warnings are improvements, the first one about " + strings.ToLower(list[0].Check) + "."
	}
	return "Nothing wrong was found in what was checked."
}

func firstOf(list []finding, layer string) string {
	for _, f := range list {
		if f.Layer == layer && f.Severity != "warning" {
			return f.Check + ": " + f.Detail
		}
	}
	return ""
}

// analysisTools are those of the group zone that are not one of the programs.
func analysisTools() []*tool {
	return []*tool{
		{
			name: "dns_caa", title: "CAA check", group: "zone", target: "name", ttl: time.Minute,
			desc: "Finds which certificate authorities may issue for a name, climbing to its parents as an authority does (RFC 8659), and whether a given one, such as letsencrypt.org, may. Reads the limits by account and by validation method (accounturi and validationmethods, RFC 8657), which authorities must obey from 15 March 2027 on and Let's Encrypt obeys already: an error in them prevents the renewal. For failed certificate issuance or renewal.",
			in: props{"name": argName("host name, also as *.example.com"), "authority": argName("domain of the authority, such as letsencrypt.org"),
				"account": mcp.Str("URI of the account that asks for the certificate, to know whether it is the one allowed").Max(500),
				"method":  mcp.Str("how the control of the name is proved, such as http-01 or dns-01").Max(60), "server": argServer("resolver to ask")}, required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				name, err := c.domain("name")
				if err != nil {
					return nil, err
				}
				r, _, err := c.lookups(60)
				if err != nil {
					return nil, err
				}
				rep, caa := diagnose.CheckCAA(r, name, diagnose.CAARequest{Authority: c.str("authority"), Account: c.str("account"), Method: c.str("method")})
				return document(rep, map[string]any{"caa": caa})
			},
		},
		{
			name: "dns_dangling", title: "Dangling records", group: "zone", target: "zone", ttl: 5 * time.Minute, max: 3 * time.Minute,
			desc: "Looks for CNAME, NS and MX that point to something that does not exist any more, and says when someone else could register it and take the name over (subdomain takeover). " +
				"Without names it tries the common ones; give those of cert_transparency or dns_transfer for a complete audit.",
			in: props{"zone": argZone(), "names": argNames("names to check, whole", 500), "server": argServer("resolver to ask")}, required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				zone, err := c.domain("zone")
				if err != nil {
					return nil, err
				}
				r, _, err := c.lookups(8000)
				if err != nil {
					return nil, err
				}
				names := c.strs("names")
				for i, n := range names {
					names[i] = strings.TrimSuffix(strings.TrimPrefix(n, "*."), ".")
				}
				return document(diagnose.Dangling(r, zone, names), nil)
			},
		},
		{
			name: "dns_nsec_walk", title: "Zone enumeration by NSEC", group: "zone", target: "zone", ttl: 5 * time.Minute, max: 3 * time.Minute, long: true,
			desc: "Finds whether anyone can list the names of a signed zone through its NSEC records, and lists the first ones; or says that it uses NSEC3, or minimal answers, which prevent it.",
			in:   props{"zone": argZone(), "limit": mcp.Int("names to read at most", 1, 2000).Def(100)}, required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				zone, err := c.domain("zone")
				if err != nil {
					return nil, err
				}
				rep, w, err := diagnose.Enumerate(c.ctx, c.walker(), zone, c.num("limit"))
				if err != nil {
					return nil, err
				}
				return document(rep, map[string]any{"walk": w})
			},
		},
		{
			name: "dns_lookalikes", title: "Lookalike domains", group: "zone", target: "domain", ttl: time.Hour, max: 5 * time.Minute, long: true,
			desc: "Generates domains that people may take for this one (typos, letters that look the same, other endings) and returns those that are registered, first those that can send mail. For fraud and brand protection.",
			in:   props{"domain": argZone(), "limit": mcp.Int("variants to try at most", 10, 1000).Def(300), "server": argServer("resolver to ask")}, required: []string{"domain"},
			run: func(c *call) (map[string]any, error) {
				d, err := c.domain("domain")
				if err != nil {
					return nil, err
				}
				r, _, err := c.lookups(5000)
				if err != nil {
					return nil, err
				}
				rep, found := diagnose.Lookalikes(r, d, c.num("limit"))
				return document(rep, map[string]any{"registered": found})
			},
		},
		{
			name: "dns_change_review", title: "Review of a zone change", group: "zone", target: "zone", local: true,
			desc: "Compares two versions of a zone file, before they are published, and points at what may go wrong: a serial that does not grow, long TTLs, CNAME conflicts, targets that disappear, NS, DS and mail changes, and mistakes in the content of the records that are new. " +
				"Check the new version with dns_zonecheck too.",
			in: props{
				"zone":        argZone(),
				"before_text": mcp.Str("zone file that is published now").Max(8 << 20), "before_file": mcp.Str("the same, as a file in the directory that the operator opened").Max(500),
				"after_text": mcp.Str("new zone file").Max(8 << 20), "after_file": mcp.Str("the same, as a file").Max(500),
			},
			required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				zone, err := c.domain("zone")
				if err != nil {
					return nil, err
				}
				var text [2]string
				for i, k := range []string{"before", "after"} {
					path, err := c.input(k+"_text", k+"_file", k)
					if err != nil {
						return nil, err
					}
					data, err := os.ReadFile(path)
					if err != nil {
						return nil, errors.New("the file cannot be read")
					}
					text[i] = string(data)
				}
				rep, changes, err := diagnose.Review(zone, text[0], text[1])
				if err != nil {
					return nil, err
				}
				return document(rep, map[string]any{"changes": changes})
			},
		},
	}
}

// resolverTools are those of the group server that are not one of the programs.
func resolverTools() []*tool {
	return []*tool{
		{
			name: "dns_resolver_check", title: "Resolver check", group: "server", target: "server", ttl: time.Minute, max: 2 * time.Minute,
			desc: "Judges a recursive resolver as its clients see it: does it answer, tell the truth about names that do not exist, validate DNSSEC and trust the present key of the root, minimise names, rewrite addresses (DNS64), who it is and from which address it asks. " +
				"For \"DNS is slow or wrong for our users\". Without server, that of this computer.",
			in: props{"server": argServer("resolver to judge")},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.ask()
				if err != nil {
					return nil, err
				}
				var extra map[string]any
				if others := c.notAsked(); len(others) > 0 {
					extra = map[string]any{"system_resolvers_not_tested": others}
				}
				return document(diagnose.Resolver(srv.String(), exchange(c.ctx, srv), diagnose.DefaultProbes), extra)
			},
		},
		{
			name: "dns_cache_check", title: "Cache against the zone", group: "server", target: "name", max: 2 * time.Minute,
			desc:     "Compares what a resolver has with what the servers of the zone say now, and tells in how long the old answer ends. For \"I changed the record and users still get the old one\".",
			in:       props{"name": argName("domain name"), "type": argType("record type").Def("A"), "server": argServer("resolver that has the old answer")},
			required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				name, err := c.domain("name")
				if err != nil {
					return nil, err
				}
				typ, err := recordType(c.str("type"))
				if err != nil {
					return nil, err
				}
				srv, err := c.ask()
				if err != nil {
					return nil, err
				}
				rep, cached, err := diagnose.Cache(srv.String(), exchange(c.ctx, srv), c.walker(), name, typ)
				if err != nil {
					return nil, err
				}
				return document(rep, map[string]any{"cache": cached})
			},
		},
		{
			name: "dns_path_mtu", title: "Size of answers on the path", group: "server", target: "server", ttl: time.Minute, max: 2 * time.Minute,
			desc: "Asks a server for a large answer with growing EDNS sizes, and finds where answers get lost: fragments dropped by a firewall, or TCP blocked. For timeouts that only happen with some names, or with DNSSEC.",
			in: props{"server": argServer("server to test"), "name": argName("name with a large answer; its zone must be served, or resolved, by the server").Def("."), "type": argType("record type").Def("DNSKEY"),
				"authoritative": mcp.Bool("the server is authoritative: do not ask for recursion")},
			run: func(c *call) (map[string]any, error) {
				typ, err := recordType(c.str("type"))
				if err != nil {
					return nil, err
				}
				srv, err := c.ask()
				if err != nil {
					return nil, err
				}
				if srv.Transport != "udp" {
					return nil, errors.New("this is about UDP; give the server without a transport")
				}
				rep, sizes := diagnose.PathSize(srv.String(), exchange(c.ctx, srv), dnsmsg.Fqdn(c.str("name")), typ, !c.yes("authoritative"))
				return document(rep, map[string]any{"sizes": sizes})
			},
		},
	}
}

// netTools look at the network where this server is.
func netTools() []*tool {
	return []*tool{{
		name: "dns_network_check", title: "This server's path to the DNS", group: "network", ttl: time.Minute, max: time.Minute,
		desc: "Tests the network where this MCP server runs: root servers over UDP and TCP, whether something intercepts port 53, large answers, DNS over TLS, IPv6 and the clock. " +
			"Run it once when results look strange, or everything times out: it tells whether the other tools can be trusted from here.",
		in: props{},
		run: func(c *call) (map[string]any, error) {
			cfg := diagnose.DefaultNetwork(c.walker().Exchange)
			return document(diagnose.Network(c.ctx, cfg), nil)
		},
	}}
}
