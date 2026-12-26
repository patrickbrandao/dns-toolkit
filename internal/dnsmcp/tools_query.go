package dnsmcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/mcp"
)

func queryTools() []*tool {
	return []*tool{
		{
			name: "dns_query", title: "DNS query", group: "query", target: "name", ttl: 30 * time.Second,
			desc: "Asks a DNS server, as dig does: any record type, reverse lookup of an address, over UDP, TCP, DoT or DoH, with full control of flags and EDNS. " +
				"Returns every section, flags, RCODE, extended errors (EDE) and latency, and judges the content of each record of the answer (SPF, DMARC, CAA, TLSA, HTTPS...), with a score from 0 to 100. With resolver behaviour in doubt, compare with checking_disabled=true: an answer that only comes that way fails DNSSEC validation.",
			in: props{
				"name":              argName("domain name, or an IP address for its PTR"),
				"types":             argTypes("record types; default A"),
				"server":            argServer("server to ask; default: the resolver of this server"),
				"dnssec":            mcp.Bool("ask for signatures (DO=1)"),
				"checking_disabled": mcp.Bool("CD=1: get answers that fail DNSSEC validation"),
				"no_recursion":      mcp.Bool("RD=0, to ask authoritative servers or see only what a resolver has in cache"),
				"nsid":              mcp.Bool("ask which instance of an anycast server answered"),
				"client_subnet":     mcp.Str("EDNS Client Subnet to send, such as 200.160.0.0/20").Max(50).Match(`^[0-9a-fA-F:./]+$`),
				"no_edns":           mcp.Bool("send no OPT record"),
				"udp_size":          mcp.Int("EDNS UDP size to advertise", 512, 65535),
				"ignore_truncation": mcp.Bool("show the truncated UDP answer instead of repeating over TCP"),
				"cookie":            mcp.Bool("send a DNS cookie, and show the one that the server gives (RFC 7873)"),
				"mixed_case":        mcp.Bool("send the name in mixed case and require it back the same (0x20)"),
				"class":             mcp.Enum("query class; CH for version.bind and id.server", "IN", "CH", "HS"),
				"insecure":          mcp.Bool("accept any TLS certificate"),
			},
			required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				flags := []string{c.timeout(), "-check"}
				for arg, f := range map[string]string{"dnssec": "dnssec", "checking_disabled": "cd", "no_recursion": "norecurse", "nsid": "nsid",
					"client_subnet": "subnet", "no_edns": "noedns", "udp_size": "bufsize", "ignore_truncation": "ignore-tc", "mixed_case": "0x20", "class": "class", "insecure": "insecure"} {
					c.opt(&flags, arg, f)
				}
				if c.yes("cookie") {
					flags = append(flags, "-cookie=new")
				}
				for _, t := range c.strs("types") {
					if t = strings.ToUpper(t); t == "AXFR" || strings.HasPrefix(t, "IXFR") {
						return nil, errors.New("use dns_transfer to copy a zone")
					}
				}
				d, err := c.program("dns-query", flags, append([]string{"@" + srv, c.str("name")}, c.strs("types")...)...)
				if err != nil {
					return nil, err
				}
				if others := c.notAsked(); len(others) > 0 {
					d["system_resolvers_not_asked"] = others
				}
				faulty(d)
				d["summary"], d["problem"] = querySummary(d)
				return d, nil
			},
		},
		{
			name: "dns_trace", title: "Trace from the root", group: "query", target: "name", ttl: time.Minute, max: 5 * time.Minute, long: true,
			desc: "Follows the delegations from the root servers to the answer, asking every nameserver of each zone (as dig +trace, but complete), with no resolver in between. " +
				"Shows lame servers, timeouts, loops and servers that disagree. Use it when a name fails to resolve and you must know at which level.",
			in: props{
				"name": argName("domain name"), "type": argType("record type").Def("A"),
				"first_only": mcp.Bool("stop at the first server that answers in each zone: faster, sees less"),
				"dnssec":     mcp.Bool("ask for DNSSEC records too"), "root_server": argRoot(),
			},
			required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				flags, err := c.from()
				if err != nil {
					return nil, err
				}
				flags = append(flags, "-max-time=4m30s", "-strict")
				c.opt(&flags, "first_only", "first")
				c.opt(&flags, "dnssec", "dnssec")
				c.v4(&flags)
				d, err := c.program("dns-trace", flags, c.str("name"), c.str("type"))
				if err == nil {
					bad, _ := d["problems"].([]any)
					d["problem"] = d["exit_code"] != 0
					d["summary"] = fmt.Sprintf("%v; %d problems on the way", d["outcome"], len(bad))
				}
				return d, err
			},
		},
		{
			name: "dns_compare", title: "Compare servers", group: "query", target: "names", ttl: 30 * time.Second, max: 5 * time.Minute, long: true,
			desc: "Asks two or more servers the same questions and shows where the answers differ. The first server is the reference. " +
				"Use it before a migration (old against new servers, with no_recursion), or to find a secondary that is behind or a resolver that lies.",
			in: props{
				"names": argNames("domain names", 200), "servers": argServers("servers; the first is the reference", 20),
				"types":        argTypes("record types; default A,AAAA,CNAME,MX,NS,TXT"),
				"no_recursion": mcp.Bool("RD=0, for authoritative servers"),
				"check_ttl":    mcp.Bool("TTLs must be equal too"), "check_flags": mcp.Bool("AA, RA and AD must be equal too"),
			},
			required: []string{"names", "servers"},
			run: func(c *call) (map[string]any, error) {
				servers, err := c.servers("servers")
				if err != nil {
					return nil, err
				}
				if len(servers) < 2 {
					return nil, errors.New("give at least two servers; to compare what one server says to clients of different places use dns_compare_subnets")
				}
				return c.compare("-servers=" + strings.Join(servers, ","))
			},
		},
		{
			name: "dns_compare_subnets", title: "Compare by client subnet", group: "query", target: "names", ttl: 30 * time.Second, max: 5 * time.Minute,
			desc: "Asks one server as if by clients of different networks (EDNS Client Subnet) and shows where the answers differ. For CDN and GeoDNS: which address does each region get?",
			in: props{
				"names": argNames("domain names", 50), "server": argServer("server that uses ECS, best an authoritative one"),
				"subnets":      subnets(),
				"types":        argTypes("record types"),
				"no_recursion": mcp.Bool("RD=0, for authoritative servers"),
			},
			required: []string{"names", "server", "subnets"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				return c.compare("-servers="+srv, "-subnets="+strings.Join(c.strs("subnets"), ","))
			},
		},
		{
			name: "dns_snapshot", title: "Save answers", group: "query", target: "names", max: 5 * time.Minute, long: true,
			desc: "Saves what a server answers now, to compare later with dns_snapshot_compare. Take one before a change of zone, server or provider.",
			in: props{
				"names": argNames("domain names", 200), "server": argServer("server to ask; default: the resolver of this server"),
				"types": argTypes("record types; default A,AAAA,CNAME,MX,NS,TXT"), "no_recursion": mcp.Bool("RD=0, for authoritative servers"),
			},
			required: []string{"names"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				path, err := c.file("snapshot.json", nil)
				if err != nil {
					return nil, err
				}
				d, err := c.compare("-servers="+srv, "-save="+path)
				if err != nil {
					return nil, err
				}
				raw, err := os.ReadFile(path)
				if err != nil {
					return nil, err
				}
				var saved map[string]any
				if err := json.Unmarshal(raw, &saved); err != nil {
					return nil, err
				}
				d["snapshot"], d["server"], d["problem"] = saved, srv, false
				d["summary"] = fmt.Sprintf("saved; compare later with dns_snapshot_compare and snapshot_id %q", c.job.id)
				return d, nil
			},
		},
		{
			name: "dns_snapshot_compare", title: "Compare with saved answers", group: "query", target: "snapshot_id", max: 5 * time.Minute, long: true,
			desc: "Asks again the questions of a dns_snapshot and shows what changed since.",
			in: props{
				"snapshot_id": mcp.Str("result_id of a dns_snapshot").Max(40),
				"server":      argServer("server to ask; default: the one of the snapshot"),
				"check_ttl":   mcp.Bool("TTLs must be equal too"),
			},
			required: []string{"snapshot_id"},
			run: func(c *call) (map[string]any, error) {
				e, err := c.s.saved(c.ctx, c.who, c.str("snapshot_id"))
				if err != nil {
					return nil, err
				}
				o := decode(e)
				if o == nil || o.Data["snapshot"] == nil {
					return nil, errors.New("that is not the result of dns_snapshot")
				}
				srv := c.str("server")
				if srv == "" {
					srv, _ = o.Data["server"].(string)
				}
				if srv, err = c.server(srv); err != nil {
					return nil, err
				}
				path, err := c.file("snapshot.json", encode(o.Data["snapshot"]))
				if err != nil {
					return nil, err
				}
				d, err := c.compare("-servers="+srv, "-baseline="+path)
				if err == nil {
					d["snapshot_taken"] = o.Created
				}
				return d, err
			},
		},
		{
			name: "dns_propagation", title: "Propagation", group: "query", target: "name", max: 65 * time.Minute, long: true,
			desc: "Checks whether public resolvers around the world already give the current answer, which it reads from the zone's own servers (or takes from expect). " +
				"With wait_minutes it keeps checking until all have it. For a change that some users do not see.",
			in: props{
				"name": argName("domain name"), "type": argType("record type").Def("A"),
				"expect":       mcp.Strs("values that the answer must have; default: what the zone's own servers say", 20),
				"resolvers":    argServers("resolvers to ask instead of the built-in public list", 50),
				"wait_minutes": mcp.Int("keep checking for up to this long", 1, 60),
			},
			required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				list, err := c.servers("resolvers")
				if err != nil {
					return nil, err
				}
				flags := append(c.roots(), "-max-time=2m")
				for _, v := range c.strs("expect") {
					flags = append(flags, "-expect="+v)
				}
				if len(list) > 0 {
					flags = append(flags, "-resolvers="+strings.Join(list, ","))
				}
				if n := c.num("wait_minutes"); n > 0 {
					flags = append(flags, "-wait="+strconv.Itoa(n)+"m")
				}
				d, err := c.program("dns-propagation", flags, c.str("name"), c.str("type"))
				if err != nil {
					return nil, err
				}
				// With -wait there is an object for each round, and the last one tells.
				if rounds, ok := d["results"].([]any); ok && len(rounds) > 0 {
					if last, ok := rounds[len(rounds)-1].(map[string]any); ok {
						last["rounds"], last["exit_code"] = len(rounds), d["exit_code"]
						d = last
					}
				}
				n, _ := d["counts"].(map[string]any)
				d["problem"] = d["complete"] != true
				d["summary"] = fmt.Sprintf("current in %d resolvers, outdated in %d, failing in %d, no answer from %d", number(n["current"]), number(n["outdated"]), number(n["failing"]), number(n["unavailable"]))
				return d, nil
			},
		},
		{
			name: "dns_atlas", title: "RIPE Atlas measurement", group: "external", target: "name", max: 20 * time.Minute, long: true,
			desc: "Asks probes of RIPE Atlas in real networks around the world. It spends credits of the operator's account and tells the name to third parties, so it needs confirm=true, which you may only set after the user agreed. dns_global_check is free.",
			in: props{
				"name": argName("domain name"), "type": argType("record type").Def("A"),
				"probes":  mcp.Int("how many probes", 1, 50).Def(10),
				"from":    mcp.Strs("country codes or regions, such as BR, US or europe", 20),
				"expect":  mcp.Strs("values that the answer must have", 20),
				"confirm": mcp.Bool("the user accepts the cost, and that the name goes to third parties"),
			},
			required: []string{"name", "confirm"},
			run: func(c *call) (map[string]any, error) {
				if !c.yes("confirm") {
					return nil, errors.New("ask the user first: this spends credits of RIPE Atlas and shows the name to third parties; then call with confirm=true")
				}
				flags := append(c.roots(), "-yes", "-atlas="+strconv.Itoa(c.num("probes")))
				c.opt(&flags, "from", "atlas-from")
				for _, v := range c.strs("expect") {
					flags = append(flags, "-expect="+v)
				}
				file := c.s.cfg.AtlasKey
				if file == "" { // from the variable, which the programs do not get
					var err error
					if file, err = c.file("atlas.key", []byte(os.Getenv(atlasVar))); err != nil {
						return nil, err
					}
				}
				flags = append(flags, "-atlas-key-file="+file)
				return c.program("dns-propagation", flags, c.str("name"), c.str("type"))
			},
		},
	}
}

func subnets() *mcp.Schema {
	s := mcp.Strs("client networks; the first is the reference", 20).Eg("200.160.0.0/20", "2001:db8::/48")
	s.Items.Max(50).Match(`^[0-9a-fA-F:./]+$`)
	return s
}

// v4 adds the flag of the programs that would also use IPv6.
func (c *call) v4(flags *[]string) {
	if c.s.cfg.DNS.IPv4Only {
		*flags = append(*flags, "-4")
	}
}

func (c *call) compare(flags ...string) (map[string]any, error) {
	flags = append(flags, c.timeout())
	c.opt(&flags, "types", "types")
	c.opt(&flags, "no_recursion", "norecurse")
	c.opt(&flags, "check_ttl", "ttl")
	c.opt(&flags, "check_flags", "flags")
	d, err := c.program("dns-compare", flags, c.strs("names")...)
	if err == nil && d["different"] != nil {
		d["problem"] = number(d["different"]) > 0
		d["summary"] = fmt.Sprintf("%d of %d answers differ", number(d["different"]), number(d["compared"]))
	}
	return d, err
}

// faulty leaves in the checks of dns-query only the records with something to say, since
// the answer already has them all.
func faulty(d map[string]any) {
	list, _ := d["results"].([]any)
	for _, x := range list {
		r, _ := x.(map[string]any)
		checks, _ := r["checks"].([]any)
		if len(checks) == 0 {
			continue
		}
		bad := []any{}
		for _, y := range checks {
			c, _ := y.(map[string]any)
			if problems, _ := c["problems"].([]any); len(problems) > 0 {
				bad = append(bad, c)
			}
		}
		r["checks"], r["records_judged"] = bad, len(checks)
	}
}

// worst is the first problem of the record with the lowest score, below 100.
func worst(checks []any) (score int, detail string, failed bool) {
	score = 100
	for _, x := range checks {
		c, _ := x.(map[string]any)
		problems, _ := c["problems"].([]any)
		if n := number(c["score"]); n < score && len(problems) > 0 {
			p, _ := problems[0].(map[string]any)
			score, detail, failed = n, fmt.Sprint(p["detail"]), p["status"] == "FAIL"
		}
	}
	return score, detail, failed
}

// querySummary puts the answers of dns-query in a line.
func querySummary(d map[string]any) (string, bool) {
	list, _ := d["results"].([]any)
	parts, problem := []string{}, false
	for _, x := range list {
		r, _ := x.(map[string]any)
		if text, _ := r["error"].(string); text != "" {
			parts, problem = append(parts, fmt.Sprintf("%v: %s", r["type"], text)), true
			continue
		}
		answers, _ := r["answer"].([]any)
		rcode := fmt.Sprint(r["rcode"])
		problem = problem || rcode != "NOERROR" && rcode != "NXDOMAIN"
		text := fmt.Sprintf("%v: %s, %d records", r["type"], rcode, len(answers))
		checks, _ := r["checks"].([]any)
		if score, detail, failed := worst(checks); score < 100 {
			text += fmt.Sprintf(", one with a score of %d/100: %s", score, detail)
			problem = problem || failed
		}
		parts = append(parts, text)
	}
	return strings.Join(parts, "; "), problem
}
