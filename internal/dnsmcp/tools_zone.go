package dnsmcp

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/mcp"
)

func argProfile() *mcp.Schema {
	return mcp.Enum("use the checks and severities inspired by another suite", "zonemaster", "icann-rst")
}

func zoneTools() []*tool {
	return append([]*tool{
		{
			name: "dns_delegation", title: "Delegation check", group: "zone", target: "zone", ttl: 2 * time.Minute, max: 5 * time.Minute, long: true,
			desc: "Checks the delegation of a zone from the root: NS at the parent and at the zone, glue, lame servers, UDP and TCP, IPv6, serial differences, SOA timers and DS. " +
				"The first tool for a zone that does not resolve, or resolves only sometimes.",
			in:       props{"zone": argZone(), "profile": argProfile(), "root_server": argRoot()},
			required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				flags, err := c.from()
				if err != nil {
					return nil, err
				}
				flags = append(flags, "-strict")
				c.opt(&flags, "profile", "profile")
				c.v4(&flags)
				return c.program("dns-delegation", flags, c.str("zone"))
			},
		},
		{
			name: "dns_validate", title: "DNSSEC validation", group: "zone", target: "name", ttl: 2 * time.Minute, max: 5 * time.Minute, long: true,
			desc: "Follows the DNSSEC chain of trust from the root to an answer, and says whether it is secure, insecure (provably not signed) or bogus, at which zone and why. " +
				"Without server it asks the authoritative servers; with one, it also says whether that resolver validates.",
			in: props{
				"name": argName("domain name"), "types": argTypes("record types; default A"),
				"server":       argServer("resolver to judge instead of asking the authoritative servers"),
				"expires_days": mcp.Int("warn about signatures that end in less than this", 1, 365).Def(7),
				"root_server":  argRoot(), "trust_anchors": argAnchors(),
			},
			required: []string{"name"},
			run: func(c *call) (map[string]any, error) {
				flags, err := c.from()
				if err != nil {
					return nil, err
				}
				flags = append(flags, "-strict", "-max-time=4m30s", "-expires="+strconv.Itoa(c.num("expires_days"))+"d")
				if c.has("server") {
					srv, err := c.server(c.str("server"))
					if err != nil {
						return nil, err
					}
					flags = append(flags, "-server="+srv)
				}
				return c.program("dns-validate", flags, append([]string{c.str("name")}, c.strs("types")...)...)
			},
		},
		{
			name: "dns_dane", title: "DANE check", group: "zone", target: "services", ttl: 2 * time.Minute, max: 3 * time.Minute,
			desc: "Compares the TLS certificate of services with their TLSA records, and checks that these are signed. Speaks STARTTLS on ports 25 and 587.",
			in: props{
				"services": services(), "starttls": mcp.Enum("how to start TLS", "auto", "smtp", "none").Def("auto"),
				"timeout_s": mcp.Int("limit of each connection", 1, 30).Def(8),
			},
			required: []string{"services"},
			run: func(c *call) (map[string]any, error) {
				flags := []string{"-strict", "-max-time=2m30s", "-starttls=" + c.str("starttls")}
				for _, f := range c.roots() {
					if !strings.HasPrefix(f, "-timeout=") {
						flags = append(flags, f)
					}
				}
				flags = append(flags, "-timeout="+strconv.Itoa(c.num("timeout_s"))+"s")
				for _, s := range c.strs("services") {
					host := s[:strings.LastIndexByte(s, ':')]
					if err := c.reachable(host); err != nil {
						return nil, err
					}
					flags = append(flags, "-dane="+s)
				}
				return c.program("dns-validate", flags)
			},
		},
		{
			name: "dns_keys", title: "DNSSEC keys", group: "zone", target: "zone", ttl: 5 * time.Minute, max: 4 * time.Minute,
			desc: "Lists the DNSKEY of a zone with their tags, roles and algorithms, the DS at the parent and the DS to publish, CDS and the dates of the signatures. " +
				"Use it for a key rollover, or when dns_validate says that no DS matches. The zone \".\" is compared with IANA's trust anchors, or with trust_anchors: a key that the zone revoked is told.",
			in: props{"zone": argZone(), "server": argServer("resolver to ask instead of the authoritative servers"),
				"root_server": argRoot(), "trust_anchors": argAnchors()}, required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				flags, err := c.from()
				if err != nil {
					return nil, err
				}
				flags = append(flags, "-strict", "-max-time=3m30s")
				if c.has("server") {
					srv, err := c.server(c.str("server"))
					if err != nil {
						return nil, err
					}
					flags = append(flags, "-server="+srv)
				}
				return c.program("dns-keys", flags, c.str("zone"))
			},
		},
		{
			name: "dns_transfer", title: "Zone transfer", group: "zone", target: "zone", max: 4 * time.Minute, long: true,
			desc: "Copies a zone with AXFR, or its changes since a serial with IXFR. Servers normally refuse this to strangers; that one accepts it is itself a finding (dns_compliance reports it).",
			in: props{
				"zone": argZone(), "server": argServer("primary or secondary server; use dot:// for XFR over TLS"),
				"ixfr_serial": mcp.Num("serial since which to get the changes", 0, 4294967295),
				"tsig_key":    mcp.Str("name of a TSIG key in the configuration of this server").Max(100),
			},
			required: []string{"zone", "server"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				flags := []string{"-timeout=10s"}
				if err := c.key(&flags); err != nil {
					return nil, err
				}
				kind := "AXFR"
				if v, ok := c.args["ixfr_serial"].(float64); ok {
					kind = "IXFR=" + strconv.FormatFloat(v, 'f', 0, 64)
				}
				d, err := c.program("dns-query", flags, "@"+srv, c.str("zone"), kind)
				if err != nil {
					return nil, err
				}
				if why, _ := d["error"].(string); why != "" {
					d["problem"], d["summary"] = c.str("tsig_key") != "", why
					if !d["problem"].(bool) {
						d["summary"] = why + "; that is right, if this address should not copy the zone"
					}
					return d, nil
				}
				list, _ := d["records"].([]any)
				d["summary"] = fmt.Sprintf("%d records copied, serial %d", len(list), number(d["serial"]))
				if c.str("tsig_key") == "" {
					d["summary"] = d["summary"].(string) + ", without a key: if this address is a stranger to the server, anyone can read the whole zone"
				}
				return d, nil
			},
		},
		{
			name: "dns_zonecheck", title: "Zone file check", group: "zone", target: "zone", max: 6 * time.Minute, long: true,
			desc: "Checks a whole zone from its text, a file or a transfer: syntax, NS, glue, CNAME conflicts, targets, wildcards, timers, the content of each record (SPF, DMARC, CAA, TLSA, SSHFP, HTTPS...), with a score from 0 to 100 by record, and every DNSSEC signature. " +
				"With live=true it also compares the zone with its servers and parent. Use it before publishing a zone.",
			in: props{
				"zone": argZone(), "text": mcp.Str("content of the zone file").Max(8 << 20),
				"file":         mcp.Str("file in the directory that the operator opened").Max(500),
				"axfr_server":  argServer("server to copy the zone from"),
				"tsig_key":     mcp.Str("name of a TSIG key in the configuration, for the transfer").Max(100),
				"live":         mcp.Bool("compare with the servers of the zone, its parent and its delegations"),
				"expires_days": mcp.Int("warn about signatures that end in less than this", 1, 365).Def(7),
			},
			required: []string{"zone"},
			run: func(c *call) (map[string]any, error) {
				flags := []string{"-strict", "-no-include", "-expires=" + strconv.Itoa(c.num("expires_days")) + "d"}
				words := []string{c.str("zone")}
				if c.yes("live") {
					flags = append(append(flags, c.roots()...), "-live", "-max-time=5m")
				}
				if c.str("axfr_server") != "" {
					if c.has("text") || c.has("file") {
						return nil, errors.New("give only one of text, file and axfr_server")
					}
					srv, err := c.server(c.str("axfr_server"))
					if err != nil {
						return nil, err
					}
					flags = append(flags, "-axfr="+srv)
					if err := c.key(&flags); err != nil {
						return nil, err
					}
				} else {
					path, err := c.input("text", "file", "zone")
					if err != nil {
						return nil, err
					}
					words = append(words, path)
				}
				return c.program("dns-zonecheck", flags, words...)
			},
		},
		{
			name: "dns_record_check", title: "Record check", group: "reference", target: "record", local: true,
			desc: `Checks the syntax and the content of one record as in a zone file (SPF, DMARC, DKIM, CAA, TLSA, SSHFP, HTTPS, NAPTR and others), such as "www.example.com. 300 IN A 192.0.2.1", gives it a score from 0 to 100, and shows its canonical and generic (RFC 3597) forms.`,
			in:   props{"record": mcp.Str("the record: name, TTL, type and data").Max(70000).Match(`^[^\-]`)}, required: []string{"record"},
			run: func(c *call) (map[string]any, error) {
				d, err := c.program("dns-zonecheck", []string{"-record=" + c.str("record")})
				if err != nil {
					return nil, err
				}
				if why, _ := d["error"].(string); why != "" {
					d["problem"], d["summary"] = true, "not valid: "+why
				} else {
					list, _ := d["problems"].([]any)
					d["problem"] = false
					d["summary"] = fmt.Sprintf("valid: %v", d["record"])
					for _, x := range list {
						if p, _ := x.(map[string]any); p["status"] == "FAIL" || p["status"] == "WARN" {
							d["problem"] = true
							d["summary"] = fmt.Sprintf("it can be read, but has a score of %d/100: %v", number(d["score"]), p["detail"])
							break
						}
					}
				}
				return d, nil
			},
		},
	}, analysisTools()...)
}

func services() *mcp.Schema {
	s := mcp.Strs("services, as host:port", 10).Eg("mail.example.com:25")
	s.Items.Max(260).Match(`^[^\s\-][^\s]*:[0-9]{1,5}$`)
	return s
}
