package dnsmcp

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/mcp"
)

func serverTools() []*tool {
	return append([]*tool{
		{
			name: "dns_compliance", title: "Server compliance", group: "server", target: "server", ttl: 5 * time.Minute, max: 8 * time.Minute, long: true,
			desc: "Tests one DNS server against the RFCs, with about 40 checks: UDP, TCP, DoT and DoH, EDNS and its errors, cookies, truncation, negative answers, DNSSEC, open recursion, open zone transfer, amplification and version disclosure. Gives a score and the latency of each transport.",
			in: props{
				"server": argServer("server to test, only host[:port]"), "names": argNames("names that it resolves, or zones that it serves", 5),
				"types":        argTypes("record types to test; default all"),
				"foreign_name": argName("name that the server does not serve, to test whether it resolves for anyone"),
				"doh_url":      mcp.Str("DoH endpoint, if not https://<server>/dns-query").Max(300).Match(`^https://`),
				"tls_name":     mcp.Str("name in the TLS certificate").Max(255), "insecure": mcp.Bool("accept any TLS certificate"),
				"dot_port": mcp.Int("port of DNS over TLS, if not 853", 1, 65535), "profile": argProfile(),
			},
			required: []string{"server", "names"},
			run: func(c *call) (map[string]any, error) {
				host, port, err := client.ParseServer(c.str("server"), 53)
				if err != nil {
					return nil, err
				}
				if strings.Contains(c.str("server"), "://") {
					return nil, errors.New("give only the host and the port: every transport is tested")
				}
				if err := c.reachable(host); err != nil {
					return nil, err
				}
				flags := []string{"-strict", c.timeout(), "-port=" + strconv.Itoa(port)}
				c.opt(&flags, "types", "types")
				c.opt(&flags, "foreign_name", "open-resolver-name")
				c.opt(&flags, "doh_url", "doh-url")
				c.opt(&flags, "dot_port", "tls-port")
				c.opt(&flags, "tls_name", "tls-server-name")
				c.opt(&flags, "tls_name", "doh-server-name")
				c.opt(&flags, "insecure", "insecure")
				c.opt(&flags, "profile", "profile")
				d, err := c.program("dns-compliance", flags, append([]string{host}, c.strs("names")...)...)
				if err != nil {
					return nil, err
				}
				_, text := verdict(&outcome{Data: d})
				if d["score"] != nil {
					text = fmt.Sprintf("score %v/100; %s", d["score"], text)
				}
				d["totals"] = d["summary"]
				d["summary"], d["problem"] = text, number(d["exit_code"]) != 0
				return d, nil
			},
		},
	}, resolverTools()...)
}

func captureTools() []*tool {
	view := func(more props) props {
		p := props{
			"ports":  mcp.Str("DNS ports in the capture, separated by commas; default 53").Max(100).Match(`^[0-9]+(,[0-9]+)*$`),
			"filter": mcp.Enum("count only one kind", "a-for-a", "nxdomain", "qtype-any", "refused", "rfc1918-ptr", "servfail", "unknown-tlds"),
			"host":   mcp.Str("only messages from or to this address or network").Max(50).Match(`^[0-9a-fA-F:./]+$`),
			"name":   argName("only this name and those below it"), "type": argType("only questions of this type"),
			"tables":    mcp.Strs("tables to return: types, rcodes, opcodes, transports, clients, servers, names, client_names, flows, sizes, suspects; default all", 11),
			"levels":    mcp.Int("labels of the names to tell apart; 0 is the whole name", 0, 10).Def(2),
			"top":       mcp.Int("lines of each table", 1, 200).Def(10),
			"anonymize": mcp.Bool("show only the /24 or /48 of the clients"),
		}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	flags := func(c *call) []string {
		out := []string{}
		for _, k := range []string{"filter", "host", "name", "type", "tables", "levels", "top", "anonymize", "ports"} {
			c.opt(&out, k, k)
		}
		return out
	}
	source := props{
		"content_base64": mcp.Str("the capture in base64: pcap, pcapng or dnstap").Max(12 << 20),
		"file":           mcp.Str("file in the directory that the operator opened").Max(500),
	}
	open := func(c *call) (string, error) {
		if s := c.str("content_base64"); s != "" {
			raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
			if err != nil {
				return "", errors.New("content_base64 is not valid base64")
			}
			return c.file("capture", raw)
		}
		return c.input("content_base64", "file", "capture")
	}
	return []*tool{
		{
			name: "dns_capture", title: "Capture analysis", group: "capture", max: 5 * time.Minute, long: true, local: true,
			desc: "Reads the DNS traffic of a capture and returns tables of names, types, RCODEs, clients, servers, latency, lost queries, and how many questions make no sense (unknown TLD, address of an address, PTR of private networks, type ANY). For \"why is the resolver slow or flooded?\".",
			in:   view(source),
			run: func(c *call) (map[string]any, error) {
				path, err := open(c)
				if err != nil {
					return nil, err
				}
				return c.program("dns-capture", flags(c), path)
			},
		},
		{
			name: "dns_capture_live", title: "Live capture", group: "local", max: 11 * time.Minute, long: true, local: true,
			desc: "Captures the DNS traffic of this server's own interface for some time and returns the same tables as dns_capture. Linux only, and the server needs CAP_NET_RAW.",
			in: view(props{
				"interface": mcp.Str("network interface; any is every one").Max(30).Match(`^[A-Za-z0-9._:\-]+$`).Def("any"),
				"seconds":   mcp.Int("for how long", 1, 600).Def(30),
			}),
			run: func(c *call) (map[string]any, error) {
				return c.program("dns-capture", append(flags(c), "-i="+c.str("interface"), "-duration="+strconv.Itoa(c.num("seconds"))+"s"))
			},
		},
		{
			name: "dns_replay", title: "Replay a capture", group: "load", target: "servers", max: 65 * time.Minute, long: true, writes: true,
			desc: "Sends the queries of a capture again and compares the answers with the captured ones or, with two servers, with those of the first. For testing a new server with real traffic. The names in the capture are shown to these servers. Outside private networks it needs the operator's permission and confirm=true.",
			in: props{
				"content_base64": source["content_base64"], "file": source["file"],
				"servers":         argServers("servers to send to", 5),
				"max_queries":     mcp.Int("different queries to send", 1, 100000).Def(1000),
				"qps":             mcp.Int("queries per second to each server", 1, 1000).Def(20),
				"duration_s":      mcp.Int("stop after this long", 1, 3600).Def(300),
				"captured_server": mcp.Str("take only the traffic of this server or network in the capture").Max(50).Match(`^[0-9a-fA-F:./]+$`),
				"confirm":         mcp.Bool("the user has permission to send these queries to servers outside private networks"),
			},
			required: []string{"servers"},
			run: func(c *call) (map[string]any, error) {
				servers, err := c.servers("servers")
				if err != nil {
					return nil, err
				}
				path, err := open(c)
				if err != nil {
					return nil, err
				}
				flags := []string{c.timeout(), "-replay=" + path, "-servers=" + strings.Join(servers, ","), "-replay-duration=" + strconv.Itoa(c.num("duration_s")) + "s"}
				c.opt(&flags, "max_queries", "replay-max")
				c.opt(&flags, "qps", "replay-qps")
				c.opt(&flags, "captured_server", "replay-server")
				if err := c.loadable(&flags); err != nil {
					return nil, err
				}
				return c.program("dns-compare", flags)
			},
		},
		{
			name: "dns_mdns", title: "Multicast DNS", group: "local", max: 3 * time.Minute, long: true,
			desc: "Finds services and names on the local network of this server with multicast DNS (Bonjour, printers, Chromecast).",
			in: props{
				"services": mcp.Strs("types of service, such as _ipp._tcp; default: every one", 10),
				"name":     argName("name to ask for, or an address"), "types": argTypes("record types for the name"),
				"wait_s": mcp.Int("how long to wait for answers", 1, 15).Def(2),
			},
			run: func(c *call) (map[string]any, error) {
				flags := []string{"-wait=" + strconv.Itoa(c.num("wait_s")) + "s"}
				for _, s := range c.strs("services") {
					flags = append(flags, "-service="+s)
				}
				words := []string{}
				if c.has("name") {
					words = append([]string{c.str("name")}, c.strs("types")...)
				}
				return c.program("dns-mdns", flags, words...)
			},
		},
	}
}

func monitorTools() []*tool {
	target := props{
		"server":    argServer("server to watch, only host[:port]"),
		"names":     argNames("names to resolve, or zones served with kind=authoritative", 50),
		"kind":      mcp.Enum("what the server is", "recursive", "authoritative").Def("recursive"),
		"transport": mcp.Enum("transport", "udp", "tcp", "dot", "doh").Def("udp"),
		"record":    argType("record type to ask"), "max_latency_ms": mcp.Int("treat slower answers as failures", 1, 10000),
		"expect":       mcp.Strs("values that the answer to every name must have, such as an address; only with kind=recursive", 50),
		"expect_exact": mcp.Bool("a value that is not in expect is a failure too: notices what someone added by mistake or in an attack"),
	}
	flags := func(c *call) ([]string, []string, error) {
		srv := c.str("server")
		if strings.Contains(srv, "://") {
			return nil, nil, errors.New("give only the host and the port, and choose the transport in transport")
		}
		host, _, err := client.ParseServer(srv, 53)
		if err != nil {
			return nil, nil, err
		}
		if err := c.reachable(host); err != nil {
			return nil, nil, err
		}
		out := []string{"-kind=" + c.str("kind"), "-transport=" + c.str("transport")}
		c.opt(&out, "record", "record")
		c.opt(&out, "expect_exact", "expect-exact")
		for _, v := range c.strs("expect") {
			out = append(out, "-expect="+v)
		}
		if n := c.num("max_latency_ms"); n > 0 {
			out = append(out, "-max-latency="+strconv.Itoa(n)+"ms")
		}
		return out, append([]string{srv}, c.strs("names")...), nil
	}
	with := func(more props) props {
		p := props{}
		for k, v := range target {
			p[k] = v
		}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	return []*tool{
		{
			name: "dns_probe", title: "Probe once", group: "monitor", target: "server",
			desc: "Asks a server for several names once and says which fail and how long each took. With expect, also whether the answer is the right one. A quick health check.",
			in:   with(nil), required: []string{"server", "names"},
			run: func(c *call) (map[string]any, error) {
				f, words, err := flags(c)
				if err != nil {
					return nil, err
				}
				d, err := c.program("dns-monitor", append(f, "-once", c.timeout()), words...)
				if err != nil {
					return nil, err
				}
				if _, ok := d["results"]; !ok { // a single name is a single object
					d = map[string]any{"results": []any{d}, "exit_code": d["exit_code"]}
				}
				bad := 0
				list, _ := d["results"].([]any)
				for _, x := range list {
					if r, _ := x.(map[string]any); r["ok"] != true {
						bad++
					}
				}
				d["problem"], d["summary"] = bad > 0, fmt.Sprintf("%d of %d probes failed", bad, len(list))
				return d, nil
			},
		},
		{
			name: "dns_monitor", title: "Watch a server", group: "monitor", target: "server", forever: true,
			desc: "Watches a server in the background until dns_job_cancel, and records when it fails and recovers, or when an answer is not the one in expect. Returns a job_id; read the events with dns_job_get. It survives a restart of this server when there is a database.",
			in: with(props{
				"interval_s":  mcp.Int("time between probes", 5, 3600).Def(30),
				"failures":    mcp.Int("failures in a row before it is reported", 1, 10).Def(2),
				"every_probe": mcp.Bool("record every probe, not only the changes"),
			}),
			required: []string{"server", "names"},
			run: func(c *call) (map[string]any, error) {
				f, words, err := flags(c)
				if err != nil {
					return nil, err
				}
				f = append(f, "-interval="+strconv.Itoa(c.num("interval_s"))+"s", "-failures="+strconv.Itoa(c.num("failures")))
				c.opt(&f, "every_probe", "verbose")
				c.say("watching %s", words[0])
				n := 0
				err = c.watch("dns-monitor", func(line json.RawMessage) { n++; c.event(line) }, f, words...)
				if err != nil {
					return nil, err
				}
				return map[string]any{"summary": fmt.Sprintf("watched %s and recorded %d events; dns_job_get has them", words[0], n)}, nil
			},
		},
		{
			name: "dns_mock", title: "Mock server", group: "lab", forever: true, local: true,
			desc: "Starts a DNS server for tests on 127.0.0.1 of the machine of this server (UDP, TCP, DoT, DoH), able to misbehave on purpose, until dns_job_cancel. The first event has its addresses. For learning, and for testing the other tools. " +
				"With lab=true it is instead a whole Internet in small (not on macOS): a root, a TLD and 17 zones, good and broken, for dns_delegation, dns_validate, dns_keys and dns_trace with root_server and trust_anchors.",
			in: props{
				"zone":          argName("zone that it serves").Def("example.test"),
				"faults":        mcp.Strs("ways to misbehave: drop=50, delay=200ms, servfail, refused, truncate, oversize, wrong-id, no-edns, reject-edns, badvers, unknown-option, unknown-flag, echo-flags, always-opt, clear-do, refuse-tcp", 16),
				"lab":           mcp.Bool("the lab of zones instead of one zone; its root is 127.0.0.1:5533, and the event with line=summary has its trust anchors"),
				"root_rollover": mcp.Bool("with lab: a root with a new key and the old one revoked, as that of the Internet from 11 January 2027; to rehearse it"),
			},
			run: func(c *call) (map[string]any, error) {
				f := []string{"-host=127.0.0.1", "-zone=" + c.str("zone")}
				for _, v := range c.strs("faults") {
					if v == "open-resolver" {
						return nil, errors.New("the fault open-resolver is not offered here")
					}
				}
				c.opt(&f, "faults", "fault")
				c.opt(&f, "lab", "lab")
				c.opt(&f, "root_rollover", "root-rollover")
				if c.yes("lab") {
					c.say("serving the lab")
				} else {
					c.say("serving %s", c.str("zone"))
				}
				if err := c.watch("dns-mock", c.event, f); err != nil {
					return nil, err
				}
				return map[string]any{"summary": "the server ended"}, nil
			},
		},
	}
}

func loadTools() []*tool {
	confirm := func() *mcp.Schema {
		return mcp.Bool("the user has permission to test this server outside private networks; the operator must allow it too")
	}
	const only = " Only for servers that the user runs or may test. Outside private networks it needs the operator's permission (allow_public_load) and confirm=true."
	return []*tool{
		{
			name: "dns_bench", title: "Load measurement", group: "load", target: "server", max: 62 * time.Minute, long: true, writes: true,
			desc: "Sends queries at a fixed rate and measures latency percentiles and loss, or, with ramp_steps, finds the rate that the server holds." + only,
			in: props{
				"server": argServer("server to load"), "names": argNames("names to ask", 1000), "types": argTypes("record types; default A"),
				"qps": mcp.Int("queries per second", 1, 50000).Def(100), "duration_s": mcp.Int("how long to send", 1, 3600).Def(10),
				"ramp_steps": mcp.Int("rise to qps in this many steps, and stop at the first that loses too much", 2, 100),
				"max_loss":   mcp.Num("percentage of lost queries that is a failure", 0, 100), "no_recursion": mcp.Bool("RD=0, for authoritative servers"),
				"dnssec": mcp.Bool("ask for signatures"), "confirm": confirm(),
			},
			required: []string{"server", "names"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				f := []string{"-duration=" + strconv.Itoa(c.num("duration_s")) + "s"}
				for a, n := range map[string]string{"types": "types", "qps": "qps", "ramp_steps": "ramp", "max_loss": "max-loss", "no_recursion": "norecurse", "dnssec": "dnssec"} {
					c.opt(&f, a, n)
				}
				if err := c.loadable(&f); err != nil {
					return nil, err
				}
				d, err := c.program("dns-bench", f, append([]string{srv}, c.strs("names")...)...)
				return loadSummary(d), err
			},
		},
		{
			name: "dns_resolver_burn", title: "Resolver stress", group: "load", target: "server", max: 32 * time.Minute, long: true, writes: true,
			desc: "Stresses a recursive resolver with a traffic profile: water-torture (random subdomains), cache-miss, nxdomain-storm, dnssec-cpu and others. It stops by itself when the server suffers too much." + only,
			in: props{
				"server": argServer("resolver to stress"), "names": argNames("domains to use, that the user owns", 1000),
				"profile": mcp.Enum("traffic", "classic", "water-torture", "cache-hit", "cache-miss", "nxdomain-storm", "amp-heavy", "dnssec-cpu", "mixed-chaos").Def("classic"),
				"wave":    mcp.Enum("shape of the rate", "flat", "ramp", "burst", "sine", "sawtooth").Def("flat"),
				"qps":     mcp.Int("queries per second", 1, 100000).Def(1000), "duration_s": mcp.Int("how long to send", 1, 1800).Def(10),
				"stop_on_loss":       mcp.Num("stop above this percentage of loss", 1, 100).Def(50),
				"stop_on_latency_ms": mcp.Int("stop above this p99", 1, 60000), "confirm": confirm(),
			},
			required: []string{"server", "names"},
			run: func(c *call) (map[string]any, error) {
				srv, err := c.server(c.str("server"))
				if err != nil {
					return nil, err
				}
				f := []string{"-duration=" + strconv.Itoa(c.num("duration_s")) + "s", "-canary=1s"}
				for a, n := range map[string]string{"profile": "profile", "wave": "wave", "qps": "qps", "stop_on_loss": "stop-on-loss"} {
					c.opt(&f, a, n)
				}
				if n := c.num("stop_on_latency_ms"); n > 0 {
					f = append(f, "-stop-on-latency="+strconv.Itoa(n)+"ms")
				}
				if err := c.loadable(&f); err != nil {
					return nil, err
				}
				d, err := c.program("dns-resolver-burn", f, append([]string{srv}, c.strs("names")...)...)
				return loadSummary(d), err
			},
		},
		{
			name: "dns_amp_scan", title: "Amplification scan", group: "load", target: "targets", max: 62 * time.Minute, long: true, writes: true,
			desc: "Looks in a network for DNS servers that resolve for anyone, or whose answers are much larger than the questions, as attackers of others would use." + only,
			in: props{
				"targets": targets(), "zones": argNames("zones that the servers host, to measure their answers", 5),
				"mdns": mcp.Bool("also ask for multicast DNS"), "min_factor": mcp.Num("times the question from which an answer is a problem", 1, 1000),
				"rate": mcp.Int("queries per second in all", 1, 200).Def(50), "confirm": confirm(),
			},
			required: []string{"targets"},
			run: func(c *call) (map[string]any, error) {
				f := []string{"-strict", c.timeout()}
				for a, n := range map[string]string{"mdns": "mdns", "min_factor": "min-factor", "rate": "rate"} {
					c.opt(&f, a, n)
				}
				for _, z := range c.strs("zones") {
					f = append(f, "-zone="+z)
				}
				if err := c.loadable(&f); err != nil {
					return nil, err
				}
				if err := c.closed(c.strs("targets")); err != nil {
					return nil, err
				}
				d, err := c.program("dns-amp-scan", f, c.strs("targets")...)
				if err == nil {
					d["problem"] = number(d["vulnerable"]) > 0
					d["summary"] = fmt.Sprintf("%d vulnerable, %d with warnings, %d protected, %d silent, of %d addresses",
						number(d["vulnerable"]), number(d["warnings"]), number(d["protected"]), number(d["silent"]), number(d["addresses"]))
				}
				return d, err
			},
		},
	}
}

func targets() *mcp.Schema {
	s := mcp.Strs("addresses or networks, such as 192.168.0.0/24", 50)
	s.Items.Max(50).Match(`^[0-9a-fA-F:./]+$`)
	return s
}

// closed refuses networks that have an address that the operator closed.
func (c *call) closed(list []string) error {
	for _, t := range list {
		refused := false
		if a, err := netip.ParseAddr(t); err == nil {
			refused = c.s.cfg.denied(a)
		} else if n, err := netip.ParsePrefix(t); err == nil {
			refused = c.s.cfg.denied(n.Addr())
			for _, d := range c.s.cfg.deny {
				refused = refused || d.Overlaps(n.Masked())
			}
		}
		if refused {
			return fmt.Errorf("the operator of this server does not let the tools reach %s", t)
		}
	}
	return nil
}

func loadSummary(d map[string]any) map[string]any {
	if d == nil {
		return nil
	}
	lat, _ := d["latency_ms"].(map[string]any)
	d["problem"] = number(d["exit_code"]) != 0
	d["summary"] = fmt.Sprintf("%v of %v answered, %v%% lost, p50 %v ms, p99 %v ms", d["answered"], d["sent"], d["loss_percent"], lat["p50"], lat["p99"])
	return d
}

// findResult returns the result of a check in a report.
func findResult(d map[string]any, id string) (map[string]any, bool) {
	list, _ := d["results"].([]any)
	for _, x := range list {
		if r, _ := x.(map[string]any); r["id"] == id {
			return r, true
		}
	}
	return nil, false
}

func writeTools() []*tool {
	where := func(more props) props {
		p := props{
			"server": argServer("primary server of the zone"), "zone": argZone(),
			"tsig_key": mcp.Str("name of a TSIG key in the configuration of this server").Max(100),
		}
		for k, v := range more {
			p[k] = v
		}
		return p
	}
	change := func(c *call, f []string) (map[string]any, error) {
		srv, err := c.server(c.str("server"))
		if err != nil {
			return nil, err
		}
		f = append(f, c.timeout())
		if err := c.key(&f); err != nil {
			return nil, err
		}
		return c.program("dns-update", f, srv, c.str("zone"))
	}
	return []*tool{
		{
			name: "dns_update_check", title: "Are updates accepted?", group: "zone", target: "zone",
			desc: "Says whether a server accepts dynamic updates of a zone from here, without changing anything. Accepting them without a key is a serious hole.",
			in:   where(nil), required: []string{"server", "zone"},
			run: func(c *call) (map[string]any, error) {
				d, err := change(c, []string{"-strict"})
				if err != nil {
					return nil, err
				}
				accepted, _ := findResult(d, "update.accepted")
				status, _ := accepted["status"].(string)
				why, _ := accepted["detail"].(string)
				signed := c.str("tsig_key") != ""
				open, _ := findResult(d, "update.unsigned")
				refused := strings.Contains(why, "REFUSED") || strings.Contains(why, "NOTAUTH")
				// With a key it should work, and without one it should not.
				switch {
				case signed && open["status"] == "WARN" || !signed && status == "PASS":
					d["problem"], d["summary"] = true, "the server accepts updates WITHOUT A KEY from this address: whoever can send from it, or forge it, changes the zone"
				case signed:
					d["problem"], d["summary"] = status == "FAIL", "with the key: "+why
				case status == "FAIL" && refused:
					d["problem"], d["summary"] = false, "it refuses updates without a key, as it should: "+why
					d["results"] = []any{}
				case status == "FAIL":
					d["problem"], d["summary"] = false, "no conclusion: "+why
				default:
					d["problem"], d["summary"] = true, why
				}
				return d, nil
			},
		},
		{
			name: "dns_update", title: "Change a zone", group: "write", target: "zone", writes: true,
			desc: "Changes a zone with a dynamic update (RFC 2136). Show the user exactly what will change and get their consent before you call it with confirm=true. Use require to make sure that nothing changed meanwhile.",
			in: where(props{
				"add":     mcp.Strs(`records to add, as "www.example.com 300 A 192.0.2.80"`, 100),
				"delete":  mcp.Strs(`what to remove, as "name [TYPE [data]]"`, 100),
				"require": mcp.Strs(`what must exist, as "name [TYPE [data]]", or must not: "!name [TYPE]"`, 100),
				"confirm": mcp.Bool("the user saw these changes and agreed"),
			}),
			required: []string{"server", "zone", "confirm"},
			run: func(c *call) (map[string]any, error) {
				if !c.yes("confirm") {
					return nil, errors.New("show the user what will change and ask first; then call with confirm=true")
				}
				f := []string{}
				for _, k := range []string{"add", "delete", "require"} {
					for _, v := range c.strs(k) {
						f = append(f, "-"+k+"="+v)
					}
				}
				if len(c.strs("add"))+len(c.strs("delete")) == 0 {
					return nil, errors.New("give records to add or to delete")
				}
				return change(c, f)
			},
		},
	}
}
