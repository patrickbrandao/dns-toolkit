// Package dnsquery is the program dns-query. It is a package so that dns-mcp can run it too.
package dnsquery

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
	"dnstoolkit/internal/transfer"
	"dnstoolkit/internal/tsig"
	"dnstoolkit/internal/version"
	"dnstoolkit/internal/zonefile"
)

const prog = "dns-query"

const usage = `
  %s [flags] [@server] <name> [type...]
  %s [flags] [@server] <address>            reverse lookup
  %s [flags] [@server] <zone> AXFR          or IXFR=<serial>
  %s [flags] [@server] -file <file>

  The server is host[:port], tcp://host, dot://host or https://host/dns-query;
  without one, the system's is used.

Examples:
  %s example.com
  %s @1.1.1.1 example.com MX TXT
  %s -dnssec -nsid -norecurse @192.0.2.53 example.com SOA
  %s -subnet 200.160.0.0/20 @8.8.8.8 www.example.com
  %s -tsig-file key.conf @192.0.2.53 example.com AXFR
  %s -opcode notify @192.0.2.54 example.com SOA
  %s -check @1.1.1.1 example.com TXT CAA HTTPS
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// question is a name and a type, plus the serial for IXFR.
type question struct {
	name   string
	typ    uint16
	serial uint32
}

// run returns 0 when every question had a valid answer, whatever its RCODE; 1
// when one had not, -expect-rcode was not met, or -strict and a record has a problem; and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "DNS query with full control", usage, stdout, stderr)
	a.StrictFlag()
	conn := a.ConnFlags(3 * time.Second)
	a.KeyFlags(conn)
	var options cli.List
	a.Var(&options, "opt", "send an EDNS option, as code or code:hex; may be repeated")
	var (
		file      = a.String("file", "", `file with one name per line, optionally followed by types ("-" = stdin)`)
		class     = a.String("class", "IN", "query class: IN, CH, HS, ANY or CLASSnnn")
		opcode    = a.String("opcode", "QUERY", "QUERY, STATUS, NOTIFY or a number")
		noRecurse = a.Bool("norecurse", false, "do not ask for recursion (RD=0)")
		ad        = a.Bool("ad", false, "set AD, to learn whether the server validated the answer")
		cd        = a.Bool("cd", false, "set CD, to get answers that fail DNSSEC validation")
		aa        = a.Bool("aa", false, "set AA in the query")
		zflag     = a.Bool("z", false, "set the reserved header bit")
		dnssec    = a.Bool("dnssec", false, "ask for DNSSEC records (DO=1)")
		noEDNS    = a.Bool("noedns", false, "do not send an OPT record")
		ednsVer   = a.Uint("edns", 0, "EDNS version")
		bufsize   = a.Uint("bufsize", 1232, "UDP size to advertise")
		subnet    = a.String("subnet", "", "client subnet to send (ECS), as an address or prefix")
		nsid      = a.Bool("nsid", false, "ask for the server's identifier")
		cookie    = a.String("cookie", "", `send a DNS cookie in hexadecimal ("new" = a random client cookie)`)
		expire    = a.Bool("expire", false, "ask for the zone's expire timer")
		keepalive = a.Bool("keepalive", false, "ask how long the server keeps an idle TCP connection")
		padding   = a.Uint("padding", 0, "pad the query to a multiple of this many bytes")
		caseMix   = a.Bool("0x20", false, "send the name in mixed case and require it back")
		tries     = a.Int("tries", 2, "attempts over UDP")
		ignoreTC  = a.Bool("ignore-tc", false, "do not repeat truncated answers over TCP")
		dohGet    = a.Bool("doh-get", false, "use GET instead of POST with DoH")
		parallel  = a.Int("parallel", 1, "questions in flight")
		pipeline  = a.Bool("pipeline", false, "send every question at once over one connection (tcp:// or dot://)")
		short     = a.Bool("short", false, "print only the data of the answers")
		judge     = a.Bool("check", false, "judge the content of the records of the answers, and give each a score from 0 to 100")
		showHex   = a.Bool("hex", false, "print the bytes of the answer")
		expect    = a.String("expect-rcode", "", "exit 1 unless every answer has this RCODE, such as NOERROR")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}

	server := ""
	var words []string
	for _, w := range a.Args() {
		if strings.HasPrefix(w, "@") {
			if server != "" {
				return a.Fail("more than one server")
			}
			server = w[1:]
			continue
		}
		words = append(words, w)
	}
	var err error
	if server == "" {
		var others []string
		if server, others, err = cli.SystemServer(); err != nil {
			return a.Fail("%v", err)
		}
		if len(others) > 0 && !*short {
			fmt.Fprintln(stderr, "note:", cli.NotAsked(server, others))
		}
	}
	srv, err := conn.Server(server)
	if err != nil {
		return a.Fail("%v", err)
	}
	key, err := conn.Key()
	if err != nil {
		return a.Fail("%v", err)
	}
	op, ok := query.OpcodeByName(*opcode)
	cls, okClass := dnsmsg.ClassByName(strings.ToUpper(*class))
	switch {
	case !ok:
		return a.Fail("unknown opcode %q", *opcode)
	case op == dnsmsg.OpcodeUpdate:
		return a.Fail("use dns-update to send updates")
	case !okClass:
		return a.Fail("unknown class %q", *class)
	case *judge && *short:
		return a.Fail("-check does not go with -short")
	case a.Strict() && !*judge:
		return a.Fail("-strict is for the problems that -check finds")
	case *tries < 1 || *tries > 10:
		return a.Fail("-tries must be between 1 and 10")
	case *parallel < 1 || *parallel > 256:
		return a.Fail("-parallel must be between 1 and 256")
	case *bufsize > 65535 || *padding > 4096 || *ednsVer > 255:
		return a.Fail("-bufsize, -padding or -edns is too large")
	}
	base := query.Query{Class: cls, Opcode: op, NoEDNS: *noEDNS, Key: key, PadTo: int(*padding)}
	base.OPT = dnsmsg.OPTInfo{UDPSize: uint16(*bufsize), Version: uint8(*ednsVer), DO: *dnssec}
	for _, f := range []struct {
		on  bool
		bit uint16
	}{{!*noRecurse && op == dnsmsg.OpcodeQuery, dnsmsg.FlagRD}, {*ad, dnsmsg.FlagAD}, {*cd, dnsmsg.FlagCD},
		{*aa || op == dnsmsg.OpcodeNotify, dnsmsg.FlagAA}, {*zflag, 0x40}} {
		if f.on {
			base.Flags |= f.bit
		}
	}
	if base.OPT.Options, err = ednsOptions(options, *subnet, *cookie, *nsid, *expire, *keepalive); err != nil {
		return a.Fail("%v", err)
	}
	if *noEDNS && (len(base.OPT.Options) > 0 || *dnssec || *padding > 0) {
		return a.Fail("-noedns cannot be combined with EDNS options")
	}

	var questions []question
	if len(words) > 0 {
		if questions, err = parse(words); err != nil {
			return a.Fail("%v", err)
		}
	}
	if *file != "" {
		lines, err := cli.ReadLines(*file)
		if err != nil {
			return a.Fail("%v", err)
		}
		for _, l := range lines {
			l, _, _ = strings.Cut(l, "#")
			f := strings.FieldsFunc(l, func(r rune) bool { return strings.ContainsRune(" \t\r,", r) })
			if len(f) == 0 {
				continue
			}
			qs, err := parse(f)
			if err != nil {
				return a.Fail("%v", err)
			}
			questions = append(questions, qs...)
		}
	}
	if len(questions) == 0 {
		return a.Fail("no name to ask about (see -h)")
	}
	for _, q := range questions {
		if q.typ != dnsmsg.TypeAXFR && q.typ != dnsmsg.TypeIXFR {
			continue
		}
		if len(questions) > 1 {
			return a.Fail("ask for one zone transfer at a time")
		}
		if *judge {
			return a.Fail("-check is for answers; for a whole zone use dns-zonecheck -axfr")
		}
		return axfr(a, srv, q, key, *short)
	}

	qs := make([]query.Query, len(questions))
	for i, q := range questions {
		qs[i] = base
		qs[i].Name, qs[i].Type = q.name, q.typ
		if *caseMix {
			qs[i].Name = dnsmsg.ToggleCase(q.name)
		}
	}
	views := make([]*query.View, len(qs))
	view := func(i int, r *query.Reply, err error) {
		if err == nil && r.Msg != nil {
			err = check(r.Msg, qs[i], *caseMix)
		}
		views[i] = query.Describe(srv, qs[i], r, err, *showHex)
		if *judge && r != nil && r.Msg != nil && views[i].OK() {
			found, unjudged := rrcheck.Answer(r.Msg, r.Msg.Answers)
			for _, f := range found {
				views[i].Checks = append(views[i].Checks, f.Scores()...)
			}
			views[i].Unjudged = unjudged
		}
		if *expect != "" {
			views[i].Expect(*expect)
		}
	}
	order := []int{}
	if *pipeline {
		replies, errs, came, err := query.Pipeline(srv, qs)
		if err != nil {
			fmt.Fprintln(stderr, "error:", client.DescribeErr(err))
			return 1
		}
		for i := range qs {
			view(i, replies[i], errs[i])
		}
		order = came
	} else {
		opt := query.Options{Tries: *tries, KeepTC: *ignoreTC, DoHGet: *dohGet}
		pool.Run(len(qs), *parallel, func(i int) {
			r, err := query.Do(srv, qs[i], opt)
			view(i, r, err)
		})
	}

	failed, faulty := 0, false
	for _, v := range views {
		faulty = faulty || v.Faulty()
		if !v.OK() {
			failed++
		}
	}
	if a.JSON() {
		ok := a.WriteJSON(struct {
			Tool    string        `json:"tool_version"`
			Failed  int           `json:"failed"`
			Order   []int         `json:"pipeline_order,omitempty"`
			Results []*query.View `json:"results"`
		}{version.Version, failed, order, views}, "results")
		if !ok {
			return 1
		}
	} else {
		p := a.UI()
		for i, v := range views {
			if *short {
				v.Short(stdout)
			} else {
				if i > 0 {
					fmt.Fprintln(stdout)
				}
				v.Text(stdout, p)
			}
			if v.Error != "" {
				fmt.Fprintf(stderr, "error: %s %s: %s\n", v.Name, v.Type, v.Error)
			} else if !v.OK() {
				fmt.Fprintf(stderr, "error: %s %s: TSIG: %s\n", v.Name, v.Type, v.TSIG)
			}
		}
		if *pipeline && !*short {
			fmt.Fprintln(stdout, "\n"+p.Mark(report.StatusInfo, fmt.Sprintf("%d answers over one connection; %s", len(order), describeOrder(order))))
		}
	}
	if failed > 0 || a.Strict() && faulty {
		return 1
	}
	return 0
}

func describeOrder(order []int) string {
	for i := range order {
		if order[i] != i {
			return "the server answered out of order"
		}
	}
	return "in the order they were asked"
}

// check compares the question of the answer with the query. Servers may leave
// it out of errors.
func check(m *dnsmsg.Message, q query.Query, exactCase bool) error {
	if m.Opcode() != q.Opcode {
		return fmt.Errorf("the answer has the opcode %s", query.OpcodeName(m.Opcode()))
	}
	got, ok := m.FirstQuestion()
	if !ok {
		if m.Rcode() == dnsmsg.RcodeNoError {
			return errors.New("the answer does not repeat the question (RFC 1035 §4.1.2)")
		}
		return nil
	}
	if !dnsmsg.EqualName(got.Name, q.Name) || got.Type != q.Type || got.Class != q.Class {
		return fmt.Errorf("the answer is about %s %s %s", got.Name, dnsmsg.ClassName(got.Class), dnsmsg.TypeName(got.Type))
	}
	if exactCase && dnsmsg.Fqdn(got.Name) != dnsmsg.Fqdn(q.Name) {
		return fmt.Errorf("the answer changed the letter case of the name: %s", got.Name)
	}
	return nil
}

// parse reads a name followed by types. Addresses become reverse names.
func parse(words []string) ([]question, error) {
	name, typ := words[0], uint16(dnsmsg.TypeA)
	if addr, err := netip.ParseAddr(name); err == nil {
		name, typ = query.ReverseName(addr), dnsmsg.TypePTR
	}
	name, err := dnsmsg.SanitizeName(name)
	if err != nil {
		return nil, fmt.Errorf("invalid name %q: %w", words[0], err)
	}
	if len(words) == 1 {
		return []question{{name: name, typ: typ}}, nil
	}
	var out []question
	for _, w := range words[1:] {
		text, serial, hasSerial := strings.Cut(strings.ToUpper(w), "=")
		t, ok := dnsmsg.TypeByName(text)
		n, serr := uint64(0), error(nil)
		if hasSerial {
			n, serr = strconv.ParseUint(serial, 10, 32)
		}
		if !ok || serr != nil || hasSerial != (t == dnsmsg.TypeIXFR) {
			return nil, fmt.Errorf("unknown record type %q (an incremental transfer is IXFR=serial)", w)
		}
		out = append(out, question{name, t, uint32(n)})
	}
	return out, nil
}

func ednsOptions(raw []string, subnet, cookie string, nsid, expire, keepalive bool) ([]dnsmsg.EDNSOption, error) {
	var out []dnsmsg.EDNSOption
	if nsid {
		out = append(out, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionNSID})
	}
	if subnet != "" {
		p, err := query.ParseSubnet(subnet)
		if err != nil {
			return nil, err
		}
		out = append(out, query.SubnetOption(p))
	}
	if cookie != "" {
		data, err := hex.DecodeString(cookie)
		if cookie == "new" {
			data, err = nil, nil
			for i := 0; i < 4; i++ {
				id := query.NewID()
				data = append(data, byte(id>>8), byte(id))
			}
		}
		if err != nil || len(data) != 8 && (len(data) < 16 || len(data) > 40) {
			return nil, errors.New("a cookie has 8 bytes, or 16 to 40 with the server's part (RFC 7873 section 4)")
		}
		out = append(out, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionCookie, Data: data})
	}
	if expire {
		out = append(out, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionExpire})
	}
	if keepalive {
		out = append(out, dnsmsg.EDNSOption{Code: dnsmsg.EDNSOptionTCPKeep})
	}
	for _, s := range raw {
		o, err := query.ParseOption(s)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}

func axfr(a *cli.App, srv answer.Server, q question, key *tsig.Key, short bool) (code int) {
	res, err := transfer.Run(srv, q.name, q.typ, q.serial, key)
	if err != nil {
		if a.JSON() {
			a.WriteJSON(map[string]string{"tool_version": version.Version, "zone": q.name, "error": client.DescribeErr(err)})
		}
		fmt.Fprintf(a.Err, "error: transfer of %s: %s\n", q.name, client.DescribeErr(err))
		return 1
	}
	flush := a.Buffer()
	defer func() {
		if err := flush(); err != nil { // also what failed before
			fmt.Fprintln(a.Err, "error: writing the records:", err)
			code = 1
		}
	}()
	lines := make([]string, len(res.Records))
	for i, rr := range res.Records {
		lines[i] = zonefile.Format(rr)
	}
	if a.JSON() {
		a.WriteJSON(struct {
			Tool     string   `json:"tool_version"`
			Zone     string   `json:"zone"`
			Server   string   `json:"server"`
			Kind     string   `json:"kind"`
			Serial   uint32   `json:"serial"`
			Messages int      `json:"messages"`
			Bytes    int      `json:"bytes"`
			MS       float64  `json:"duration_ms"`
			TSIG     bool     `json:"tsig_verified"`
			Records  []string `json:"records"`
		}{version.Version, q.name, srv.String(), res.Kind, res.Serial, res.Messages, res.Bytes, report.Millis(res.Duration), key != nil, lines}, "records")
		return 0
	}
	for _, l := range lines {
		fmt.Fprintln(a.Out, a.UI().Record(l))
	}
	if !short {
		signed := ""
		if key != nil {
			signed = ", TSIG verified"
		}
		fmt.Fprintln(a.Out, a.UI().Dim(fmt.Sprintf(";; %s transfer, serial %d: %d records, %d messages, %d bytes, %.2f ms%s",
			res.Kind, res.Serial, len(res.Records), res.Messages, res.Bytes, report.Millis(res.Duration), signed)))
	}
	return 0
}
