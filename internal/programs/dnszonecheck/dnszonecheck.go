// Package dnszonecheck is the program dns-zonecheck. It is a package so that dns-mcp can run it too.
package dnszonecheck

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/rrcheck"
	"dnstoolkit/internal/transfer"
	"dnstoolkit/internal/version"
	"dnstoolkit/internal/zonecheck"
	"dnstoolkit/internal/zonefile"
)

const prog = "dns-zonecheck"

const usage = `
  %s [flags] <zone> <file>                 "-" reads the standard input
  %s [flags] -axfr <server> <zone>
  %s -record "<name> <type> <data>"        checks a single record

Examples:
  %s example.com db.example.com
  %s -strict -expires 7d example.com db.example.com.signed
  %s -axfr 192.0.2.53 -tsig-file key.conf example.com
  %s -print example.com db.example.com > canonical.zone
  %s -live example.com db.example.com       # compares with the servers and the parent
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// run returns 0 when servers can load the zone, 1 when they cannot, or with
// -strict on any finding, and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "whole-zone checks", usage, stdout, stderr)
	a.StrictFlag()
	conn := a.ConnFlags(10 * time.Second)
	a.KeyFlags(conn)
	var (
		axfr      = a.String("axfr", "", "server to copy the zone from: host[:port] or dot://host")
		record    = a.String("record", "", "check one record, print it in canonical form and exit")
		show      = a.Bool("print", false, "print the zone in canonical form on stdout, and the report on stderr")
		expires   = a.String("expires", "", "warn when a signature ends before this, such as 7d")
		noInclude = a.Bool("no-include", false, "refuse $INCLUDE")
		live      = a.Bool("live", false, "compare with the servers of the zone, its parent and its delegations")
		roots     = a.String("root", "", "with -live, comma-separated root server addresses (default: the Internet root)")
		maxTime   = a.Duration("max-time", 10*time.Minute, "with -live, time limit for all its questions; what is left is skipped")
		port      = a.Int("port", 53, "with -live, port of every nameserver, for labs")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	if *maxTime <= 0 {
		return a.Fail("-max-time must be positive")
	}
	if *record != "" {
		return checkRecord(a, *record)
	}
	want := 2
	if *axfr != "" {
		want = 1
	}
	if a.NArg() != want {
		return a.Fail("need a zone and a file, or -axfr and a zone (see -h)")
	}
	zone := a.Arg(0)
	if zone != "." {
		var err error
		if zone, err = dnsmsg.SanitizeName(zone); err != nil {
			return a.Fail("invalid zone %q: %v", a.Arg(0), err)
		}
	}
	cfg := zonecheck.Config{Zone: dnsmsg.LowerName(zone)}
	if *expires != "" {
		n, err := dnsmsg.ParsePeriod(*expires)
		if err != nil {
			return a.Fail("-expires: %v", err)
		}
		cfg.Expires = time.Duration(n) * time.Second
	}
	if *live {
		if *port < 1 || *port > 65535 {
			return a.Fail("the port is invalid")
		}
		rootServers, err := iterate.ParseRoots(*roots)
		if err != nil {
			return a.Fail("%v", err)
		}
		cfg.Live = &zonecheck.Live{MaxTime: *maxTime, Walker: &iterate.Walker{Roots: rootServers, Exchange: iterate.NetExchanger(*port, 3*time.Second), IPv6: iterate.UseIPv6(*roots)}}
	}

	switch file := a.Arg(1); {
	case *axfr != "":
		srv, err := conn.Server(*axfr)
		if err != nil {
			return a.Fail("%v", err)
		}
		key, err := conn.Key()
		if err != nil {
			return a.Fail("%v", err)
		}
		res, err := transfer.Run(srv, cfg.Zone, dnsmsg.TypeAXFR, 0, key)
		if err != nil {
			fmt.Fprintf(stderr, "error: transfer of %s: %s\n", zone, client.DescribeErr(err))
			return 1
		}
		cfg.Source = srv.String()
		// The SOA comes at both ends.
		for i, rr := range res.Records[:len(res.Records)-1] {
			cfg.Records = append(cfg.Records, zonefile.Record{RR: rr, File: "transfer", Line: i + 1})
		}
	case file == "-":
		cfg.Source = "standard input"
		cfg.Records, cfg.Errors = zonefile.Parse(os.Stdin, file, cfg.Zone, !*noInclude)
	default:
		f, err := os.Open(file)
		if err != nil {
			return a.Fail("%v", err)
		}
		defer f.Close()
		cfg.Source = file
		cfg.Records, cfg.Errors = zonefile.Parse(f, file, cfg.Zone, !*noInclude)
	}
	r := zonecheck.Run(cfg)
	if !*show {
		return a.Report(r)
	}
	a.Out = stderr
	code := a.Report(r)
	if r.Summary.RequiredFailure == 0 {
		w := bufio.NewWriter(stdout)
		for _, rr := range zonecheck.Sorted(cfg.Zone, cfg.Records) {
			fmt.Fprintln(w, zonefile.Format(rr))
		}
		if err := w.Flush(); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	return code
}

// problem is what is wrong with the content of a record.
type problem struct {
	Status report.Status `json:"status"`
	Detail string        `json:"detail"`
	RFC    string        `json:"rfc"`
	Level  report.Level  `json:"level"`
}

func checkRecord(a *cli.App, text string) int {
	if a.NArg() > 0 {
		return a.Fail("-record does not go with a zone")
	}
	rr, err := zonefile.ParseRecord(text, ".", 0)
	if err != nil {
		if a.JSON() {
			a.WriteJSON(map[string]string{"tool_version": version.Version, "error": err.Error()})
		}
		fmt.Fprintln(a.Err, "error:", err)
		return 1
	}
	code, problems := 0, []problem{}
	for _, x := range rrcheck.Set(rr.Name, rr.Type, [][]byte{rr.Data}) {
		problems = append(problems, problem{x.Status, client.Clean(x.Text), x.Ref.RFC, x.Ref.Level})
		if x.Refused || a.Strict() && x.Status != report.StatusInfo {
			code = 1
		}
	}
	generic := fmt.Sprintf(`\# %d %s`, len(rr.Data), strings.ToUpper(hex.EncodeToString(rr.Data)))
	if a.JSON() {
		if !a.WriteJSON(map[string]any{"tool_version": version.Version, "record": zonefile.Format(rr), "type": dnsmsg.TypeName(rr.Type), "code": rr.Type, "generic": generic, "problems": problems}) {
			return 1
		}
		return code
	}
	p := a.UI()
	fmt.Fprintln(a.Out, p.Record(zonefile.Format(rr)))
	fmt.Fprintln(a.Out, p.Record(fmt.Sprintf("%s %d CLASS%d TYPE%d %s", dnsmsg.Dotted(rr.Name), rr.TTL, rr.Class, rr.Type, generic)))
	for _, x := range problems {
		fmt.Fprintln(a.Out, p.Mark(x.Status, string(x.Status)), x.Detail, p.Dim("("+x.RFC+")"))
	}
	return code
}
