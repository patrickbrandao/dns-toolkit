// Package dnstrace is the program dns-trace. It is a package so that dns-mcp can run it too.
package dnstrace

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/trace"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-trace"

const usage = `
  %s [flags] <name> [type]

  Follows the delegations from the root servers; no resolver is used.

Examples:
  %s www.example.com
  %s -first example.com MX                  # one server per zone, as dig +trace
  %s -root 127.0.0.1 -port 5533 www.lame.test   # lab: dns-mock -lab -port 5533
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// run returns 0 when an authoritative server answered, even that the name does
// not exist; 1 when none did, or with -strict when there was any problem; and
// 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "path from the root to the answer", usage, stdout, stderr)
	var (
		roots   = a.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port    = a.Int("port", 53, "port of every nameserver, for labs")
		noIPv6  = a.Bool("4", false, "do not query nameservers over IPv6")
		timeout = a.Duration("timeout", 3*time.Second, "timeout per DNS query")
		maxTime = a.Duration("max-time", 10*time.Minute, "time limit for the whole run")
		first   = a.Bool("first", false, "stop at the first server that answers in each zone")
		dnssec  = a.Bool("dnssec", false, "ask for DNSSEC records too")
		strict  = a.Bool("strict", false, "exit 1 when any server had a problem")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	if a.NArg() < 1 || a.NArg() > 2 {
		return a.Fail("need a name and optionally a record type (see -h)")
	}
	name, err := dnsmsg.SanitizeName(a.Arg(0))
	if err != nil {
		return a.Fail("invalid name %q: %v", a.Arg(0), err)
	}
	typ := dnsmsg.TypeA
	if a.NArg() == 2 {
		var ok bool
		if typ, ok = dnsmsg.TypeByName(strings.ToUpper(a.Arg(1))); !ok || typ == dnsmsg.TypeAXFR || typ == dnsmsg.TypeIXFR {
			return a.Fail("invalid record type %q", a.Arg(1))
		}
	}
	if *port < 1 || *port > 65535 || *timeout <= 0 || *maxTime <= 0 {
		return a.Fail("the port or a time limit is invalid")
	}
	rootServers, err := iterate.ParseRoots(*roots)
	if err != nil {
		return a.Fail("%v", err)
	}
	res := trace.Run(trace.Config{
		Name: name, Type: typ, Roots: rootServers, First: *first, DO: *dnssec,
		Exchange: iterate.NetExchanger(*port, *timeout), IPv6: !*noIPv6 && iterate.UseIPv6(*roots), Limit: iterate.NewLimit(*maxTime),
	})
	if a.JSON() {
		ok := a.WriteJSON(struct {
			Tool string `json:"tool_version"`
			*trace.Result
		}{version.Version, res}, "steps")
		if !ok {
			return 1
		}
	} else {
		printText(a.UI(), stdout, res)
	}
	if res.Outcome == trace.Failed || *strict && len(res.Problems) > 0 {
		return 1
	}
	return 0
}

func printText(p *ui.Printer, w io.Writer, res *trace.Result) {
	for _, s := range res.Steps {
		fmt.Fprintln(w, p.Title(dnsmsg.Dotted(s.Zone)))
		for _, r := range s.Responses {
			status, text := report.StatusPass, ""
			switch r.Outcome {
			case trace.Referral:
				status, text = report.StatusInfo, "→ "+dnsmsg.Dotted(r.Zone)
			case trace.Answer:
				text = fmt.Sprintf("answer, %d record(s)", len(r.Records))
			case trace.NoData:
				text = "no records of this type"
			case trace.NoName:
				text = "the name does not exist"
			case trace.NotAsked:
				status, text = report.StatusSkip, r.Detail
			case trace.Lame:
				status, text = report.StatusWarn, r.Detail
			default:
				status, text = report.StatusFail, r.Detail
			}
			if r.NoEDNS {
				text += ", without EDNS"
			}
			fmt.Fprintf(w, "  %s  %s\n", p.Mark(status, fmt.Sprintf("%-30s %-24s", r.Server, r.Address)),
				strings.TrimSpace(text+p.Dim(fmt.Sprintf("  %.1f ms", r.LatencyMS))))
		}
	}
	fmt.Fprintln(w)
	for _, r := range res.Records {
		fmt.Fprintln(w, p.Record(r))
	}
	for _, s := range res.Problems {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, s))
	}
	if res.TimedOut && res.Outcome != trace.Failed {
		fmt.Fprintln(w, p.Mark(report.StatusSkip, "some servers were not asked: the time limit of the whole run is over (see -max-time)"))
	}
	switch res.Outcome {
	case trace.Answer:
		fmt.Fprintln(w, p.Mark(report.StatusPass, "answered by zone "+dnsmsg.Dotted(res.Zone)))
	case trace.NoData:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("zone %s says there is no %s record", dnsmsg.Dotted(res.Zone), res.Type)))
	case trace.NoName:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("zone %s says the name does not exist", dnsmsg.Dotted(res.Zone))))
	default:
		if res.TimedOut {
			fmt.Fprintln(w, p.Mark(report.StatusSkip, "not known: the time limit of the whole run is over (see -max-time)"))
			return
		}
		fmt.Fprintln(w, p.Mark(report.StatusFail, "no authoritative answer"))
	}
}
