// Package dnscompare is the program dns-compare. It is a package so that dns-mcp can run it too.
package dnscompare

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/compare"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-compare"

const defaultTypes = "A,AAAA,CNAME,MX,NS,TXT"

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// result is the comparison of one server's answer with the reference.
type result struct {
	answer.Question
	Server      string        `json:"server"`
	Subnet      string        `json:"subnet,omitempty"`
	Equal       bool          `json:"equal"`
	Differences []string      `json:"differences,omitempty"`
	Expected    answer.Answer `json:"expected"`
	Got         answer.Answer `json:"got"`

	// Only with -replay.
	Form   string `json:"query_form,omitempty"`
	Count  int    `json:"times_captured,omitempty"`
	Varied bool   `json:"answers_varied_in_capture,omitempty"`
}

// run returns 0 when everything is equal, 1 when something differs or a
// server did not answer, and 2 on usage and file errors.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opt compare.Options
	o := cli.OutputFlags(fs, stdout)
	var (
		serverList = fs.String("servers", "", "comma-separated servers; the first one is the reference")
		types      = fs.String("types", defaultTypes, "record types for names given without one")
		file       = fs.String("file", "", `file with one name per line, optionally followed by types ("-" = stdin)`)
		subnets    = fs.String("subnets", "", "comma-separated client subnets: compare what one server answers to each (EDNS Client Subnet); the first one is the reference")
		save       = fs.String("save", "", "save the answers of a single server to this file instead of comparing")
		baseline   = fs.String("baseline", "", "compare with the answers saved in this file")
		noRecurse  = fs.Bool("norecurse", false, "ask without recursion (RD=0), for authoritative servers")
		parallel   = fs.Int("parallel", 8, "queries in flight")
		timeout    = fs.Duration("timeout", 3*time.Second, "timeout per DNS query")
		insecure   = fs.Bool("insecure", false, "skip TLS certificate verification")
		all        = fs.Bool("all", false, "list equal answers too")
		showVer    = fs.Bool("version", false, "print version and exit")
	)
	fs.BoolVar(&opt.TTL, "ttl", false, "TTLs must be equal too; with -replay it is on, for authoritative answers")
	fs.BoolVar(&opt.Flags, "flags", false, "header flags AA, RA and AD must be equal too; with -replay it is on")
	var rp replayOptions
	rp.flags(fs)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — compares DNS answers

Usage:
  %[1]s [flags] -servers <reference>,<server>[,...] <name> [name...]
  %[1]s [flags] -servers <server> -subnets <subnet>,<subnet>[,...] <name> [name...]
  %[1]s [flags] -servers <server> -save <file> <name> [name...]
  %[1]s [flags] -servers <server> -baseline <file>
  %[1]s [flags] -replay <capture> -servers <server>[,<server>...]

  With -replay the queries of a pcap, pcapng or dnstap file are sent again, and the
  answers are compared with the captured ones or, with two servers or more, with
  those of the first server. The names in the capture are shown to these servers.

  A server is host[:port], tcp://host, dot://host or https://host/dns-query.

Examples:
  %[1]s -servers 1.1.1.1,8.8.8.8 example.com
  %[1]s -norecurse -servers ns-old.example.com,ns-new.example.com -file names.txt
  %[1]s -servers ns1.example.com -norecurse -subnets 192.0.2.0/24,2001:db8::/48 www.example.com
  %[1]s -servers 192.0.2.53 -save before.json example.com www.example.com
  %[1]s -servers 192.0.2.53 -baseline before.json
  %[1]s -replay traffic.pcap -servers 192.0.2.53

Flags:
`, prog, version.Version)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *showVer {
		fmt.Fprintf(stdout, "%s %s\n", prog, version.Version)
		return 0
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 2
	}

	var servers []answer.Server
	for _, s := range strings.Split(*serverList, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		srv, err := answer.ParseServer(s, *timeout, *insecure)
		if err != nil {
			return fail("%v", err)
		}
		srv.Recursive = !*noRecurse
		servers = append(servers, srv)
	}
	var prefixes []string
	if *subnets != "" {
		if len(servers) != 1 || *save != "" || *baseline != "" {
			return fail("-subnets needs exactly one server in -servers, and no snapshot")
		}
		one := servers[0]
		servers = nil
		for _, s := range strings.Split(*subnets, ",") {
			p, err := query.ParseSubnet(strings.TrimSpace(s))
			if err != nil {
				return fail("%v", err)
			}
			one.Options = []dnsmsg.EDNSOption{query.SubnetOption(p)}
			servers = append(servers, one)
			prefixes = append(prefixes, p.Masked().String())
		}
		if len(servers) < 2 {
			return fail("need two subnets or more in -subnets")
		}
	}
	if rp.file != "" {
		return rp.run(fs, servers, *parallel, *timeout, opt, *all, o, stdout, stderr)
	}
	if name := rp.stray(fs); name != "" {
		return fail("-%s only works with -replay", name)
	}
	single := *save != "" || *baseline != ""
	switch {
	case *save != "" && *baseline != "":
		return fail("-save and -baseline cannot be combined")
	case *save != "" && len(servers) != 1:
		return fail("-save needs exactly one server in -servers")
	case *baseline != "" && len(servers) == 0:
		return fail("-baseline needs a server in -servers")
	case !single && len(servers) < 2:
		return fail("need two servers or more in -servers (see -h)")
	case *parallel < 1 || *parallel > 256:
		return fail("-parallel must be between 1 and 256")
	case *timeout <= 0:
		return fail("the timeout must be positive")
	}

	lines := fs.Args()
	if *file != "" {
		data, err := readFile(*file)
		if err != nil {
			return fail("%v", err)
		}
		lines = append(lines, strings.Split(string(data), "\n")...)
	}
	questions, err := answer.ParseQuestions(lines, strings.FieldsFunc(*types, func(r rune) bool { return r == ',' || r == ' ' }))
	if err != nil {
		return fail("%v", err)
	}

	var snap *compare.Snapshot
	if *baseline != "" {
		if len(questions) > 0 {
			return fail("with -baseline the questions come from the file; do not give names")
		}
		if snap, err = compare.LoadSnapshot(*baseline); err != nil {
			return fail("%v", err)
		}
		for _, e := range snap.Entries {
			questions = append(questions, e.Question)
		}
	}
	if len(questions) == 0 {
		return fail("no names to ask about (see -h)")
	}

	referrals := snap == nil || snap.Referrals()
	if !referrals {
		fmt.Fprintf(stderr, "warning: %s was saved by an older version, without the NS of delegations; they are not compared until you save it again\n", *baseline)
	}
	answers := compare.Collect(servers, questions, *parallel, referrals)
	if *save != "" {
		for i, a := range answers[0] {
			if a.Error != "" {
				fmt.Fprintf(stderr, "error: %s: %s\nsnapshot not saved: a missing answer would hide later changes\n", questions[i], a.Error)
				return 1
			}
		}
		if err := compare.NewSnapshot(servers[0].String(), questions, answers[0]).Save(*save); err != nil {
			return fail("%v", err)
		}
		fmt.Fprintf(stderr, "Saved %d answer(s) of %s to %s\n", len(questions), servers[0], *save)
		return 0
	}

	reference := servers[0].String()
	if len(prefixes) > 0 {
		reference += " for " + prefixes[0]
	}
	expected := answers[0]
	others, got := servers[1:], answers[1:]
	if snap != nil {
		reference = fmt.Sprintf("%s (saved %s)", snap.Server, snap.Time.Format(time.RFC3339))
		others, got = servers, answers
		expected = nil
		for _, e := range snap.Entries {
			expected = append(expected, e.Answer)
		}
	}
	results := []result{}
	different := 0
	for q, question := range questions {
		for s, srv := range others {
			r := result{Question: question, Server: srv.String(), Expected: expected[q], Got: got[s][q]}
			if len(prefixes) > 0 {
				r.Subnet = prefixes[s+1]
			}
			r.Differences = compare.Diff(r.Expected, r.Got, opt)
			r.Equal = len(r.Differences) == 0
			if !r.Equal {
				different++
			}
			results = append(results, r)
		}
	}

	// Without a scope in the answer, the server did not look at the subnet and
	// equal answers mean nothing.
	ignored, forAll := 0, 0
	if len(prefixes) > 0 {
		for _, byQuestion := range answers {
			for _, a := range byQuestion {
				if a.Error == "" && a.Scope == nil {
					ignored++
				}
				if a.Scope != nil && *a.Scope == 0 {
					forAll++
				}
			}
		}
	}

	if o.JSON() {
		err := o.WriteJSON(struct {
			Tool       string   `json:"tool_version"`
			Reference  string   `json:"reference"`
			Compared   int      `json:"compared"`
			Different  int      `json:"different"`
			NoSubnet   int      `json:"answers_ignoring_subnet,omitempty"`
			ForAll     int      `json:"answers_for_every_subnet,omitempty"`
			CheckTTL   bool     `json:"check_ttl"`
			CheckFlags bool     `json:"check_flags"`
			Results    []result `json:"results"`
		}{version.Version, reference, len(results), different, ignored, forAll, opt.TTL, opt.Flags, results}, "results")
		if err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
	} else {
		p := o.UI()
		printText(p, stdout, reference, results, different, *all)
		if forAll > 0 {
			fmt.Fprintln(stdout, p.Mark(report.StatusInfo, fmt.Sprintf(
				"%d answer(s) with scope /0: the server says that they are the same for every subnet", forAll)))
		}
		if ignored > 0 {
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, fmt.Sprintf(
				"%d answer(s) without the client subnet option: the server does not use it for these names (RFC 7871)", ignored)))
		}
	}
	if different > 0 {
		return 1
	}
	return 0
}

func printText(p *ui.Printer, w io.Writer, reference string, results []result, different int, all bool) {
	fmt.Fprintf(w, "Reference: %s\n", p.Title(reference))
	for _, r := range results {
		if r.Subnet != "" {
			r.Server = r.Subnet
			if r.Got.Scope != nil {
				r.Server += fmt.Sprintf(", answer good for a /%d", *r.Got.Scope)
			}
		}
		if r.Form != "" {
			r.Server += ", " + r.Form
		}
		if r.Equal {
			if all {
				fmt.Fprintf(w, "%s  %s\n", p.Mark(report.StatusPass, r.Question.String()), p.Dim(r.Server))
			}
			continue
		}
		fmt.Fprintf(w, "%s  %s\n", p.Mark(report.StatusFail, r.Question.String()), p.Dim(r.Server))
		for _, d := range r.Differences {
			fmt.Fprintln(w, "    "+d)
		}
	}
	summary, status := fmt.Sprintf("%d answer(s) compared, all equal", len(results)), report.StatusPass
	if different > 0 {
		summary, status = fmt.Sprintf("%d of %d answer(s) differ", different, len(results)), report.StatusFail
	}
	fmt.Fprintln(w, p.Mark(status, summary))
}

func readFile(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}
