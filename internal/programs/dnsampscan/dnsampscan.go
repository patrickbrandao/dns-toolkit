// Package dnsampscan is the program dns-amp-scan. It is a package so that dns-mcp can run it too.
package dnsampscan

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/exposure"
	"dnstoolkit/internal/version"
)

const prog = "dns-amp-scan"

const usage = `
  %s [flags] <address|network> [address|network...]
  %s [flags] -file <file>

  Finds servers that resolve names for anyone, or whose answers over UDP are much
  larger than the questions. The factor is measured, in bytes of UDP payload.
  Only scan networks that you run or have permission to test. Outside private
  networks, -yes is required. Run it from outside the network, because a resolver
  answers its own clients.

Examples:
  %s 192.168.0.53
  %s -yes 203.0.113.0/24
  %s -yes -zone example.net 203.0.113.53     measures the zone that it serves
  %s -mdns 192.168.0.0/24                    also looks for multicast DNS
  %s -jsonl -yes -file networks.txt
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, os.Stdout, os.Stderr)
}

// output is the JSON document.
type output struct {
	Tool      string   `json:"tool_version"`
	Name      string   `json:"name"`
	Zones     []string `json:"zones,omitempty"`
	MinFactor float64  `json:"min_factor"`
	exposure.Result
	Notes []string `json:"notes,omitempty"`
}

// run returns 0 when no server can be abused, 1 when one can, when the scan was
// interrupted or, with -strict, on warnings, and 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "finds DNS servers that amplify attacks", usage, stdout, stderr)
	var zones cli.List
	a.Var(&zones, "zone", "zone that the servers host, to measure its answers; may be repeated")
	var (
		port     = a.Int("port", 53, "UDP port of DNS")
		name     = a.String("name", exposure.DefaultName, "name that the servers do not host, to test whether they resolve it")
		factor   = a.Float64("min-factor", exposure.DefaultFactor, "size of an answer, in times the question, from which a server is an amplifier")
		mdns     = a.Bool("mdns", false, "also ask for multicast DNS, directly to each address")
		mdnsPort = a.Int("mdns-port", 5353, "UDP port of multicast DNS")
		file     = a.String("file", "", "file with addresses and networks; - is stdin")
		timeout  = a.Duration("timeout", 2*time.Second, "how long to wait for each answer")
		retries  = a.Int("retries", 1, fmt.Sprintf("times to repeat a question without answer, at most %d", exposure.MaxRetries))
		rate     = a.Int("rate", 50, fmt.Sprintf("queries per second to all the addresses together, at most %d", exposure.MaxRate))
		parallel = a.Int("parallel", 32, fmt.Sprintf("addresses asked at the same time, at most %d", exposure.MaxParallel))
		all      = a.Bool("all", false, "also show the addresses without answer and every question")
		strict   = a.Bool("strict", false, "exit 1 on warnings too")
		yes      = a.Bool("yes", false, "confirm that you may scan addresses outside private networks")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	items := a.Args()
	if *file != "" {
		lines, err := cli.ReadLines(*file)
		if err != nil {
			return a.Fail("%v", err)
		}
		items = append(items, exposure.CleanLines(lines)...)
	}
	if len(items) == 0 {
		return a.Fail("need an address or a network (see -h)")
	}
	targets, err := exposure.ParseTargets(items)
	if err != nil {
		return a.Fail("%v", err)
	}
	clean := func(n string) (string, bool) {
		s, err := dnsmsg.SanitizeName(n)
		return s, err == nil && dnsmsg.Fqdn(s) != "."
	}
	asked, ok := clean(*name)
	if !ok {
		return a.Fail("invalid name %q", *name)
	}
	for i, z := range zones {
		if zones[i], ok = clean(z); !ok {
			return a.Fail("invalid name %q", z)
		}
	}
	cfg := exposure.Config{Targets: targets, Port: *port, Name: asked, Zones: zones, MinFactor: *factor,
		MDNS: *mdns, MDNSPort: *mdnsPort, Timeout: *timeout, Retries: *retries, Rate: *rate, Parallel: *parallel}
	if err := cfg.Validate(); err != nil {
		return a.Fail("%v", err)
	}
	if outside := outsiders(targets); len(outside) > 0 && !*yes {
		return a.Fail("%s is not in a private network (%d of %d addresses are not). Scanning without permission may be treated as an attack; "+
			"if you run these networks or have permission, repeat with -yes", outside[0], len(outside), len(targets))
	}

	fmt.Fprintf(stderr, "Asking %d address(es), at most %d queries per second; Ctrl-C to stop\n", len(targets), cfg.Rate)
	res, err := exposure.Scan(ctx, cfg)
	if err != nil {
		return a.Fail("%v", err)
	}
	out := output{Tool: version.Version, Name: cfg.Name, Zones: zones, MinFactor: cfg.MinFactor, Result: res, Notes: notes(res)}
	if !*all {
		out.Findings = answered(res.Findings)
	}
	if a.JSON() {
		if !a.WriteJSON(out, "results") {
			return 1
		}
	} else {
		printText(a, out, *all)
	}
	if res.Vulnerable > 0 || res.Interrupted || *strict && res.Warnings > 0 {
		return 1
	}
	return 0
}

func outsiders(targets []netip.Addr) []netip.Addr {
	var out []netip.Addr
	for _, t := range targets {
		if !bench.IsLocal(t) {
			out = append(out, t)
		}
	}
	return out
}

func answered(findings []exposure.Finding) []exposure.Finding {
	out := []exposure.Finding{}
	for _, f := range findings {
		if !f.Silent() {
			out = append(out, f)
		}
	}
	return out
}

// notes says what the results do not prove.
func notes(res exposure.Result) []string {
	var out []string
	private := 0
	for _, f := range res.Findings {
		if addr, err := netip.ParseAddr(f.Address); err == nil && f.State == exposure.StateOpenResolver && bench.IsLocal(addr) {
			private++
		}
	}
	if private > 0 {
		out = append(out, fmt.Sprintf("%d open resolver(s) in private networks: a resolver should answer its own clients, so test from outside, on the public address, before calling it a fault", private))
	}
	if res.Vulnerable > 0 {
		out = append(out, "whether the servers limit the rate of their answers was not tested")
	}
	if res.Interrupted {
		out = append(out, "the scan was interrupted: the addresses that were not finished are not listed")
	}
	return out
}

func printText(a *cli.App, out output, all bool) {
	w, p := a.Out, a.UI()
	line := func(label, text string) { fmt.Fprintf(w, "    %s %s\n", p.Dim(fmt.Sprintf("%-8s", label)), text) }
	for _, f := range out.Findings {
		service := ""
		if f.Service != "dns" {
			service = " " + f.Service
		}
		fmt.Fprintf(w, "%s %s\n", p.Name(f.Address)+service, p.Mark(f.Status, string(f.State)))
		line("why", f.Detail)
		if all {
			for _, x := range f.Probes {
				text := x.Error
				if x.Answered() {
					text = strings.TrimSpace(x.Rcode + " " + text)
					if x.TC {
						text += " TC=1"
					}
					text = fmt.Sprintf("%s, %d bytes for %d (%.1fx)", text, x.ResponseBytes, x.RequestBytes, x.Factor)
				}
				line("asked", x.Question+": "+text)
			}
		} else if f.Factor > 0 {
			line("largest", fmt.Sprintf("%s, %.1f times the question", f.Largest, f.Factor))
		}
		for _, c := range f.Check {
			line("check", c)
		}
	}
	if len(out.Findings) > 0 {
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "%s %d address(es), %d queries: %d vulnerable, %d protected, %d warnings, %d without answer\n",
		p.Title("summary:"), out.Addresses, out.Queries, out.Vulnerable, out.Protected, out.Warnings, out.Silent)
	for _, n := range out.Notes {
		fmt.Fprintln(w, p.Dim("note: "+n))
	}
}
