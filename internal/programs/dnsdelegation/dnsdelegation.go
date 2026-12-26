// Package dnsdelegation is the program dns-delegation. It is a package so that dns-mcp can run it too.
package dnsdelegation

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/delegation"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/external"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

const prog = "dns-delegation"

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// run returns 0 when the delegation works, 1 when it is broken or could not
// be checked, and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := cli.OutputFlags(fs, stdout)
	var (
		roots    = fs.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port     = fs.Int("port", 53, "port of every nameserver, for labs")
		noIPv6   = fs.Bool("4", false, "do not query nameservers over IPv6")
		timeout  = fs.Duration("timeout", 5*time.Second, "timeout per DNS query")
		profName = fs.String("profile", "", "use the checks and severities inspired by another suite: "+profile.Names()+" (it is not that suite; see docs/PERFIS.md)")
		tools    = fs.String("external", "", "also run these installed tools of other projects and attach what they say: "+external.Zonemaster+", "+external.DNSViz)
		toolTime = fs.Duration("external-timeout", 5*time.Minute, fmt.Sprintf("time limit for each tool of -external, at most %s", external.MaxTimeout))
		strict   = fs.Bool("strict", false, "exit 1 on warnings and optional failures too")
		showVer  = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS delegation checker

Usage:
  %[1]s [flags] <zone>

Follows the delegation from the root servers; no resolver is used.

Examples:
  %[1]s example.com
  %[1]s -json example.com > delegation.json
  %[1]s -profile zonemaster example.com
  %[1]s -external zonemaster-cli,dnsviz example.com
  %[1]s -root 127.0.0.1 -port 5533 good.test    # lab: dns-mock -lab -port 5533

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
	if fs.NArg() != 1 {
		return fail("need exactly one zone (see -h)")
	}
	zone, err := dnsmsg.SanitizeName(fs.Arg(0))
	if err != nil {
		return fail("invalid zone %s: %v", fs.Arg(0), err)
	}
	if dnsmsg.Fqdn(zone) == "." {
		return fail("the root zone has no parent to check")
	}
	if *port < 1 || *port > 65535 {
		return fail("invalid port %d", *port)
	}
	if *timeout <= 0 {
		return fail("the timeout must be positive")
	}
	prof, err := profile.Find(*profName)
	if err != nil {
		return fail("%v", err)
	}
	others, err := external.Parse(*tools, external.Zonemaster, external.DNSViz)
	if err != nil {
		return fail("%v", err)
	}
	if *toolTime <= 0 || *toolTime > external.MaxTimeout {
		return fail("-external-timeout must be positive and at most %s", external.MaxTimeout)
	}
	if len(others) > 0 && (*roots != "" || *port != 53) {
		return fail("-external does not go with -root or -port: these tools start from the root of the Internet")
	}
	rootServers, err := iterate.ParseRoots(*roots)
	if err != nil {
		return fail("%v", err)
	}

	if !o.JSON() {
		fmt.Fprintf(stderr, "Following the delegation of %s from the root...\n", dnsmsg.Fqdn(zone))
	}
	r := delegation.Run(delegation.Config{
		Zone: zone, Roots: rootServers,
		Exchange: iterate.NetExchanger(*port, *timeout),
		IPv6:     !*noIPv6 && iterate.UseIPv6(*roots),
		Profile:  prof,
	})
	var results []external.Result
	if len(others) > 0 {
		fmt.Fprintf(stderr, "Running %s, for up to %s each...\n", strings.Join(others, " and "), *toolTime)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		results = external.Zone(ctx, others, zone, !*noIPv6 && iterate.UseIPv6(*roots), *toolTime)
		stop()
	}
	return finish(o, r, results, *strict, stderr)
}

// finish writes the report. The results of the external tools go with it, and have no
// say in the exit code.
func finish(o *cli.Output, r *report.Report, results []external.Result, strict bool, stderr io.Writer) int {
	var extra map[string]any
	if len(results) > 0 {
		extra = map[string]any{"external": results}
	}
	if err := o.Report(r, extra); err != nil {
		fmt.Fprintln(stderr, "error: writing the report:", err)
		return 1
	}
	if len(results) > 0 && !o.JSON() {
		external.Print(o.UI(), o.Out, results)
	}
	if r.Inconclusive != "" {
		return 1
	}
	return r.ExitCode(strict)
}
