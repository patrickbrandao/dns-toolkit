// Command dnsdelegation checks how a zone is delegated: parent, glue, every
// nameserver, consistency between them and the DNSSEC link to the parent.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/delegation"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dnsdelegation"

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run returns 0 when the delegation works, 1 when it is broken or could not
// be checked, and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		roots   = fs.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port    = fs.Int("port", 53, "port of every nameserver, for labs")
		noIPv6  = fs.Bool("4", false, "do not query nameservers over IPv6")
		timeout = fs.Duration("timeout", 5*time.Second, "timeout per DNS query")
		asJSON  = fs.Bool("json", false, "emit JSON report on stdout")
		noColor = fs.Bool("no-color", false, "disable ANSI colours")
		color   = fs.Bool("color", false, "force ANSI colours even when stdout is not a TTY")
		strict  = fs.Bool("strict", false, "exit 1 on warnings and optional failures too")
		showVer = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS delegation checker

Usage:
  %[1]s [flags] <zone>

Follows the delegation from the root servers; no resolver is used.

Examples:
  %[1]s example.com
  %[1]s -json example.com > delegation.json
  %[1]s -root 127.0.0.1 -port 5533 good.test    # lab: dnsmock -lab -port 5533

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
	cfg := delegation.Config{
		Zone: zone, Roots: iterate.RootServers(),
		Exchange: iterate.NetExchanger(*port, *timeout),
		IPv6:     !*noIPv6 && iterate.HasIPv6(),
	}
	if *roots != "" {
		cfg.Roots = nil
		for _, s := range strings.Split(*roots, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil {
				return fail("-root needs IP addresses: %v", err)
			}
			cfg.Roots = append(cfg.Roots, iterate.Server{Name: "root", Addr: addr})
		}
	}

	if !*asJSON {
		fmt.Fprintf(stderr, "Following the delegation of %s from the root...\n", dnsmsg.Fqdn(zone))
	}
	r := delegation.Run(cfg)
	if *asJSON {
		data, err := r.JSON()
		if err != nil {
			fmt.Fprintln(stderr, "error: encoding JSON:", err)
			return 1
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		ui.New(stdout, *color, *noColor).PrintReport(r)
	}
	if r.Inconclusive != "" {
		return 1
	}
	return r.ExitCode(*strict)
}
