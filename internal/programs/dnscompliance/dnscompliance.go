// Package dnscompliance is the program dns-compliance. It is a package so that dns-mcp can run it too.
package dnscompliance

import (
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/checker"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/version"
)

type options struct {
	server        string
	port          int
	tlsPort       int
	tlsServerName string
	dohURL        string
	dohServerName string
	insecure      bool
	timeout       time.Duration
	types         string
	samples       int
	strict        bool
	showVersion   bool
	names         []string
	resolverName  string
	profile       string
}

const prog = "dns-compliance"

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args) }

func run(args []string) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var o options
	fs.IntVar(&o.port, "port", 53, "UDP/TCP DNS port")
	fs.IntVar(&o.tlsPort, "tls-port", 853, "DNS-over-TLS port")
	fs.StringVar(&o.tlsServerName, "tls-server-name", "", "SNI/certificate name for DoT (default: server address)")
	fs.StringVar(&o.dohURL, "doh-url", "", "DoH endpoint (default: https://<server>/dns-query)")
	fs.StringVar(&o.dohServerName, "doh-server-name", "", "SNI/certificate name for DoH")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS certificate verification")
	fs.DurationVar(&o.timeout, "timeout", 2*time.Second, "timeout per DNS query")
	fs.StringVar(&o.types, "types", "", "comma-separated record types (default: all supported)")
	fs.IntVar(&o.samples, "samples", 5, "latency samples per transport")
	fs.StringVar(&o.resolverName, "open-resolver-name", "", "name that the server does not serve, to test whether it resolves for anyone (default: the first name)")
	fs.StringVar(&o.profile, "profile", "", "use the checks and severities inspired by another suite: "+profile.Names()+" (it is not that suite; see docs/PERFIS.md)")
	out := cli.OutputFlags(fs, os.Stdout)
	fs.BoolVar(&o.strict, "strict", false, "exit 1 on warnings and optional failures too")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `%[1]s %[2]s — DNS server RFC compliance tester

Usage:
  %[1]s [flags] <server> <name> [name...]

  <server>  IP address or hostname of the DNS server (optionally host:port)
  <name>    at least one domain name to test

Examples:
  %[1]s 1.1.1.1 example.com
  %[1]s -types A,AAAA,MX -timeout 3s 8.8.8.8 example.org example.net
  %[1]s -doh-url https://dns.google/dns-query dns.google example.com
  %[1]s -insecure -tls-server-name dns.example 192.0.2.53 example.test
  %[1]s -profile zonemaster ns1.example.net example.net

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
	if o.showVersion {
		fmt.Printf("%s %s (dnsmsg protocol implementation, no external deps)\n", prog, version.Version)
		return 0
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "error: need a DNS server and at least one name")
		fs.Usage()
		return 2
	}

	usage := ""
	switch {
	case o.port < 1 || o.port > 65535:
		usage = fmt.Sprintf("invalid -port %d", o.port)
	case o.tlsPort < 1 || o.tlsPort > 65535:
		usage = fmt.Sprintf("invalid -tls-port %d", o.tlsPort)
	case o.timeout <= 0:
		usage = "the timeout must be positive"
	case o.samples < 1:
		usage = "-samples must be at least 1"
	case o.profile != "" && o.types != "":
		usage = "-types does not go with -profile, which chooses the checks"
	case o.dohURL != "":
		if u, err := url.Parse(o.dohURL); err != nil || u.Scheme != "https" || u.Hostname() == "" {
			usage = "-doh-url must start with https:// (RFC 8484 §5)"
		}
	}
	if usage != "" {
		fmt.Fprintln(os.Stderr, "error:", usage)
		return 2
	}

	prof, err := profile.Find(o.profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	serverArg := fs.Arg(0)
	host, port, err := client.ParseServer(serverArg, o.port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	o.server = host
	o.port = port

	for _, n := range fs.Args()[1:] {
		name, err := dnsmsg.SanitizeName(n)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: invalid name", n+":", err)
			return 2
		}
		o.names = append(o.names, name)
	}

	if o.resolverName != "" {
		if o.resolverName, err = dnsmsg.SanitizeName(o.resolverName); err != nil {
			fmt.Fprintln(os.Stderr, "error: -open-resolver-name:", err)
			return 2
		}
	}

	types, err := parseTypes(o.types)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	if !out.JSON() {
		over := "UDP, TCP, DoT and DoH"
		if prof != nil {
			over = "UDP and TCP, with the profile " + prof.Name
		}
		fmt.Fprintf(os.Stderr, "Testing %s (%d name(s)) over %s...\n",
			net.JoinHostPort(o.server, strconv.Itoa(o.port)), len(o.names), over)
	}

	cfg := checker.Config{
		Server:        o.server,
		Port:          o.port,
		TLSPort:       o.tlsPort,
		DoHURL:        o.dohURL,
		TLSServerName: o.tlsServerName,
		DoHServerName: o.dohServerName,
		Insecure:      o.insecure,
		Timeout:       o.timeout,
		Names:         o.names,
		Types:         types,
		Samples:       o.samples,

		OpenResolverName: o.resolverName,
		Profile:          prof,
	}
	report := checker.Run(cfg)

	if err := out.Report(report, nil); err != nil {
		fmt.Fprintln(os.Stderr, "error: writing the report:", err)
		return 1
	}
	return report.ExitCode(o.strict)
}

func parseTypes(s string) ([]uint16, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []uint16
	for _, part := range strings.Split(s, ",") {
		part = strings.ToUpper(strings.TrimSpace(part))
		if part == "" {
			continue
		}
		t, ok := dnsmsg.TypeByName(part)
		if !ok {
			return nil, fmt.Errorf("unknown record type %q", part)
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty --types list")
	}
	return out, nil
}
