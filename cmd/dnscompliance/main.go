// Command dnscompliance tests a DNS server against mandatory and recommended
// DNS RFC behaviour over UDP, TCP, DNS-over-TLS and DNS-over-HTTPS.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"dnscompliance/internal/checker"
	"dnscompliance/internal/dnsmsg"
	"dnscompliance/internal/ui"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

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
	json          bool
	noColor       bool
	forceColor    bool
	strict        bool
	showVersion   bool
	names         []string
}

func run(args []string) int {
	fs := flag.NewFlagSet("dnscompliance", flag.ContinueOnError)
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
	fs.BoolVar(&o.json, "json", false, "emit JSON report on stdout")
	fs.BoolVar(&o.noColor, "no-color", false, "disable ANSI colours")
	fs.BoolVar(&o.forceColor, "color", false, "force ANSI colours even when stdout is not a TTY")
	fs.BoolVar(&o.strict, "strict", false, "exit 1 on warnings and optional failures too")
	fs.BoolVar(&o.showVersion, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `dnscompliance %s — DNS server RFC compliance tester

Usage:
  dnscompliance [flags] <server> <name> [name...]

  <server>  IP address or hostname of the DNS server (optionally host:port)
  <name>    at least one domain name to test

Examples:
  dnscompliance 1.1.1.1 example.com
  dnscompliance -types A,AAAA,MX -timeout 3s 8.8.8.8 example.org example.net
  dnscompliance -doh-url https://dns.google/dns-query dns.google example.com
  dnscompliance -insecure -tls-server-name dns.example 192.0.2.53 example.test

Flags:
`, checker.Version)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if o.showVersion {
		fmt.Printf("dnscompliance %s (dnsmsg protocol implementation, no external deps)\n", checker.Version)
		return 0
	}
	if fs.NArg() < 2 {
		fmt.Fprintln(os.Stderr, "error: need a DNS server and at least one name")
		fs.Usage()
		return 2
	}

	serverArg := fs.Arg(0)
	host, port, err := parseServer(serverArg, o.port)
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

	types, err := parseTypes(o.types)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	if !o.json {
		fmt.Fprintf(os.Stderr, "Testing %s (%d name(s)) over UDP, TCP, DoT and DoH...\n",
			net.JoinHostPort(o.server, strconv.Itoa(o.port)), len(o.names))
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
	}
	report := checker.Run(cfg)

	if o.json {
		data, err := report.JSON()
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: encoding JSON:", err)
			return 1
		}
		fmt.Println(string(data))
	} else {
		ui.New(os.Stdout, o.forceColor, o.noColor).PrintReport(report)
	}
	return report.ExitCode(o.strict)
}

// parseServer accepts "host", "host:port", "[v6]:port" and plain IPv6.
func parseServer(s string, defPort int) (string, int, error) {
	if s == "" {
		return "", 0, fmt.Errorf("empty server")
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, fmt.Errorf("invalid port in %q", s)
		}
		return host, p, nil
	}
	return s, defPort, nil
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
