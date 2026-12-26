// Package dnsvalidate is the program dns-validate. It is a package so that dns-mcp can run it too.
package dnsvalidate

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/validate"
)

const prog = "dns-validate"

const usage = `
  %s [flags] <name> [type...]
  %s [flags] -dane <host:port>

  Asks the authoritative servers, from the root, or a resolver with -server.
  Each answer is secure, insecure (provably not signed), bogus (it fails the
  proof) or indeterminate (nothing could be proved).

Examples:
  %s www.example.com
  %s -strict -expires 7d example.com SOA MX
  %s -server 9.9.9.9 www.example.com A AAAA     # and does it validate?
  %s -dane mail.example.com:25                  # STARTTLS on port 25 and 587
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

// run returns 0 when the answers could be judged, whatever the result; 1 when
// none could, or with -strict when one is bogus, there are warnings or a service of
// -dane could not be judged; and 2 on usage errors. A service whose TLSA records are
// good is judged when its certificate is compared with them.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "DNSSEC validation", usage, stdout, stderr)
	a.StrictFlag()
	conn := a.ConnFlags(3 * time.Second)
	var danes cli.List
	a.Var(&danes, "dane", "compare the certificate of host:port with its TLSA records; may be repeated")
	var (
		server   = a.String("server", "", "resolver to ask instead of the authoritative servers: host[:port], tcp://, dot:// or https://")
		anchor   = a.String("anchor", "", "file with the trust anchors: DS or DNSKEY records, BIND's trust-anchors or IANA's XML (default: the Internet root)")
		roots    = a.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port     = a.Int("port", 53, "port of every authoritative server, for labs")
		expires  = a.String("expires", "", "warn when a signature ends before this, such as 7d")
		starttls = a.String("starttls", "auto", "how to start TLS with -dane: smtp, none or auto (smtp on ports 25 and 587)")
		maxTime  = a.Duration("max-time", 10*time.Minute, "time limit for the whole run; what is left is indeterminate")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	if a.NArg() == 0 && len(danes) == 0 {
		return a.Fail("no name to validate (see -h)")
	}
	if *port < 1 || *port > 65535 || conn.Timeout <= 0 || *maxTime <= 0 {
		return a.Fail("the port or a time limit is invalid")
	}
	if *starttls != "auto" && *starttls != "smtp" && *starttls != "none" {
		return a.Fail("-starttls must be smtp, none or auto")
	}
	cfg := validate.Config{Validator: &validate.Validator{Anchors: []validate.Anchor{validate.RootAnchor()}, Deadline: time.Now().Add(*maxTime)}}
	var err error
	if *anchor != "" {
		if cfg.Validator.Anchors, err = validate.LoadAnchors(*anchor); err != nil {
			return a.Fail("%v", err)
		}
	}
	if *expires != "" {
		n, err := dnsmsg.ParsePeriod(*expires)
		if err != nil {
			return a.Fail("-expires: %v", err)
		}
		cfg.Expires = time.Duration(n) * time.Second
	}
	if a.NArg() > 0 {
		name, err := dnsmsg.SanitizeName(a.Arg(0))
		if err != nil {
			return a.Fail("invalid name %q: %v", a.Arg(0), err)
		}
		types := a.Args()[1:]
		if len(types) == 0 {
			types = []string{"A"}
		}
		for _, t := range types {
			typ, ok := dnsmsg.TypeByName(strings.ToUpper(t))
			if !ok || typ == dnsmsg.TypeAXFR || typ == dnsmsg.TypeIXFR || typ == dnsmsg.TypeRRSIG || typ == dnsmsg.TypeANY {
				return a.Fail("invalid record type %q", t)
			}
			cfg.Questions = append(cfg.Questions, answer.Question{Name: name, Type: dnsmsg.TypeName(typ)})
		}
	}
	for _, s := range danes {
		host, p, err := net.SplitHostPort(s)
		n, perr := strconv.Atoi(p)
		if err != nil || perr != nil || n < 1 || n > 65535 {
			return a.Fail("-dane needs host:port, not %q", s)
		}
		if host, err = dnsmsg.SanitizeName(host); err != nil {
			return a.Fail("-dane: %v", err)
		}
		d := validate.Dane{Host: dnsmsg.LowerName(host), Port: n, Timeout: conn.Timeout + 5*time.Second}
		if *starttls == "smtp" || *starttls == "auto" && (n == 25 || n == 587) {
			d.StartTLS = "smtp"
		}
		cfg.Dane = append(cfg.Dane, d)
	}
	if *server != "" {
		if *roots != "" {
			return a.Fail("-root cannot be combined with -server")
		}
		srv, err := conn.Server(*server)
		if err != nil {
			return a.Fail("%v", err)
		}
		cfg.Resolver, cfg.Validator.Ask = &srv, validate.Resolver(srv)
	} else {
		rootServers, err := iterate.ParseRoots(*roots)
		if err != nil {
			return a.Fail("%v", err)
		}
		cfg.Validator.Ask = validate.Authoritative(&iterate.Walker{Roots: rootServers, Exchange: iterate.Until(cfg.Validator.Deadline, iterate.NetExchanger(*port, conn.Timeout)), IPv6: iterate.UseIPv6(*roots)})
	}

	r, outcomes := validate.Run(cfg)
	if a.JSON() {
		return a.ReportWith(r, map[string]any{"answers": outcomes})
	}
	code := a.Report(r)
	for _, o := range outcomes {
		p := a.UI()
		fmt.Fprintf(stdout, "  %s %s: %s\n", p.Name(o.Name), o.Type, o.Status)
		for _, h := range o.Hops {
			for _, rr := range h.Records {
				fmt.Fprintln(stdout, "    "+p.Record(rr))
			}
		}
	}
	return code
}
