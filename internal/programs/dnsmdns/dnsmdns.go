// Package dnsmdns is the program dns-mdns. It is a package so that dns-mcp can run it too.
package dnsmdns

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mdns"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

const prog = "dns-mdns"

const usage = `
  %s [flags]                       every service of the local network
  %s [flags] -service <type>       services of a type, such as _http._tcp
  %s [flags] <name> [type...]      asks for a name; without a dot, in local
  %s [flags] <address>             asks for the name of an address

Examples:
  %s
  %s -service _ipp._tcp
  %s printer
  %s -i en0 -wait 3s printer.local A AAAA
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

type answerLine struct {
	From   string `json:"from"`
	Record string `json:"record"`
}

// run returns 0 when something answered, 1 when nothing did, or with -strict
// when there was a conflict or a fault, and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "multicast DNS and service discovery", usage, stdout, stderr)
	var services cli.List
	a.Var(&services, "service", "type of service to look for; may be repeated")
	var (
		iface  = a.String("i", "", "interface to use (default: all with multicast)")
		wait   = a.Duration("wait", 2*time.Second, "how long to wait for the answers to each question")
		v4     = a.Bool("4", false, "use only IPv4")
		v6     = a.Bool("6", false, "use only IPv6")
		to     = a.String("to", "", "ask only this address[:port] instead of the whole network")
		strict = a.Bool("strict", false, "exit 1 on conflicts, incomplete services and malformed answers too")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	switch {
	case *v4 && *v6:
		return a.Fail("-4 and -6 cannot be combined")
	case *wait < 10*time.Millisecond || *wait > time.Minute:
		return a.Fail("-wait must be between 10ms and 1m")
	case len(services) > 0 && a.NArg() > 0:
		return a.Fail("-service does not go with a name")
	case *to != "" && *iface != "":
		return a.Fail("-to does not go with -i")
	}
	for i, s := range services {
		s = strings.TrimSuffix(s, ".")
		if !strings.HasSuffix(strings.ToLower(s), ".local") {
			s += ".local"
		}
		if _, err := dnsmsg.EncodeName(nil, s); err != nil || !strings.HasPrefix(s, "_") {
			return a.Fail("a type of service is like _http._tcp, not %q", services[i])
		}
		services[i] = s
	}
	var qs []dnsmsg.Question
	if a.NArg() > 0 {
		name, types := a.Arg(0), a.Args()[1:]
		if addr, err := netip.ParseAddr(name); err == nil {
			name = query.ReverseName(addr)
			if len(types) == 0 {
				types = []string{"PTR"}
			}
		} else if !strings.Contains(strings.TrimSuffix(name, "."), ".") {
			name = strings.TrimSuffix(name, ".") + ".local"
		}
		// Instances of services have spaces and capitals: only the size matters.
		if _, err := dnsmsg.EncodeName(nil, name); err != nil {
			return a.Fail("invalid name %q: %v", name, err)
		}
		if len(types) == 0 {
			types = []string{"A", "AAAA"}
		}
		for _, t := range types {
			typ, ok := dnsmsg.TypeByName(strings.ToUpper(t))
			if !ok {
				return a.Fail("unknown type %q", t)
			}
			qs = append(qs, dnsmsg.Question{Name: strings.TrimSuffix(name, "."), Type: typ})
		}
	}
	var network mdns.Network
	var err error
	if *to != "" {
		addr, perr := netip.ParseAddrPort(*to)
		if perr != nil {
			ip, ierr := netip.ParseAddr(*to)
			if ierr != nil {
				return a.Fail("-to needs an address, not %q", *to)
			}
			addr = netip.AddrPortFrom(ip, mdns.Port)
		}
		network, err = mdns.Unicast(addr)
	} else {
		if *iface != "" {
			if _, ierr := net.InterfaceByName(*iface); ierr != nil {
				return a.Fail("%s: %v", *iface, ierr)
			}
		}
		network, err = mdns.Open(*iface, !*v6, !*v4)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	defer network.Close()
	s := &mdns.Session{Net: network, Wait: *wait}
	out := struct {
		Tool      string         `json:"tool_version"`
		Answers   []answerLine   `json:"answers,omitempty"`
		Services  []mdns.Service `json:"services,omitempty"`
		Conflicts []string       `json:"conflicts,omitempty"`
		Malformed []string       `json:"malformed,omitempty"`
		Skipped   int            `json:"questions_skipped,omitempty"`
	}{Tool: version.Version}
	if len(qs) > 0 {
		if err = s.Ask(qs...); err == nil {
			for _, q := range qs {
				for _, r := range s.Find(q.Name, q.Type) {
					out.Answers = append(out.Answers, answerLine{r.From.String(),
						fmt.Sprintf("%s %d IN %s %s", dnsmsg.Dotted(r.Name), r.TTL, dnsmsg.TypeName(r.Type), r.Text)})
				}
			}
		}
	} else {
		out.Services, err = s.Discover(services)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	out.Conflicts, out.Malformed = s.Conflicts(), s.Malformed
	faults := len(out.Conflicts) + len(out.Malformed)
	if out.Skipped = s.Skipped; out.Skipped > 0 {
		faults++
		fmt.Fprintf(stderr, "warning: the network announces too many services: %d question(s) were not asked, so the list is not complete\n", out.Skipped)
	}
	for _, sv := range out.Services {
		if sv.Problem != "" {
			faults++
		}
	}
	if a.JSON() {
		if !a.WriteJSON(out, "answers", "services", "conflicts", "malformed") {
			return 1
		}
	} else {
		p := a.UI()
		for _, l := range out.Answers {
			fmt.Fprintln(stdout, p.Record(l.Record)+p.Dim("  from "+l.From))
		}
		last := ""
		for _, sv := range out.Services {
			if sv.Type != last {
				last = sv.Type
				fmt.Fprintln(stdout, p.Title(strings.TrimSuffix(sv.Type, ".local")))
			}
			fmt.Fprintf(stdout, "  %s\n", p.Name(sv.Instance))
			if sv.Host != "" {
				fmt.Fprintf(stdout, "    %s port %d  %s\n", sv.Host, sv.Port, strings.Join(sv.Addresses, " "))
			}
			if len(sv.Text) > 0 {
				fmt.Fprintln(stdout, "    "+p.Dim(strings.Join(sv.Text, " ")))
			}
			if sv.Problem != "" {
				fmt.Fprintln(stdout, "    "+p.Mark(report.StatusWarn, sv.Problem))
			}
		}
		for _, c := range out.Conflicts {
			fmt.Fprintln(stdout, p.Mark(report.StatusFail, "conflict: "+c))
		}
		for _, m := range out.Malformed {
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, "malformed answer from "+m))
		}
	}
	if len(out.Answers)+len(out.Services) == 0 {
		hint := ""
		if len(qs)+len(services) == 0 {
			hint = "; some devices do not list what they offer (RFC 6763 section 9), so also try -service _http._tcp, for example"
		}
		fmt.Fprintln(stderr, "error: nothing answered"+hint)
		return 1
	}
	if *strict && faults > 0 {
		return 1
	}
	return 0
}
