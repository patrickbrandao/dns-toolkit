// Package dnspropagation is the program dns-propagation. It is a package so that dns-mcp can run it too.
package dnspropagation

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/atlas"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/propagation"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-propagation"

// minInterval keeps -wait from hammering public resolvers.
const minInterval = 5 * time.Second

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second signal ends the program at once
	return run(ctx, args, os.Stdout, os.Stderr)
}

var errInterrupted = errors.New("interrupted")

// await is f, but it returns when ctx ends, even with a question on its way.
func await[T any](ctx context.Context, f func() (T, error)) (T, error) {
	type result struct {
		value T
		err   error
	}
	done := make(chan result, 1)
	go func() {
		v, err := f()
		done <- result{v, err}
	}()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		var none T
		return none, errInterrupted
	}
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ", ") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// run returns 0 when the propagation is complete, 1 when it is not or could
// not be judged, and 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := cli.OutputFlags(fs, stdout)
	var expect listFlag
	fs.Var(&expect, "expect", "value the answer must have; repeat for several (default: ask the zone's own servers)")
	var (
		resolvers = fs.String("resolvers", "", "comma-separated resolvers to use instead of the built-in list")
		file      = fs.String("resolvers-file", "", `file with one "server [name]" per line, instead of the built-in list`)
		list      = fs.Bool("list", false, "print the built-in resolvers and exit")
		wait      = fs.Duration("wait", 0, "keep checking until complete, for at most this long")
		interval  = fs.Duration("interval", 30*time.Second, "time between checks with -wait")
		timeout   = fs.Duration("timeout", 3*time.Second, "timeout per DNS query")
		maxTime   = fs.Duration("max-time", 10*time.Minute, "time limit to find the current answer at the zone's own servers, in each check")
		insecure  = fs.Bool("insecure", false, "skip TLS certificate verification")
		roots     = fs.String("root", "", "comma-separated root server addresses (default: the Internet root)")
		port      = fs.Int("port", 53, "port of the zone's own servers, for labs")
		probes    = fs.Int("atlas", 0, fmt.Sprintf("ask this many probes of RIPE Atlas, at most %d, instead of the resolvers: it sends the name to them, spends credits and needs -yes and an API key", atlas.MaxProbes))
		from      = fs.String("atlas-from", "", "comma-separated country codes or regions of RIPE Atlas for the probes, such as BR,US or europe (default: every continent)")
		atlasID   = fs.Int("atlas-id", 0, "read this measurement of RIPE Atlas instead of creating one; if it is public, no key is needed")
		private   = fs.Bool("atlas-private", false, "do not make the measurement public; the key must also allow reading private results")
		keyFile   = fs.String("atlas-key-file", "", "file with the API key of RIPE Atlas (default: the variable "+atlas.KeyVariable+")")
		atlasWait = fs.Duration("atlas-wait", 3*time.Minute, fmt.Sprintf("how long to wait for the results of the probes, at most %s", atlas.MaxWait))
		yes       = fs.Bool("yes", false, "with -atlas, confirm the cost and that the name goes to third parties")
		showVer   = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS propagation checker

Usage:
  %[1]s [flags] <name> [type]

  The type is A by default. A resolver is host[:port], tcp://host, dot://host
  or https://host/dns-query.

Examples:
  %[1]s www.example.com
  %[1]s -expect 192.0.2.10 www.example.com A
  %[1]s -wait 30m example.com MX
  %[1]s -atlas 20 -atlas-from BR,US,europe -yes www.example.com
  %[1]s -resolvers 192.0.2.1,192.0.2.2 example.com NS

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
	if *list && o.JSON() {
		err := o.WriteJSON(struct {
			Tool      string   `json:"tool_version"`
			Resolvers []string `json:"resolvers"`
		}{version.Version, propagation.PublicResolvers}, "resolvers")
		if err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
		return 0
	}
	if *list {
		for _, r := range propagation.PublicResolvers {
			server, name, _ := strings.Cut(r, " ")
			fmt.Fprintln(stdout, o.UI().Name(server), name)
		}
		return 0
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 2
	}

	if fs.NArg() < 1 || fs.NArg() > 2 {
		return fail("need a name and at most one record type (see -h)")
	}
	questions, err := answer.ParseQuestions([]string{strings.Join(fs.Args(), " ")}, []string{"A"})
	switch {
	case err != nil:
		return fail("%v", err)
	case len(questions) != 1:
		return fail("need exactly one name and one record type")
	case *resolvers != "" && *file != "":
		return fail("-resolvers and -resolvers-file cannot be combined")
	case *timeout <= 0:
		return fail("the timeout must be positive")
	case *maxTime <= 0:
		return fail("-max-time must be positive")
	case *wait < 0 || *wait > 0 && *interval < minInterval:
		return fail("-interval must be at least %s", minInterval)
	case *port < 1 || *port > 65535:
		return fail("invalid port %d", *port)
	}
	q := questions[0]
	if t, _ := dnsmsg.TypeByName(q.Type); t == dnsmsg.TypeOPT || t >= 128 && t <= 255 {
		return fail("%s is not the type of a record: ask for one type, such as A or MX", q.Type)
	}

	for _, v := range expect {
		if err := answer.CheckValue(q.Type, v); err != nil {
			return fail("-expect: %v", err)
		}
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	useAtlas := set["atlas"] || set["atlas-id"]
	for _, name := range []string{"atlas-from", "atlas-private", "yes"} {
		if set[name] && !set["atlas"] {
			return fail("-%s only works with -atlas", name)
		}
	}
	for _, name := range []string{"atlas-key-file", "atlas-wait"} {
		if set[name] && !useAtlas {
			return fail("-%s only works with -atlas or -atlas-id", name)
		}
	}
	for _, name := range []string{"resolvers", "resolvers-file", "wait", "interval", "insecure"} {
		if set[name] && useAtlas {
			return fail("-%s does not go with RIPE Atlas: the probes ask their own resolvers, once", name)
		}
	}
	lines := propagation.PublicResolvers
	if *resolvers != "" {
		lines = strings.Split(*resolvers, ",")
	} else if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return fail("%v", err)
		}
		lines = strings.Split(string(data), "\n")
	}
	targets, err := propagation.ParseResolvers(lines, *timeout, *insecure)
	if err != nil {
		return fail("%v", err)
	}
	if len(targets) == 0 {
		return fail("no resolvers to check")
	}
	rootServers, err := iterate.ParseRoots(*roots)
	if err != nil {
		return fail("%v", err)
	}

	expected := func() (propagation.Expected, error) {
		exp := propagation.Expected{Values: expect}
		if len(expect) == 0 {
			// A new walk each time: the delegation itself may be changing.
			limit := iterate.NewLimit(*maxTime)
			w := &iterate.Walker{Roots: rootServers, Exchange: limit.Exchanger(iterate.NetExchanger(*port, *timeout)), IPv6: iterate.UseIPv6(*roots)}
			var err error
			exp, err = propagation.Authoritative(w, q)
			if limit.Over() {
				err = iterate.ErrDeadline // some server may not have been asked
			}
			if err != nil {
				return exp, fmt.Errorf("cannot tell the current answer: %w (use -expect to give it)", err)
			}
		}
		return exp, nil
	}
	check := func() (propagation.Round, error) {
		exp, err := expected()
		if err != nil {
			return propagation.Round{}, err
		}
		return propagation.Check(q, exp, targets), nil
	}

	if useAtlas {
		a := atlasRun{q: q, id: *atlasID, public: !*private, wait: *atlasWait, yes: *yes, base: atlasBase}
		if set["atlas"] {
			if set["atlas-id"] {
				return fail("-atlas creates a measurement and -atlas-id reads one: use only one of them")
			}
			if a.from, err = atlas.ParseSources(*from, *probes); err != nil {
				return fail("%v", err)
			}
		} else if *atlasID < 1 {
			return fail("invalid measurement %d", *atlasID)
		}
		if *atlasWait <= 0 || *atlasWait > atlas.MaxWait {
			return fail("-atlas-wait must be positive and at most %s", atlas.MaxWait)
		}
		if a.key, err = atlas.LoadKey(*keyFile); err != nil {
			return fail("%v", err)
		}
		return a.run(ctx, o, func() (propagation.Expected, error) { return await(ctx, expected) }, stderr)
	}

	deadline := time.Now().Add(*wait)
	for {
		round, err := await(ctx, check)
		if errors.Is(err, errInterrupted) {
			fmt.Fprintln(stderr, "interrupted")
			return 1
		}
		pause := min(*interval, time.Until(deadline)) // the last check is at the deadline
		if err == nil && round.Complete || pause <= 0 {
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return 1
			}
			if o.JSON() {
				if err := printJSON(o, q, round, nil); err != nil {
					fmt.Fprintln(stderr, "error: writing JSON:", err)
					return 1
				}
			} else {
				printText(o.UI(), stdout, q, round)
			}
			if !round.Complete {
				return 1
			}
			return 0
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
		} else {
			fmt.Fprintf(stderr, "%s %s; next check in %s\n", round.Time.Format(time.RFC3339), summary(round), pause.Round(time.Second))
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(stderr, "interrupted")
			return 1
		case <-time.After(pause):
		}
	}
}

func summary(r propagation.Round) string {
	c := r.Counts
	s := fmt.Sprintf("%d of %d resolver(s) have the current answer", c.Current, c.Current+c.Outdated+c.Failing)
	if c.Unavailable > 0 {
		s += fmt.Sprintf("; %d gave no answer", c.Unavailable)
	}
	if len(r.Expected.Sets) > 1 {
		s += "; the zone's own servers disagree"
	}
	return s
}

func printJSON(o *cli.Output, q answer.Question, r propagation.Round, a *atlasInfo) error {
	return o.WriteJSON(struct {
		Tool string `json:"tool_version"`
		answer.Question
		propagation.Round
		Atlas *atlasInfo `json:"atlas,omitempty"`
	}{version.Version, q, r, a}, "resolvers")
}

func printText(p *ui.Printer, w io.Writer, q answer.Question, r propagation.Round) {
	fmt.Fprintf(w, "%s\n", p.Title(q.String()))
	if r.Expected.Values != nil {
		fmt.Fprintf(w, "Expected: %s\n", strings.Join(r.Expected.Values, ", "))
	}
	for _, s := range r.Expected.Sets {
		fmt.Fprintf(w, "Zone's servers: %s  %s\n", s, p.Dim(fmt.Sprintf("(%d server(s))", len(s.Servers))))
		if len(r.Expected.Sets) > 1 {
			fmt.Fprintln(w, "    "+p.Dim(strings.Join(s.Servers, ", ")))
		}
	}
	for _, u := range r.Expected.Unanswered {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, "zone's server "+u))
	}
	fmt.Fprintln(w)
	marks := map[propagation.State]report.Status{
		propagation.Current: report.StatusPass, propagation.Outdated: report.StatusFail,
		propagation.Failing: report.StatusFail, propagation.Unavailable: report.StatusSkip,
	}
	for _, s := range r.Statuses {
		detail := strings.Join(s.Answer, ", ")
		switch {
		case s.Error != "":
			detail = s.Error
		case detail == "" && s.Rcode == "NOERROR":
			detail = "no record of this type"
		case detail == "":
			detail = s.Rcode
		}
		if s.State == propagation.Outdated && s.TTL > 0 {
			detail += fmt.Sprintf("  (expires within %s)", time.Duration(s.TTL)*time.Second)
		}
		fmt.Fprintf(w, "%s %s %s\n", p.Mark(marks[s.State], fmt.Sprintf("%-11s", s.State)),
			p.Dim(fmt.Sprintf("%-16s %-28s", s.Resolver, s.Name)), detail)
	}
	status := report.StatusFail
	if r.Complete {
		status = report.StatusPass
	}
	fmt.Fprintln(w, "\n"+p.Mark(status, summary(r)))
}
