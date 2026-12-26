// Package dnsbench is the program dns-bench. It is a package so that dns-mcp can run it too.
package dnsbench

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/external"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/tsig"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-bench"

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, os.Stdout, os.Stderr)
}

// run returns 0 after a run, 1 when the server gave no valid answer or lost
// more than -max-loss, and 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	o := cli.OutputFlags(fs, stdout)
	var (
		qps       = fs.Int("qps", 100, fmt.Sprintf("queries per second, at most %d", bench.MaxQPS))
		duration  = fs.Duration("duration", 10*time.Second, fmt.Sprintf("how long to send, at most %s", bench.MaxDuration))
		inFlight  = fs.Int("in-flight", 500, fmt.Sprintf("queries waiting for an answer at the same time, at most %d", bench.MaxInFlight))
		types     = fs.String("types", "A", "comma-separated record types for names given without one")
		file      = fs.String("file", "", "file with one name per line, optionally followed by types")
		noRecurse = fs.Bool("norecurse", false, "ask without recursion (RD=0), for authoritative servers")
		timeout   = fs.Duration("timeout", 2*time.Second, "how long to wait for each answer")
		insecure  = fs.Bool("insecure", false, "skip TLS certificate verification")
		maxLoss   = fs.Float64("max-loss", 100, "exit 1 when more than this percentage of the queries got no valid answer")
		ramp      = fs.Int("ramp", 0, "find the rate that the server holds: rise to -qps in this many steps, and stop at the first that loses too much (more than -max-loss, by default 1%); lasts 1m by default")
		noEDNS    = fs.Bool("noedns", false, "ask without EDNS")
		do        = fs.Bool("dnssec", false, "ask for the DNSSEC records (DO=1)")
		updZone   = fs.String("update-zone", "", "send dynamic updates of this zone instead of queries; it writes TXT records with a name of its own and removes them at the end")
		key       = fs.String("tsig", "", "sign with this key, [algorithm:]name:secret; other users of the computer can see it, so prefer -tsig-file")
		keyFile   = fs.String("tsig-file", "", "file with the TSIG key, as written by tsig-keygen")
		tools     = fs.String("external", "", "then make the same run with this installed tool of another project, and attach what it says: "+external.DNSPerf)
		yes       = fs.Bool("yes", false, "confirm that you may load-test a server outside private networks")
		showVer   = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS load measurement

Usage:
  %[1]s [flags] <server> <name> [name...]
  %[1]s [flags] -update-zone <zone> <server>

  The server is host[:port], tcp://host, dot://host or https://host/dns-query.
  Only test servers that you run or have permission to load. Outside private
  networks, -yes is required.

Examples:
  %[1]s 192.168.0.53 example.com
  %[1]s -qps 2000 -duration 1m -max-loss 0.1 192.168.0.53 example.com
  %[1]s -norecurse -file names.txt tcp://10.0.0.53
  %[1]s -ramp 20 -qps 20000 192.168.0.53 example.com
  %[1]s -qps 50 -update-zone lab.example -tsig-file key.conf 192.168.0.53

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
	if fs.NArg() < 1 {
		return fail("need a DNS server and at least one name (see -h)")
	}
	if *timeout <= 0 {
		return fail("the timeout must be positive")
	}
	if !(*maxLoss >= 0 && *maxLoss <= 100) {
		return fail("-max-loss must be between 0 and 100")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if *ramp != 0 {
		if !set["max-loss"] {
			*maxLoss = 1
		}
		if !set["duration"] {
			*duration = time.Minute
		}
	}
	switch {
	case *ramp < 0 || *ramp == 1 || *ramp > 1000 || *ramp > *qps:
		return fail("-ramp needs between 2 and 1000 steps, and not more than -qps")
	case *noEDNS && *do:
		return fail("-dnssec needs EDNS")
	case *updZone != "" && (fs.NArg() != 1 || *file != ""):
		return fail("-update-zone takes a server and no names")
	}
	if *updZone != "" {
		zone, err := dnsmsg.SanitizeName(*updZone)
		if err != nil || zone == "" || zone == "." {
			return fail("invalid zone %q", *updZone)
		}
		*updZone = strings.TrimSuffix(zone, ".")
	}
	tsigKey, err := tsig.Load(*key, *keyFile)
	if err != nil {
		return fail("%v", err)
	}
	srv, err := answer.ParseServer(fs.Arg(0), *timeout, *insecure)
	if err != nil {
		return fail("%v", err)
	}
	srv.Recursive = !*noRecurse
	lines := fs.Args()[1:]
	if *file != "" {
		data, err := os.ReadFile(*file)
		if err != nil {
			return fail("%v", err)
		}
		lines = append(lines, strings.Split(string(data), "\n")...)
	}
	questions, err := answer.ParseQuestions(lines, strings.Split(strings.ReplaceAll(*types, " ", ""), ","))
	if err != nil {
		return fail("%v", err)
	}
	cfg := bench.Config{Server: srv, Questions: questions, QPS: *qps, Duration: *duration, InFlight: *inFlight,
		NoEDNS: *noEDNS, DO: *do, Key: tsigKey, UpdateZone: *updZone}
	if err := cfg.Validate(); err != nil {
		return fail("%v", err)
	}
	others, err := external.Parse(*tools, external.DNSPerf)
	if err != nil {
		return fail("%v", err)
	}
	if len(others) > 0 {
		if *ramp > 0 {
			return fail("-external does not go with -ramp")
		}
		if err := external.CheckLoad(cfg); err != nil {
			return fail("%v", err)
		}
	}
	outside, err := bench.Pin(ctx, &cfg.Server, *timeout)
	if err != nil {
		return fail("%v", err)
	}
	if outside.IsValid() && !*yes {
		return fail("%s (%s) is not in a private network. Load-testing a server without permission may be treated as an attack; "+
			"if you run it or have permission, repeat with -yes", fs.Arg(0), outside)
	}

	if *ramp > 0 {
		return runRamp(ctx, cfg, *ramp, *maxLoss, fs.Arg(0), o, stderr)
	}
	what := "queries"
	if cfg.UpdateZone != "" {
		what = "updates of " + cfg.UpdateZone
	}
	fmt.Fprintf(stderr, "Sending %d %s per second to %s for %s; Ctrl-C to stop\n", cfg.QPS, what, fs.Arg(0), cfg.Duration)
	res, err := bench.Run(ctx, cfg)
	if err != nil {
		return fail("%v", err)
	}
	res.Server = fs.Arg(0)
	var attached []external.Result
	if len(others) > 0 && ctx.Err() == nil {
		fmt.Fprintf(stderr, "Sending the same load with %s\n", external.DNSPerf)
		attached = []external.Result{external.Load(ctx, cfg)}
	}
	if o.JSON() {
		err := o.WriteJSON(struct {
			Tool string `json:"tool_version"`
			bench.Result
			External []external.Result `json:"external,omitempty"`
		}{version.Version, res, attached}, "external")
		if err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
	} else {
		printText(o.UI(), stdout, res, *maxLoss)
		if len(attached) > 0 {
			external.Print(o.UI(), stdout, attached)
		}
	}
	if res.Answered == 0 || res.LossPercent > *maxLoss || res.Leftover != "" || cfg.UpdateZone != "" && res.Rcodes["NOERROR"] == 0 {
		return 1
	}
	return 0
}

// runRamp returns 0 when the server held at least the first step.
func runRamp(ctx context.Context, cfg bench.Config, steps int, maxLoss float64, name string, o *cli.Output, stderr io.Writer) int {
	stdout, p := o.Out, o.UI()
	fmt.Fprintf(stderr, "Rising to %d queries per second to %s in %d steps, for up to %s; Ctrl-C to stop\n", cfg.QPS, name, steps, cfg.Duration)
	if !o.JSON() {
		fmt.Fprintf(stdout, "%s\n%s\n", p.Title(name), p.Dim(fmt.Sprintf("%10s %10s %8s %9s %9s %9s  ms  rcodes", "target/s", "answered/s", "lost", "avg", "p95", "max")))
	}
	res, err := bench.Ramp(ctx, cfg, steps, maxLoss, func(r bench.Result) {
		switch {
		case o.Lines():
			r.Server = name
			_ = o.Line("steps", r)
		case !o.JSON():
			status := report.StatusPass
			if r.LossPercent > maxLoss {
				status = report.StatusFail
			}
			fmt.Fprintf(stdout, "%10d %10.1f %s %9.2f %9.2f %9.2f      %s\n", r.TargetQPS, r.AnsweredQPS, p.Paint(status, fmt.Sprintf("%7.2f%%", r.LossPercent)), r.Latency.Avg, r.Latency.P95, r.Latency.Max, rcodes(r.Rcodes))
		}
	})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	leftover := ""
	for i := range res.Steps {
		res.Steps[i].Server = name
		if l := res.Steps[i].Leftover; l != "" {
			leftover = l
		}
	}
	if o.JSON() {
		if o.Lines() {
			res.Steps = nil // already written
		}
		err := o.WriteJSON(struct {
			Tool string `json:"tool_version"`
			bench.RampResult
		}{version.Version, res}, "steps")
		if err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
	} else {
		fmt.Fprintln(stdout)
		if res.HeldQPS > 0 {
			fmt.Fprintln(stdout, p.Mark(report.StatusPass, fmt.Sprintf("holds %d/s; the most answered was %.1f/s", res.HeldQPS, res.MaxAnsweredQPS)))
		} else {
			fmt.Fprintln(stdout, p.Mark(report.StatusFail, "does not hold even the first step"))
		}
		if failed, answered := failures(res); float64(failed) > maxLoss/100*float64(answered) {
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, fmt.Sprintf(
				"at %d/s, %d of the %d answers were errors (neither NOERROR nor NXDOMAIN), which do not count as lost", res.HeldQPS, failed, answered)))
		}
		switch {
		case res.OwnLimit:
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, res.Stopped+", so the limit of the server is not known"))
		case res.Stopped != "":
			fmt.Fprintln(stdout, p.Mark(report.StatusInfo, "stopped: "+res.Stopped))
		default:
			fmt.Fprintln(stdout, p.Mark(report.StatusInfo, "the limit was not reached; try a higher -qps"))
		}
		if leftover != "" {
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, "test records left in the zone: "+leftover))
		}
	}
	if res.HeldQPS == 0 || leftover != "" {
		return 1
	}
	return 0
}

// failures counts the answers with an error at the highest rate held.
func failures(res bench.RampResult) (failed, answered int) {
	for _, s := range res.Steps {
		if s.TargetQPS == res.HeldQPS {
			return s.Answered - s.Rcodes["NOERROR"] - s.Rcodes["NXDOMAIN"], s.Answered
		}
	}
	return 0, 0
}

// rcodes lists how many answers had each response code.
func rcodes(counts map[string]int) string {
	var codes []string
	for rc, n := range counts {
		codes = append(codes, fmt.Sprintf("%s %d", rc, n))
	}
	sort.Strings(codes)
	return strings.Join(codes, ", ")
}

func printText(p *ui.Printer, w io.Writer, r bench.Result, maxLoss float64) {
	row := func(label, value string) { fmt.Fprintf(w, "  %s %s\n", p.Dim(fmt.Sprintf("%-10s", label)), value) }
	fmt.Fprintf(w, "%s\n", p.Title(r.Server))
	note := ""
	if r.Interrupted {
		note = ", interrupted"
	}
	row("sent", fmt.Sprintf("%d in %.1f s (%.1f/s, target %d/s%s)", r.Sent, r.Seconds, r.SentQPS, r.TargetQPS, note))
	row("answered", fmt.Sprintf("%d (%.1f/s)", r.Answered, r.AnsweredQPS))
	row("lost", fmt.Sprintf("%.2f%%: %d timeouts, %d network errors, %d invalid responses", r.LossPercent, r.Timeouts, r.NetErrors, r.Invalid))
	if len(r.Rcodes) > 0 {
		row("rcodes", rcodes(r.Rcodes))
		l := r.Latency
		row("latency", fmt.Sprintf("min %.2f  avg %.2f  p50 %.2f  p95 %.2f  p99 %.2f  max %.2f  stddev %.2f ms", l.Min, l.Avg, l.P50, l.P95, l.P99, l.Max, l.StdDev))
	}
	if r.Truncated > 0 {
		row("truncated", fmt.Sprintf("%d answers with TC=1; use tcp:// to measure them whole", r.Truncated))
	}
	if r.LastError != "" {
		row("last error", r.LastError)
	}
	fmt.Fprintln(w)
	if r.NotSent > 0 {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, fmt.Sprintf(
			"%d queries were not sent: too many were waiting for an answer (see -in-flight), so the target rate was not reached", r.NotSent)))
	} else if !r.Interrupted && r.SentQPS < 0.95*float64(r.TargetQPS) {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, "this computer could not keep the target rate"))
	}
	if r.Leftover != "" {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, "test records left in the zone: "+r.Leftover))
	}
	switch {
	case r.Answered == 0:
		fmt.Fprintln(w, p.Mark(report.StatusFail, "no valid answer"))
	case r.LossPercent > maxLoss:
		fmt.Fprintln(w, p.Mark(report.StatusFail, fmt.Sprintf("loss of %.2f%% is above the limit of %g%%", r.LossPercent, maxLoss)))
	case maxLoss < 100:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("loss of %.2f%% is within the limit of %g%%", r.LossPercent, maxLoss)))
	}
}
