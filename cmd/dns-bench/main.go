// Command dns-bench sends DNS queries at a fixed rate and reports how the
// server answered: rate, loss, response codes and latency percentiles.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-bench"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

// run returns 0 after a run, 1 when the server gave no valid answer or lost
// more than -max-loss, and 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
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
		yes       = fs.Bool("yes", false, "confirm that you may load-test a server outside private networks")
		asJSON    = fs.Bool("json", false, "emit JSON on stdout")
		noColor   = fs.Bool("no-color", false, "disable ANSI colours")
		color     = fs.Bool("color", false, "force ANSI colours even when stdout is not a TTY")
		showVer   = fs.Bool("version", false, "print version and exit")
	)
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS load measurement

Usage:
  %[1]s [flags] <server> <name> [name...]

  The server is host[:port], tcp://host, dot://host or https://host/dns-query.
  Only test servers that you run or have permission to load. Outside private
  networks, -yes is required.

Examples:
  %[1]s 192.168.0.53 example.com
  %[1]s -qps 2000 -duration 1m -max-loss 0.1 192.168.0.53 example.com
  %[1]s -norecurse -file names.txt tcp://10.0.0.53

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
	cfg := bench.Config{Server: srv, Questions: questions, QPS: *qps, Duration: *duration, InFlight: *inFlight}
	if err := cfg.Validate(); err != nil {
		return fail("%v", err)
	}
	outside, err := pin(ctx, &cfg.Server, *timeout)
	if err != nil {
		return fail("%v", err)
	}
	if outside.IsValid() && !*yes {
		return fail("%s (%s) is not in a private network. Load-testing a server without permission may be treated as an attack; "+
			"if you run it or have permission, repeat with -yes", fs.Arg(0), outside)
	}

	fmt.Fprintf(stderr, "Sending %d queries per second to %s for %s; Ctrl-C to stop\n", cfg.QPS, fs.Arg(0), cfg.Duration)
	res, err := bench.Run(ctx, cfg)
	if err != nil {
		return fail("%v", err)
	}
	res.Server = fs.Arg(0)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(struct {
			Tool string `json:"tool_version"`
			bench.Result
		}{version.Version, res})
	} else {
		printText(ui.New(stdout, *color, *noColor), stdout, res, *maxLoss)
	}
	if res.Answered == 0 || res.LossPercent > *maxLoss {
		return 1
	}
	return 0
}

// pin resolves the server's name once, so that every query goes to the
// address that was checked. It returns an address outside private networks if
// the name has any.
func pin(ctx context.Context, srv *answer.Server, timeout time.Duration) (outside netip.Addr, err error) {
	host := srv.Client.Server
	if srv.Transport == "doh" {
		u, err := url.Parse(srv.Client.DoHURL)
		if err != nil || u.Hostname() == "" {
			return outside, fmt.Errorf("invalid DoH URL %q", srv.Client.DoHURL)
		}
		host = u.Hostname()
	}
	addrs := []netip.Addr{}
	if addr, perr := netip.ParseAddr(host); perr == nil {
		addrs = append(addrs, addr)
	} else {
		ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
		defer cancel()
		if addrs, err = net.DefaultResolver.LookupNetIP(ctx, "ip", host); err != nil {
			return outside, fmt.Errorf("cannot resolve %s: %w", host, err)
		}
	}
	if len(addrs) == 0 {
		return outside, fmt.Errorf("%s has no address", host)
	}
	for _, a := range addrs {
		if !bench.IsLocal(a) {
			outside = a.Unmap()
		}
	}
	if srv.Transport != "doh" { // HTTP needs the name in the URL
		srv.Client.TLSServerName = host
		srv.Client.Server = addrs[0].Unmap().String()
	}
	return outside, nil
}

func printText(p *ui.Printer, w io.Writer, r bench.Result, maxLoss float64) {
	row := func(label, value string) { fmt.Fprintf(w, "  %s %s\n", p.Dim(fmt.Sprintf("%-10s", label)), value) }
	fmt.Fprintf(w, "%s\n", r.Server)
	note := ""
	if r.Interrupted {
		note = ", interrupted"
	}
	row("sent", fmt.Sprintf("%d in %.1f s (%.1f/s, target %d/s%s)", r.Sent, r.Seconds, r.SentQPS, r.TargetQPS, note))
	row("answered", fmt.Sprintf("%d (%.1f/s)", r.Answered, r.AnsweredQPS))
	row("lost", fmt.Sprintf("%.2f%%: %d timeouts, %d network errors, %d invalid responses", r.LossPercent, r.Timeouts, r.NetErrors, r.Invalid))
	var codes []string
	for rc, n := range r.Rcodes {
		codes = append(codes, fmt.Sprintf("%s %d", rc, n))
	}
	sort.Strings(codes)
	if len(codes) > 0 {
		row("rcodes", strings.Join(codes, ", "))
		l := r.Latency
		row("latency", fmt.Sprintf("min %.2f  avg %.2f  p50 %.2f  p95 %.2f  p99 %.2f  max %.2f ms", l.Min, l.Avg, l.P50, l.P95, l.P99, l.Max))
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
	switch {
	case r.Answered == 0:
		fmt.Fprintln(w, p.Mark(report.StatusFail, "no valid answer"))
	case r.LossPercent > maxLoss:
		fmt.Fprintln(w, p.Mark(report.StatusFail, fmt.Sprintf("loss of %.2f%% is above the limit of %g%%", r.LossPercent, maxLoss)))
	case maxLoss < 100:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("loss of %.2f%% is within the limit of %g%%", r.LossPercent, maxLoss)))
	}
}
