package dnscompare

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/capture"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/compare"
	"dnstoolkit/internal/replay"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/version"
)

// replayOptions are the flags that only work with -replay.
type replayOptions struct {
	file, ports, server string
	queries, qps        int
	duration, slack     time.Duration
	yes                 bool
}

func (r *replayOptions) flags(fs *flag.FlagSet) {
	fs.StringVar(&r.file, "replay", "", `send again the queries of this pcap, pcapng or dnstap file ("-" = stdin) and compare the answers`)
	fs.StringVar(&r.ports, "replay-ports", "53", "comma-separated DNS ports in the capture")
	fs.StringVar(&r.server, "replay-server", "", "take only the traffic of this server, or network, in the capture; nothing is sent to it")
	fs.IntVar(&r.queries, "replay-max", 1000, fmt.Sprintf("different queries to send, at most %d", replay.MaxQueries))
	fs.IntVar(&r.qps, "replay-qps", 20, fmt.Sprintf("queries per second to each server, at most %d", replay.MaxQPS))
	fs.DurationVar(&r.duration, "replay-duration", 5*time.Minute, fmt.Sprintf("stop sending after this time, at most %s", replay.MaxDuration))
	fs.DurationVar(&r.slack, "ttl-tolerance", 0, "with -replay, accept TTLs this far apart, and compare those of cached answers too")
	fs.BoolVar(&r.yes, "yes", false, "with -replay, confirm that you may send these queries to servers outside private networks")
}

// given lists the flags of the command line.
func given(fs *flag.FlagSet) map[string]bool {
	out := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { out[f.Name] = true })
	return out
}

// stray returns a flag that needs -replay, given without it.
func (r *replayOptions) stray(fs *flag.FlagSet) string {
	set := given(fs)
	for _, name := range []string{"replay-ports", "replay-server", "replay-max", "replay-qps", "replay-duration", "ttl-tolerance", "yes"} {
		if set[name] {
			return name
		}
	}
	return ""
}

// replayed is what the JSON output says about the capture and the sending.
type replayed struct {
	File string `json:"file"`
	replay.Counters
	Capture     capture.Counters `json:"capture"`
	Sent        int              `json:"sent"`
	NotSent     int              `json:"not_sent"`              // over -replay-max or -replay-duration
	Unanswered  int              `json:"unanswered,omitempty"`  // without an answer in the capture to compare with
	Varied      int              `json:"varied,omitempty"`      // with different answers in the capture itself
	Interrupted bool             `json:"interrupted,omitempty"` // by the duration or by a signal
	CaptureEnd  string           `json:"capture_error,omitempty"`
}

func (r *replayOptions) run(fs *flag.FlagSet, servers []answer.Server, parallel int, timeout time.Duration, opt compare.Options,
	all bool, o *cli.Output, stdout, stderr io.Writer) int {
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "error: "+format+"\n", a...)
		return 2
	}
	set := given(fs)
	for _, name := range []string{"save", "baseline", "subnets", "file", "types", "norecurse"} {
		if set[name] {
			return fail("-%s does not go with -replay: the queries come from the capture", name)
		}
	}
	limits := replay.Limits{Queries: r.queries, QPS: r.qps, Duration: r.duration, Parallel: parallel}
	switch err := limits.Validate(); {
	case fs.NArg() > 0:
		return fail("the names come from the capture; do not give any")
	case len(servers) == 0:
		return fail("-replay needs a server in -servers: the ones in the capture are never used")
	case timeout <= 0:
		return fail("the timeout must be positive")
	case r.slack < 0 || r.slack > 7*24*time.Hour:
		return fail("-ttl-tolerance must be between 0 and 168h")
	case err != nil:
		return fail("%v", err)
	}
	// Unless something else is asked for, everything is compared.
	opt.TTL = opt.TTL || !set["ttl"]
	opt.Flags = opt.Flags || !set["flags"]
	opt.SkipCachedTTL = !set["ttl-tolerance"]
	opt.TTLSlack = uint32(r.slack / time.Second)

	reader := &replay.Reader{}
	if r.server != "" {
		p, err := parsePrefix(r.server)
		if err != nil {
			return fail("-replay-server: %v", err)
		}
		reader.Server = p
	}
	doc := replayed{File: filepath.Base(r.file)}
	var err error
	if doc.Capture, err = r.read(reader); err != nil {
		if reader.Queries == 0 {
			return fail("%s: %v", r.file, err)
		}
		doc.CaptureEnd = err.Error()
		fmt.Fprintf(stderr, "warning: %s: %v; using what came before\n", r.file, err)
	}
	doc.Counters = reader.Counters
	queries, over, unanswered := reader.Plan(r.queries, len(servers) == 1)
	doc.Unanswered = unanswered
	if len(queries) == 0 {
		return fail("%s has nothing to send again: %s", r.file, summary(doc))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	names := make([]string, len(servers))
	for i := range servers {
		names[i] = servers[i].String()
		outside, err := bench.Pin(ctx, &servers[i], timeout)
		if err != nil {
			return fail("%v", err)
		}
		if outside.IsValid() && !r.yes {
			return fail("%s (%s) is not in a private network. It would get %d queries and see the names in the capture, which may be personal data; "+
				"if you run it or have permission, repeat with -yes", names[i], outside, len(queries))
		}
	}
	fmt.Fprintf(stderr, "Sending %d queries of %s to %s, at most %d per second for %s; Ctrl-C to stop\n",
		len(queries), doc.File, strings.Join(names, ", "), r.qps, r.duration)
	answers, sent, err := replay.Run(ctx, servers, queries, limits)
	if err != nil {
		return fail("%v", err)
	}
	doc.Sent, doc.NotSent, doc.Interrupted = sent, over+len(queries)-sent, sent < len(queries)

	reference, first := "the answers in "+doc.File, 0
	if len(servers) > 1 {
		reference, first = names[0], 1
	}
	results := []result{}
	different := 0
	for i, q := range queries[:sent] {
		if q.Varied {
			doc.Varied++
		}
		for s := first; s < len(servers); s++ {
			res := result{Question: q.Question, Server: names[s], Got: answers[s][i], Form: q.Form, Count: q.Count, Varied: q.Varied}
			if first == 1 {
				res.Expected = answers[0][i]
			} else {
				res.Expected = *q.Recorded
			}
			res.Differences = compare.Diff(res.Expected, res.Got, opt)
			if res.Equal = len(res.Differences) == 0; !res.Equal {
				different++
			}
			results = append(results, res)
		}
	}

	if o.JSON() {
		err := o.WriteJSON(struct {
			Tool       string   `json:"tool_version"`
			Reference  string   `json:"reference"`
			Compared   int      `json:"compared"`
			Different  int      `json:"different"`
			CheckTTL   bool     `json:"check_ttl"`
			CheckFlags bool     `json:"check_flags"`
			Slack      uint32   `json:"ttl_tolerance_seconds"`
			CachedTTL  bool     `json:"check_cached_ttl"`
			Replay     replayed `json:"replay"`
			Results    []result `json:"results"`
		}{version.Version, reference, len(results), different, opt.TTL, opt.Flags, opt.TTLSlack, opt.TTL && !opt.SkipCachedTTL, doc, results}, "results")
		if err != nil {
			fmt.Fprintln(stderr, "error: writing JSON:", err)
			return 1
		}
	} else {
		p := o.UI()
		printText(p, stdout, reference, results, different, all)
		fmt.Fprintln(stdout, p.Mark(report.StatusInfo, summary(doc)))
		if doc.NotSent > 0 {
			why := "-replay-max"
			if doc.Interrupted {
				why = "the time ended or it was interrupted"
			}
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, fmt.Sprintf("%d different queries were not sent (%s)", doc.NotSent, why)))
		}
		if doc.Varied > 0 && first == 0 {
			fmt.Fprintln(stdout, p.Mark(report.StatusWarn, fmt.Sprintf(
				"%d queries have more than one answer in the capture; the last one was used", doc.Varied)))
		}
	}
	// The duration is a limit that the user chose, as -replay-max; a signal is not.
	if different > 0 || sent == 0 || doc.Interrupted && ctx.Err() != nil {
		return 1
	}
	return 0
}

func (r *replayOptions) read(reader *replay.Reader) (capture.Counters, error) {
	var ports []uint16
	for _, p := range strings.Split(r.ports, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
		if err != nil || n == 0 {
			return capture.Counters{}, fmt.Errorf("invalid port %q in -replay-ports", p)
		}
		ports = append(ports, uint16(n))
	}
	in := io.Reader(os.Stdin)
	if r.file != "-" {
		f, err := os.Open(r.file)
		if err != nil {
			return capture.Counters{}, err
		}
		defer f.Close()
		in = f
	}
	return capture.Read(in, ports, reader.See)
}

func parsePrefix(s string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	return p.Masked(), err
}

// summary tells what became of the messages of the capture.
func summary(d replayed) string {
	parts := []string{fmt.Sprintf("%d queries and %d answers in the capture, %d different queries sent", d.Queries, d.Responses, d.Sent)}
	for _, x := range []struct {
		n    int
		text string
	}{
		{d.Unanswered, "without an answer to compare with"}, {d.NotQueries, "of other opcodes"}, {d.Transfers, "zone transfers or meta-types"},
		{d.Signed, "signed"}, {d.Unusual, "of another class or EDNS version, or without one question"}, {d.Unreadable, "unreadable"},
		{d.Truncated, "truncated answers"}, {d.Unpaired, "answers without a query that is sent"}, {d.TooMany, "over the limit of the program"},
		{d.NoOptions, "sent without their EDNS options"},
	} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.text))
		}
	}
	return strings.Join(parts, "; ")
}
