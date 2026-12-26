// Package dnscapture is the program dns-capture. It is a package so that dns-mcp can run it too.
package dnscapture

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/capture"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-capture"

const usage = `
  %s [flags] <file> [file...]       pcap, pcapng or dnstap; "-" reads stdin
  %s [flags] -i <interface>         live, on Linux ("any" is every interface)

Examples:
  %s traffic.pcap
  %s -list -filter servfail traffic.pcapng
  %s -tables clients,names -levels 2 -top 20 dns.tap
  tcpdump -i any -U -w - port 53 | %s -duration 30s -
  %s -i eth0 -duration 1m
`

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int { return run(args, os.Stdout, os.Stderr) }

type options struct {
	sel      capture.Select
	list     bool
	stats    capture.Stats
	top      int
	tables   []string
	ports    []uint16
	duration time.Duration
}

// run returns 0 when there were DNS messages, 1 when there were none or the
// capture could not be read to the end, and 2 on usage errors.
func run(args []string, stdout, stderr io.Writer) (code int) {
	a := cli.New(prog, "DNS traffic from captures", usage, stdout, stderr)
	var ids, filters []string
	for _, t := range capture.Tables {
		ids = append(ids, t.ID)
	}
	for f := range capture.Filters {
		filters = append(filters, f)
	}
	sort.Strings(filters)
	var (
		iface    = a.String("i", "", `interface to listen on ("any" = all); needs Linux and root or CAP_NET_RAW`)
		duration = a.Duration("duration", 0, "stop after this long (default: at the end of the file, or on Ctrl-C)")
		ports    = a.String("ports", "53", "comma-separated DNS ports")
		list     = a.Bool("list", false, "print each message instead of the summary; with -json or -jsonl, one object per line")
		filter   = a.String("filter", "", "count only: "+strings.Join(filters, ", "))
		name     = a.String("name", "", "count only this name and those below it")
		typ      = a.String("type", "", "count only questions of this type")
		host     = a.String("host", "", "count only messages from or to this address or prefix")
		levels   = a.Int("levels", 2, "labels of the names to tell apart: 1 is the TLD, 0 is the whole name")
		top      = a.Int("top", 10, "lines of each table; 0 is all")
		tables   = a.String("tables", "", "comma-separated tables to print: "+strings.Join(ids, ", ")+" (default: all)")
		timeout  = a.Duration("timeout", 5*time.Second, "how long to wait for the answer of a query before it counts as lost")
		mask     = a.Bool("anonymize", false, "show only the /24 or /48 of the clients")
	)
	if code, stop := a.Parse(args); stop {
		return code
	}
	o := options{list: *list, top: *top, duration: *duration, stats: capture.Stats{Levels: *levels, Timeout: *timeout, Mask: *mask}}
	if (*iface == "") == (a.NArg() == 0) {
		return a.Fail("need a file or -i, and not both (see -h)")
	}
	if *levels < 0 || *top < 0 || *timeout <= 0 || *duration < 0 {
		return a.Fail("-levels, -top, -timeout and -duration cannot be negative")
	}
	if _, ok := capture.Filters[*filter]; *filter != "" && !ok {
		return a.Fail("unknown filter %q; there are: %s", *filter, strings.Join(filters, ", "))
	}
	o.sel.Filter, o.stats.ByResponse = *filter, capture.OnlyResponses(*filter)
	for _, p := range strings.Split(*ports, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 16)
		if err != nil || n == 0 {
			return a.Fail("invalid port %q", p)
		}
		o.ports = append(o.ports, uint16(n))
	}
	o.stats.Ports = o.ports
	if *name != "" {
		n, err := dnsmsg.SanitizeName(*name)
		if err != nil {
			return a.Fail("invalid name %q: %v", *name, err)
		}
		o.sel.Name = n
	}
	if *typ != "" {
		t, ok := dnsmsg.TypeByName(strings.ToUpper(*typ))
		if !ok {
			return a.Fail("unknown type %q", *typ)
		}
		o.sel.Type = t
	}
	if *host != "" {
		p, err := netip.ParsePrefix(*host)
		if err != nil {
			addr, aerr := netip.ParseAddr(*host)
			if aerr != nil {
				return a.Fail("invalid address %q", *host)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		o.sel.Host = p
	}
	if *tables != "" {
		for _, t := range strings.Split(*tables, ",") {
			t = strings.TrimSpace(t)
			if !strings.Contains(","+strings.Join(ids, ",")+",", ","+t+",") {
				return a.Fail("unknown table %q; there are: %s", t, strings.Join(ids, ", "))
			}
			o.tables = append(o.tables, t)
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if o.duration > 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, o.duration)
		defer stop()
	}
	flush := a.Buffer()
	defer func() {
		if err := flush(); err != nil { // also what failed before
			fmt.Fprintln(stderr, "error: writing the output:", err)
			code = 1
		}
	}()
	if o.list && a.JSON() {
		a.Format = cli.JSONL // a list has no end when the traffic is live
	}
	p := a.UI()
	seen := 0
	see := func(e capture.Event) {
		if !o.sel.Match(e) {
			return
		}
		seen++
		if !o.list {
			o.stats.Add(e)
			return
		}
		if l := o.stats.Describe(e); a.JSON() {
			_ = a.Object(l)
		} else {
			fmt.Fprintln(a.Out, paint(p, l))
		}
		if *iface != "" || a.Arg(0) == "-" {
			_ = flush()
		}
	}
	var counters capture.Counters
	failed := false
	if *iface != "" {
		dev := *iface
		if dev == "any" {
			dev = ""
		}
		var err error
		if counters, err = capture.Live(ctx, dev, o.ports, see); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	for _, path := range a.Args() {
		var in io.ReadCloser
		if path == "-" {
			// Closing a pipe does not wake up who reads it, but this does.
			r, w := io.Pipe()
			go func() {
				_, err := io.Copy(w, os.Stdin)
				w.CloseWithError(err)
			}()
			in = r
		} else {
			f, err := os.Open(path)
			if err != nil {
				return a.Fail("%v", err)
			}
			in = f
		}
		// Closing the input is what ends a read that waits for traffic.
		stop := context.AfterFunc(ctx, func() { in.Close() })
		c, err := capture.Read(in, o.ports, see)
		stop()
		in.Close()
		counters.Packets += c.Packets
		counters.Other += c.Other
		counters.Fragments += c.Fragments
		counters.Cut += c.Cut
		counters.Lost += c.Lost
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(stderr, "error: %s: %v\n", path, err)
			failed = true
		}
	}
	show(a, &o, counters)
	if seen == 0 {
		fmt.Fprintf(stderr, "error: no DNS message in %d packets\n", counters.Packets)
		return 1
	}
	if failed {
		return 1
	}
	return 0
}

// paint gives the line of a message the colour of what happened.
func paint(p *ui.Printer, l capture.Line) string {
	switch {
	case l.Kind == "malformed":
		return p.Paint(report.StatusFail, l.String())
	case l.Rcode == "SERVFAIL" || l.Rcode == "REFUSED" || l.Rcode == "FORMERR":
		return p.Paint(report.StatusWarn, l.String())
	case l.Kind == "query":
		return p.Paint(report.StatusInfo, l.String())
	}
	return l.String()
}

const droppedText = "packets, DNS or not, dropped by the kernel because they were not read in time: answers counted as missing may have been there"

func show(a *cli.App, o *options, c capture.Counters) {
	if o.list { // the messages were already written
		if c.Dropped > 0 {
			fmt.Fprintf(a.Err, "warning: %d %s\n", c.Dropped, droppedText)
		}
		return
	}
	w := a.Out
	v := o.stats.View(o.top)
	if len(o.tables) > 0 {
		keep := map[string][]capture.Count{}
		for _, t := range o.tables {
			keep[t] = v.Tables[t]
		}
		v.Tables = keep
	}
	if a.JSON() {
		if a.Lines() {
			for _, t := range capture.Tables {
				for _, r := range v.Tables[t.ID] {
					_ = a.Line("tables", struct {
						Table string `json:"table"`
						capture.Count
					}{t.ID, r})
				}
			}
			v.Tables = nil // already written
		}
		a.WriteJSON(struct {
			Tool     string           `json:"tool_version"`
			Counters capture.Counters `json:"capture"`
			capture.View
		}{version.Version, c, v}, "latency", "server_performance", "tables")
		return
	}
	p := a.UI()
	fmt.Fprintf(w, "%d queries and %d responses in %.1f s (%.1f queries/s), from %d packets\n", v.Queries, v.Responses, v.Seconds, v.QPS, c.Packets)
	fmt.Fprintf(w, "%d with EDNS, %d with DO, %d repeated, %d truncated responses\n", v.EDNS, v.DO, v.Repeated, v.Truncated)
	for _, n := range []struct {
		count int
		text  string
	}{{v.Unanswered, "queries without an answer"}, {v.Malformed, "malformed messages"}, {v.Unmatched, "responses whose query was not seen"},
		{c.Fragments, "IP fragments, not read"}, {c.Lost, "TCP streams with missing parts"}, {c.Cut, "packets captured only in part"},
		{c.Dropped, droppedText}} {
		if n.count > 0 {
			fmt.Fprintln(w, p.Mark(report.StatusWarn, fmt.Sprintf("%d %s", n.count, n.text)))
		}
	}
	if v.Undecided > 0 {
		fmt.Fprintln(w, p.Mark(report.StatusInfo, fmt.Sprintf("%d queries were still waiting at the end", v.Undecided)))
	}
	if len(v.Latency) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.Title(fmt.Sprintf("%-12s %8s %9s %9s %9s %9s", "Latency ms", "answers", "min", "avg", "p95", "max")))
		for _, l := range v.Latency {
			fmt.Fprintf(w, "%-12s %8d %9.2f %9.2f %9.2f %9.2f\n", l.Transport, l.Count, l.MinMS, l.AvgMS, l.P95MS, l.MaxMS)
		}
	}
	if len(v.Slowest) > 0 && len(o.tables) == 0 {
		fmt.Fprintf(w, "\n%s\n", p.Title(fmt.Sprintf("%-40s %8s %8s %6s %9s %9s", "Server", "queries", "answers", "lost", "avg ms", "max ms")))
		for _, s := range v.Slowest {
			fmt.Fprintf(w, "%-40s %8d %8d %6d %9.2f %9.2f\n", s.Server, s.Queries, s.Answers, s.Lost, s.AvgMS, s.MaxMS)
		}
	}
	for _, t := range capture.Tables {
		rows := v.Tables[t.ID]
		if len(rows) == 0 {
			continue
		}
		title := t.Title
		if strings.Contains(t.ID, "names") && o.stats.Levels > 0 {
			title += fmt.Sprintf(" (last %d labels)", o.stats.Levels)
		}
		fmt.Fprintf(w, "\n%s\n", p.Title(title))
		for _, r := range rows {
			fmt.Fprintf(w, "  %8d %s  %s\n", r.Count, p.Dim(fmt.Sprintf("%5.1f%%", r.Percent)), p.Name(r.Key))
		}
	}
}
