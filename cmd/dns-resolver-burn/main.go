// Command dns-resolver-burn is a low-CPU, low-memory, high-throughput DNS
// stress generator for hardening recursive resolvers against DoS, CPU/RAM
// exhaustion, cache flooding and bandwidth amplification.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/burn"
	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-resolver-burn"

const usage = `
  %s [flags] <server> [name...]
  %s [flags] -file <file> [-prefix-file <file>] <server>

  High-throughput, low-CPU/RAM stress client for recursive DNS resolvers.
  The server is host[:port] (UDP), tcp://host, dot://host or https://host/dns-query.
  Only test servers that you run or have permission to load. Outside private
  networks, -yes is required.

Profiles (-profile):
  classic         cycle domains x prefixes x www x types (dns-stress workload)
  water-torture   random subdomain per query (PRSD / cache bypass / NXDOMAIN flood)
  cache-hit       minimal packet overhead for raw PPS, socket queue and RRL stress
  cache-miss      3-level random subdomains + 8 QTYPEs (QNAME minimization & RAM)
  nxdomain-storm  high-entropy 2-level hex subdomains (negative cache / RFC 8198)
  amp-heavy       EDNS 4096 + DO=1 + ANY/TXT/DNSKEY/RRSIG/MX/NS/SOA (egress & TC=1)
  dnssec-cpu      DO=1 + random subdomains + DNSKEY/DS (crypto validation CPU)
  mixed-chaos     40%% Zipf cache-hit, 40%% water-torture, 10%% amp-heavy, 10%% 0x20 case

Waves (-wave): flat, ramp, burst, sine, sawtooth

Examples:
  %s 192.168.0.53 example.com
  %s -qps 0 -no-recv -canary 500ms -interval 1s -profile water-torture -duration 30s 10.0.0.53 example.com
  %s -qps 50000 -workers 4 -sockets 8 -file domains.txt -prefix-file prefixes.txt -www 10.0.0.53
  %s -profile mixed-chaos -wave burst -qps 20000 -interval 1s -file domains.txt -shard 1/4 10.0.0.53
  %s -types ALL -count 10000 -qps 2000 -max-loss 1 192.168.0.53 example.com
  %s -types LEGACY -file domains.txt -duration 15s 192.168.0.53
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type output struct {
	Tool string           `json:"tool_version"`
	Plan burn.PlanSummary `json:"plan"`
	burn.Result
}

// run returns 0 on a completed run within thresholds, 1 when no valid answers
// arrived (in measured mode), loss exceeded -max-loss, a circuit-breaker
// triggered, or the run was interrupted, and 2 on usage errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a := cli.New(prog, "high-throughput recursive DNS resolver stress generator", usage, stdout, stderr)
	conn := a.ConnFlags(2 * time.Second)
	a.KeyFlags(conn)

	var prefixes cli.List
	a.Var(&prefixes, "prefix", "host prefix to prepend to each domain; may be repeated (e.g. -prefix www -prefix mail)")

	var (
		// Load & concurrency
		qps       = a.Int("qps", 1000, "target queries per second (0 = unlimited / maximum speed)")
		startQPS  = a.Int("start-qps", 0, "starting queries per second for -wave ramp (default: 10% of -qps)")
		duration  = a.Duration("duration", 10*time.Second, "how long to send (0 allowed with -count or -forever)")
		count     = a.Uint64("count", 0, "exact number of DNS queries to send (0 = use -duration)")
		forever   = a.Bool("forever", false, "send continuously until Ctrl-C / SIGTERM (like dns-stress -k)")
		workers   = a.Int("workers", runtime.NumCPU(), fmt.Sprintf("concurrent sender workers, 1..%d", burn.MaxWorkers))
		sockets   = a.Int("sockets", 1, fmt.Sprintf("persistent UDP sockets per worker, 1..%d (spreads source ports across server queues); only for UDP without TSIG, or with -no-recv", burn.MaxSockets))
		socketBuf = a.Int("socket-buf", 0, "UDP SO_SNDBUF/SO_RCVBUF size in bytes (0 = OS default)")
		inFlight  = a.Int("in-flight", 4096, "pending query table size for measured mode")
		noRecv    = a.Bool("no-recv", false, "fire-and-forget UDP mode: do not read responses (maximum PPS, lowest CPU/RAM)")

		// Workload & dns-stress parity
		file       = a.String("file", "", "file with one domain per line (optional types, # comments); - is stdin")
		prefixFile = a.String("prefix-file", "", "file with one host prefix per line; expands prefix.domain")
		www        = a.Bool("www", false, "also query www.<domain> for every domain")
		types      = a.String("types", "A", "comma-separated QTYPEs, ALL (16 queryable types), or LEGACY (16 dns-stress types)")
		allTypes   = a.Bool("all-types", false, "shorthand for -types ALL (like dns-stress -x)")
		shard      = a.String("shard", "", "partition the domain list across containers as index/total (e.g. 1/4)")

		// Profiles & mutations
		profile     = a.String("profile", burn.ProfileClassic, "stress profile: "+strings.Join(burn.Profiles, ", "))
		randomSub   = a.Int("random-sub", 0, "prepend a random subdomain label of N chars per query (0..63)")
		randomDepth = a.Int("random-depth", 1, "number of random subdomain levels when -random-sub > 0 (1..10)")
		randomMode  = a.String("random-mode", burn.RandAlnum, "alphabet for random labels: alnum, alpha, hex, numeric")
		zipf        = a.Float64("zipf", 0, "Zipf power-law exponent over domain list (e.g. 1.1; 0 = uniform cycle)")
		caseRand    = a.Bool("case-rand", false, "randomly flip ASCII letter case in QNAME (0x20 bit encoding)")
		ednsSize    = a.Int("edns-size", 1232, "EDNS0 UDP payload size in bytes")
		noEDNS      = a.Bool("noedns", false, "omit EDNS0 OPT record (smallest packets)")
		do          = a.Bool("dnssec", false, "set DO=1 to request DNSSEC records and validation")
		cd          = a.Bool("cd", false, "set CD=1 (checking disabled)")
		noRecurse   = a.Bool("norecurse", false, "set RD=0 (non-recursive / authoritative queries)")
		cookie      = a.Bool("cookie", false, "include a random 8-byte EDNS0 client cookie per query")
		payloadPad  = a.Int("payload-pad", 0, fmt.Sprintf("add N bytes of EDNS0 padding (RFC 7830), 0..%d", burn.MaxPadBytes))
		seed        = a.Int64("seed", 0, "PRNG seed (0 = cryptographic random seed per process/container)")

		// Waves
		wave       = a.String("wave", burn.WaveFlat, "traffic wave shape: "+strings.Join(burn.Waves, ", "))
		wavePeriod = a.Duration("wave-period", 5*time.Second, "cycle period for burst, sine and sawtooth waves")

		// Observability & circuit-breakers
		interval       = a.Duration("interval", 0, "live telemetry interval (e.g. 1s; stderr in text, line=interval in -jsonl)")
		canary         = a.Duration("canary", 0, "independent health probe interval (e.g. 500ms; tracks real latency even with -no-recv)")
		canaryName     = a.String("canary-name", "", "domain name for canary probes (default: first domain in plan)")
		maxLoss        = a.Float64("max-loss", 100, "exit 1 when loss percentage exceeds this threshold")
		stopOnLoss     = a.Float64("stop-on-loss", 0, "auto-stop when loss percentage exceeds this threshold (0 = off)")
		stopOnServfail = a.Float64("stop-on-servfail", 0, "auto-stop when SERVFAIL+REFUSED percentage exceeds this threshold (0 = off)")
		stopOnLatency  = a.Duration("stop-on-latency", 0, "auto-stop when p99 or canary latency exceeds this duration, the server stops answering, or two canary probes in a row fail (0 = off)")

		// Safety
		yes = a.Bool("yes", false, "confirm that you may stress-test a server outside private networks")
	)

	if code, stop := a.Parse(args); stop {
		return code
	}

	explicit := map[string]bool{}
	a.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	if a.NArg() < 1 {
		return a.Fail("need a DNS server and at least one domain name or -file (see -h)")
	}
	if !(*maxLoss >= 0 && *maxLoss <= 100) {
		return a.Fail("-max-loss must be between 0 and 100")
	}
	if *allTypes && explicit["types"] {
		return a.Fail("-all-types and -types cannot be combined")
	}
	if *allTypes {
		*types = "ALL"
		explicit["types"] = true
	}
	if *forever && explicit["duration"] && *duration > 0 {
		return a.Fail("-forever and -duration cannot be combined")
	}
	if *forever {
		*duration = 0
	}
	if *count > 0 && !explicit["duration"] {
		*duration = 0
	}
	if *ednsSize < 512 || *ednsSize > 65535 {
		return a.Fail("-edns-size must be between 512 and 65535")
	}

	serverArg := a.Arg(0)
	srv, err := conn.Server(serverArg)
	if err != nil {
		return a.Fail("%v", err)
	}
	srv.Recursive = !*noRecurse

	tsigKey, err := conn.Key()
	if err != nil {
		return a.Fail("%v", err)
	}

	typeCodes, typeNames, err := burn.ParseTypes(*types)
	if err != nil {
		return a.Fail("%v", err)
	}

	shardIdx, shardTotal, err := burn.ParseShard(*shard)
	if err != nil {
		return a.Fail("%v", err)
	}

	plan := &burn.Plan{
		WWW:          *www,
		Types:        typeNames,
		DefaultTypes: typeCodes,
		Profile:      *profile,
		RandomSubLen: *randomSub,
		RandomDepth:  *randomDepth,
		RandomMode:   *randomMode,
		CaseRand:     *caseRand,
		Zipf:         *zipf,
		ShardIndex:   shardIdx,
		ShardTotal:   shardTotal,
		NoEDNS:       *noEDNS,
		EDNSSize:     uint16(*ednsSize),
		DO:           *do,
		CD:           *cd,
		Recursive:    srv.Recursive,
		Cookie:       *cookie,
		PayloadPad:   *payloadPad,
		Key:          tsigKey,
		DoH:          srv.Transport == "doh",
	}
	if err := plan.ApplyProfile(explicit); err != nil {
		return a.Fail("%v", err)
	}

	// Read domain lines from positional args and optional -file.
	lines := append([]string(nil), a.Args()[1:]...)
	if *file != "" {
		flines, err := cli.ReadLines(*file)
		if err != nil {
			return a.Fail("%v", err)
		}
		lines = append(lines, flines...)
	}
	entries, err := burn.ParseEntries(lines, plan.DefaultTypes)
	if err != nil {
		return a.Fail("%v", err)
	}
	plan.Entries = entries

	// Read prefixes from inline -prefix flags and optional -prefix-file.
	prefLines := append([]string(nil), prefixes...)
	if *prefixFile != "" {
		plines, err := cli.ReadLines(*prefixFile)
		if err != nil {
			return a.Fail("%v", err)
		}
		prefLines = append(prefLines, plines...)
	}
	if len(prefLines) > 0 {
		parsedPref, err := burn.ParsePrefixes(prefLines)
		if err != nil {
			return a.Fail("%v", err)
		}
		if len(parsedPref) == 0 {
			return a.Fail("prefix list is empty")
		}
		plan.Prefixes = parsedPref
	}

	if err := plan.Compile(); err != nil {
		return a.Fail("%v", err)
	}

	cfg := burn.Config{
		Server:         srv,
		Plan:           plan,
		QPS:            *qps,
		StartQPS:       *startQPS,
		Duration:       *duration,
		Count:          *count,
		Forever:        *forever,
		Workers:        *workers,
		Sockets:        *sockets,
		SocketBuf:      *socketBuf,
		InFlight:       *inFlight,
		NoRecv:         *noRecv,
		Seed:           *seed,
		Wave:           *wave,
		WavePeriod:     *wavePeriod,
		Interval:       *interval,
		CanaryInterval: *canary,
		CanaryName:     *canaryName,
		StopOnLoss:     *stopOnLoss,
		StopOnServfail: *stopOnServfail,
		StopOnLatency:  *stopOnLatency,
	}
	if err := cfg.Validate(); err != nil {
		return a.Fail("%v", err)
	}

	outside, err := burn.Pin(ctx, &cfg.Server, conn.Timeout)
	if err != nil {
		return a.Fail("%v", err)
	}
	if outside.IsValid() && !*yes {
		return a.Fail("%s (%s) is not in a private network. Stress-testing a server without permission may be treated as an attack; "+
			"if you run it or have permission, repeat with -yes", serverArg, outside)
	}

	// Stream live telemetry: in -jsonl mode emit JSONL interval lines on stdout,
	// otherwise print compact status lines to stderr.
	if cfg.Interval > 0 {
		cfg.OnInterval = func(s burn.Snapshot) {
			if a.Lines() {
				_ = a.Line("interval", s)
				return
			}
			if !a.JSON() {
				printInterval(stderr, s)
			}
		}
	}

	// Progress banner on stderr.
	rateText := fmt.Sprintf("%d qps", cfg.QPS)
	if cfg.QPS == 0 {
		rateText = "unlimited qps"
	}
	modeText := "measured"
	if cfg.NoRecv {
		modeText = "fire-and-forget"
	}
	spanText := fmt.Sprintf("for %s", cfg.Duration)
	switch {
	case cfg.Forever:
		spanText = "until Ctrl-C"
	case cfg.Count > 0 && cfg.Duration > 0:
		spanText = fmt.Sprintf("up to %d queries or %s", cfg.Count, cfg.Duration)
	case cfg.Count > 0:
		spanText = fmt.Sprintf("%d queries", cfg.Count)
	}
	workersText := fmt.Sprintf("%d workers", cfg.Workers)
	if cfg.PersistentUDP() {
		workersText += fmt.Sprintf(" x %d sockets", cfg.Sockets)
	}
	fmt.Fprintf(stderr, "Burning %s (%s, profile=%s, %s, %s) %s; Ctrl-C to stop\n",
		serverArg, rateText, plan.Profile, modeText, workersText, spanText)

	res, err := burn.Run(ctx, cfg)
	if err != nil {
		return a.Fail("%v", err)
	}
	res.Server = serverArg
	out := output{Tool: version.Version, Plan: plan.Summary(cfg), Result: res}

	if a.JSON() {
		if !a.WriteJSON(out) {
			return 1
		}
	} else {
		printText(a.UI(), stdout, out, *maxLoss)
	}

	if res.Interrupted || res.StopReason != "" {
		return 1
	}
	if !res.NoRecv {
		if res.Answered == 0 || res.Loss() > *maxLoss {
			return 1
		}
	} else if res.Sent == 0 || res.NetErrors == res.Sent {
		return 1
	}
	return 0
}

func printInterval(w io.Writer, s burn.Snapshot) {
	if s.NoRecv {
		canaryPart := ""
		if s.CanaryRcode != "" {
			canaryPart = fmt.Sprintf("  canary=%s(%.1fms fail=%d)", s.CanaryRcode, s.CanaryLatMS, s.CanaryFailed)
		}
		fmt.Fprintf(w, "[%5.1fs] tx=%8.1f/s  tx=%.2fMbps  sent=%d  err=%d%s  ram=%.1fMB\n",
			s.ElapsedSec, s.SentQPS, s.TXMbps, s.Sent, s.NetErrors, canaryPart, s.AllocMB)
		return
	}
	fmt.Fprintf(w, "[%5.1fs] tx=%8.1f/s  rx=%8.1f/s  loss=%5.2f%%  p50=%.1f p95=%.1f p99=%.1fms  tx=%.2f rx=%.2fMbps  ram=%.1fMB\n",
		s.ElapsedSec, s.SentQPS, s.AnsweredQPS, s.LossPercent, s.Latency.P50, s.Latency.P95, s.Latency.P99, s.TXMbps, s.RXMbps, s.AllocMB)
}

func printText(p *ui.Printer, w io.Writer, out output, maxLoss float64) {
	r := out.Result
	pl := out.Plan
	row := func(label, value string) { fmt.Fprintf(w, "  %s %s\n", p.Dim(fmt.Sprintf("%-11s", label)), value) }

	fmt.Fprintf(w, "%s\n", p.Title(r.Server))

	// Plan line
	var planParts []string
	planParts = append(planParts, fmt.Sprintf("profile %s", pl.Profile))
	if pl.Shard != "" {
		planParts = append(planParts, fmt.Sprintf("%d/%d names (shard %s)", pl.BaseNames, pl.TotalInputNames, pl.Shard))
	} else {
		planParts = append(planParts, fmt.Sprintf("%d name(s)", pl.BaseNames))
	}
	if pl.Prefixes > 0 {
		planParts = append(planParts, fmt.Sprintf("%d prefix(es)", pl.Prefixes))
	}
	if pl.WWW {
		planParts = append(planParts, "www")
	}
	if pl.RandomSubLen > 0 {
		planParts = append(planParts, fmt.Sprintf("random %dx%d (%s)", pl.RandomDepth, pl.RandomSubLen, pl.RandomMode))
	}
	if pl.Zipf > 0 {
		planParts = append(planParts, fmt.Sprintf("zipf=%.2f", pl.Zipf))
	}
	if pl.CaseRand {
		planParts = append(planParts, "0x20-case")
	}
	planParts = append(planParts, fmt.Sprintf("%d type(s)", len(pl.Types)))
	if pl.Wave != "" && pl.Wave != burn.WaveFlat {
		planParts = append(planParts, "wave="+pl.Wave)
	}
	row("plan", strings.Join(planParts, ", "))

	targetNote := "unlimited"
	if r.TargetQPS > 0 {
		targetNote = fmt.Sprintf("target %d/s", r.TargetQPS)
	}
	if r.Interrupted {
		targetNote += ", interrupted"
	}
	if r.NoRecv {
		targetNote += ", fire-and-forget"
	}
	row("sent", fmt.Sprintf("%d in %.2f s (%.1f/s, %s)", r.Sent, r.Seconds, r.SentQPS, targetNote))

	if r.NoRecv {
		row("answered", "not measured (-no-recv)")
		if r.NetErrors > 0 {
			row("send errors", fmt.Sprintf("%d", r.NetErrors))
		}
		row("bandwidth", fmt.Sprintf("tx %.2f Mbps (%d bytes)", r.TXMbps, r.TXBytes))
	} else {
		row("answered", fmt.Sprintf("%d (%.1f/s)", r.Answered, r.AnsweredQPS))
		row("lost", fmt.Sprintf("%.2f%%: %d timeouts, %d network errors, %d invalid responses", r.LossPercent, r.Timeouts, r.NetErrors, r.Invalid))
		ampPart := ""
		if r.AmpRatio > 0 {
			ampPart = fmt.Sprintf(", amp %.2fx", r.AmpRatio)
		}
		row("bandwidth", fmt.Sprintf("tx %.2f Mbps (%d B), rx %.2f Mbps (%d B)%s", r.TXMbps, r.TXBytes, r.RXMbps, r.RXBytes, ampPart))
		if len(r.Rcodes) > 0 {
			row("rcodes", burn.SortedCounts(r.Rcodes))
			l := r.Latency
			row("latency", fmt.Sprintf("min %.2f  avg %.2f  p50 %.2f  p95 %.2f  p99 %.2f  max %.2f  stddev %.2f ms",
				l.Min, l.Avg, l.P50, l.P95, l.P99, l.Max, l.StdDev))
		}
		if r.Truncated > 0 {
			row("truncated", fmt.Sprintf("%d answers with TC=1", r.Truncated))
		}
	}
	if len(r.ByType) > 1 {
		row("qtypes", burn.SortedCounts(r.ByType))
	}
	if r.Canary != nil {
		c := r.Canary
		cText := fmt.Sprintf("%s: %d/%d answered", c.Name, c.Answered, c.Probes)
		if c.Answered > 0 {
			cText += fmt.Sprintf(" (avg %.2f, p95 %.2f, max %.2f ms)", c.Latency.Avg, c.Latency.P95, c.Latency.Max)
		}
		if c.Failed > 0 {
			cText += fmt.Sprintf(", %d failed", c.Failed)
		}
		row("canary", cText)
	}
	row("client", fmt.Sprintf("%d workers, %d sockets, peak alloc %.2f MB (sys %.2f MB)",
		r.Client.Workers, r.Client.Sockets, r.Client.PeakAlloc, r.Client.SysMB))
	if r.LastError != "" {
		row("last error", r.LastError)
	}

	fmt.Fprintln(w)
	for _, n := range r.Notes {
		fmt.Fprintln(w, p.Mark(report.StatusInfo, n))
	}
	if r.StopReason != "" {
		fmt.Fprintln(w, p.Mark(report.StatusWarn, "auto-stopped: "+r.StopReason))
	}
	if r.NoRecv {
		if r.Sent > 0 && r.NetErrors < r.Sent {
			fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("sent %d queries at %.1f/s (%.2f Mbps)", r.Sent, r.SentQPS, r.TXMbps)))
		} else {
			fmt.Fprintln(w, p.Mark(report.StatusFail, "no queries could be sent"))
		}
		return
	}
	switch {
	case r.Answered == 0:
		fmt.Fprintln(w, p.Mark(report.StatusFail, "no valid answer"))
	case r.Loss() > maxLoss:
		fmt.Fprintln(w, p.Mark(report.StatusFail, fmt.Sprintf("loss of %.2f%% (%d of %d) is above the limit of %g%%", r.LossPercent, r.Sent-r.Answered, r.Sent, maxLoss)))
	case maxLoss < 100:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("loss of %.2f%% is within the limit of %g%%", r.LossPercent, maxLoss)))
	default:
		fmt.Fprintln(w, p.Mark(report.StatusPass, fmt.Sprintf("completed %d/%d answered (%.2f%% loss, p99 %.2f ms)", r.Answered, r.Sent, r.LossPercent, r.Latency.P99)))
	}
}
