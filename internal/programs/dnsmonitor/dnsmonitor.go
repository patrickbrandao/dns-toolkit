// Package dnsmonitor is the program dns-monitor. It is a package so that dns-mcp can run it too.
package dnsmonitor

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dnstoolkit/internal/cli"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/sensor"
	"dnstoolkit/internal/ui"
	"dnstoolkit/internal/version"
)

const prog = "dns-monitor"

// closeGrace is how long pending notifications may take at exit. Docker kills a
// container 10 seconds after asking it to stop, unless told otherwise.
var closeGrace = 8 * time.Second // shorter in the tests

// Main runs the program with its arguments and returns the exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends the program at once
	return run(ctx, args, os.Stdout, os.Stderr)
}

// config is the -config file: sensors, their defaults and the destinations.
type config struct {
	sensor.Config
	Notify notify.Config `json:"notify"`
}

type options struct {
	configPath string
	once       bool
	quiet      bool
	verbose    bool
	version    bool

	kind, transport, record      string
	expect                       cli.List
	exact                        bool
	interval, timeout, maxLat    time.Duration
	failures                     int
	insecure                     bool
	tlsServerName, dohURL        string
	jsonl, syslogAddr, webhookTo string
}

// sensorFlags describe the command-line sensor; they conflict with -config.
var sensorFlags = map[string]bool{
	"kind": true, "transport": true, "record": true, "expect": true, "expect-exact": true, "interval": true, "timeout": true,
	"max-latency": true, "failures": true, "insecure": true, "tls-server-name": true, "doh-url": true,
}

// run returns 0 on success, 1 when -once found failures or did not
// check everything, and 2 on usage or
// configuration errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.configPath, "config", "", "JSON file with sensors and destinations")
	fs.BoolVar(&o.once, "once", false, "probe everything once and exit (1 if anything failed)")
	// -json came before -format and has always meant JSON Lines here; -jsonl is a file.
	out := &cli.Output{Out: stdout}
	out.Flags(fs)
	out.Shortcut(fs, "json", cli.JSONL, "write JSON Lines instead of text to stdout; the same as -format jsonl")
	fs.BoolVar(&o.quiet, "quiet", false, "write nothing to stdout")
	fs.BoolVar(&o.verbose, "verbose", false, "also write every probe result to stdout")
	fs.StringVar(&o.kind, "kind", "recursive", "server kind: recursive or authoritative")
	fs.StringVar(&o.transport, "transport", "udp", "udp, tcp, dot or doh")
	fs.StringVar(&o.record, "record", "", "record type queried on recursive servers (default A)")
	fs.Var(&o.expect, "expect", "value that the answer of every name must have; may be repeated")
	fs.BoolVar(&o.exact, "expect-exact", false, "any value that is not in -expect is a failure too")
	fs.DurationVar(&o.interval, "interval", sensor.DefaultInterval, "time between probes")
	fs.DurationVar(&o.timeout, "timeout", 0, "timeout per query (default 2s, or the interval if shorter)")
	fs.DurationVar(&o.maxLat, "max-latency", 0, "treat slower answers as failures (0 = no limit)")
	fs.IntVar(&o.failures, "failures", sensor.DefaultFailures, "consecutive failures before reporting")
	fs.BoolVar(&o.insecure, "insecure", false, "skip TLS certificate verification")
	fs.StringVar(&o.tlsServerName, "tls-server-name", "", "certificate name for DoT and DoH")
	fs.StringVar(&o.dohURL, "doh-url", "", "DoH endpoint (default https://<server>/dns-query)")
	fs.StringVar(&o.jsonl, "jsonl", "", "append events to this JSON Lines file")
	fs.StringVar(&o.syslogAddr, "syslog", "", `send events to syslog: "local", udp://host:514 or tcp://host:514`)
	fs.StringVar(&o.webhookTo, "webhook", "", "POST events as JSON to this URL")
	fs.BoolVar(&o.version, "version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, `%[1]s %[2]s — DNS server monitor

Usage:
  %[1]s [flags] <server> <name> [name...]
  %[1]s [flags] -config <file>

  <server>  IP address or hostname of the DNS server (optionally host:port)
  <name>    names to resolve, or domains served with -kind authoritative

Examples:
  %[1]s -once 1.1.1.1 example.com
  %[1]s -interval 10s -syslog local 1.1.1.1 example.com
  %[1]s -once -record NS -expect ns1.example.com -expect ns2.example.com -expect-exact 1.1.1.1 example.com
  %[1]s -kind authoritative ns1.example.com example.com example.org
  %[1]s -config monitor.json -jsonl events.jsonl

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
	if o.version {
		fmt.Fprintf(stdout, "%s %s\n", prog, version.Version)
		return 0
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	cfg, err := buildConfig(o, fs)
	if err != nil {
		return fail(err)
	}
	notifiers, err := cfg.Notify.Build()
	if err != nil {
		return fail(err)
	}
	p := out.UI()
	// In a one-shot run stdout gets the full results, not the events.
	if !o.once && !o.quiet {
		notifiers = append(notifiers, notify.Stdout(func(ev monitor.Event) error {
			if out.JSON() {
				return out.Object(ev)
			}
			status := report.StatusFail
			if ev.Event == monitor.Recovery {
				status = report.StatusPass
			}
			_, err := fmt.Fprintln(stdout, ev.Time.Format(time.RFC3339), p.Paint(status, notify.Text(ev)))
			return err
		}))
	}
	fanout := notify.NewFanout(notifiers, func(name string, err error) {
		fmt.Fprintf(stderr, "error: %s: %v\n", name, err)
	})
	defer fanout.Close(closeGrace)

	mon := &monitor.Monitor{Sensors: cfg.Sensors}
	written := true
	writeResult := func(r monitor.Result) error {
		if out.JSON() {
			return out.Object(r)
		}
		_, err := fmt.Fprintln(stdout, resultLine(p, r))
		return err
	}
	printResult := func(r monitor.Result) {
		if err := writeResult(r); err != nil {
			written = false
			fmt.Fprintln(stderr, "error: writing the results:", err)
		}
	}
	targets := 0
	for _, s := range cfg.Sensors {
		targets += len(s.Targets())
	}

	if o.once {
		results, failed := mon.RunOnce(ctx), 0
		for _, r := range results {
			if !o.quiet && out.Format != cli.JSON {
				printResult(r)
			}
			if !r.OK {
				failed++
				fanout.Send(monitor.FailureEvent(r))
			}
		}
		if !o.quiet && out.Format == cli.JSON {
			if err := out.WriteJSON(struct {
				Tool    string           `json:"tool_version"`
				Failed  int              `json:"failed"`
				Results []monitor.Result `json:"results"`
			}{version.Version, failed, results}); err != nil {
				written = false
				fmt.Fprintln(stderr, "error: writing the results:", err)
			}
		}
		if len(results) < targets {
			fmt.Fprintf(stderr, "error: interrupted: only %d of %d target(s) were checked\n", len(results), targets)
			return 1
		}
		if failed > 0 || !written {
			return 1
		}
		return 0
	}

	fmt.Fprintf(stderr, "Monitoring %d sensor(s), %d target(s); Ctrl-C to stop\n", len(cfg.Sensors), targets)
	if o.verbose && !o.quiet {
		mon.OnResult = func(r monitor.Result) { fanout.Print(func() error { return writeResult(r) }) }
	}
	mon.OnEvent = fanout.Send
	mon.Run(ctx)
	return 0
}

// buildConfig reads the -config file or describes the command-line sensor,
// and applies the destination flags on top.
func buildConfig(o options, fs *flag.FlagSet) (config, error) {
	var cfg config
	if o.configPath != "" {
		if fs.NArg() > 0 {
			return cfg, fmt.Errorf("-config and a <server> argument cannot be combined")
		}
		var conflict string
		fs.Visit(func(f *flag.Flag) {
			if sensorFlags[f.Name] {
				conflict = f.Name
			}
		})
		if conflict != "" {
			return cfg, fmt.Errorf("-%s describes a command-line sensor; with -config, set it in the file", conflict)
		}
		f, err := os.Open(o.configPath)
		if err != nil {
			return cfg, err
		}
		defer f.Close()
		dec := json.NewDecoder(f)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return cfg, fmt.Errorf("%s: %w", o.configPath, err)
		}
		if _, err := dec.Token(); err != io.EOF {
			return cfg, fmt.Errorf("%s: there is something after the end of the configuration; check the braces", o.configPath)
		}
	} else {
		if fs.NArg() < 2 {
			return cfg, fmt.Errorf("need -config, or a DNS server and at least one name (see -h)")
		}
		host, port, err := client.ParseServer(fs.Arg(0), 0)
		if err != nil {
			return cfg, err
		}
		s := sensor.Sensor{
			Name: fs.Arg(0), Kind: sensor.Kind(o.kind), Server: host, Port: port,
			Transport: o.transport, Record: o.record, Expect: o.expect, ExpectExact: o.exact, TLSServerName: o.tlsServerName,
			DoHURL: o.dohURL, Insecure: o.insecure, MaxLatency: sensor.Duration(o.maxLat),
			Interval: sensor.Duration(o.interval), Timeout: sensor.Duration(o.timeout), Failures: o.failures,
		}
		if s.Kind == sensor.Authoritative {
			s.Domains = fs.Args()[1:]
		} else {
			s.Names = fs.Args()[1:]
		}
		cfg.Sensors = []sensor.Sensor{s}
	}
	if o.jsonl != "" {
		cfg.Notify.JSONL = o.jsonl
	}
	if o.syslogAddr != "" {
		cfg.Notify.Syslog = &notify.SyslogConfig{Address: o.syslogAddr}
	}
	if o.webhookTo != "" {
		cfg.Notify.Webhook = &notify.WebhookConfig{URL: o.webhookTo}
	}
	return cfg, cfg.Normalize()
}

func resultLine(p *ui.Printer, r monitor.Result) string {
	status, mark, detail := "OK", report.StatusPass, r.Rcode
	if r.Serial != 0 {
		detail += fmt.Sprintf(" serial=%d", r.Serial)
	}
	if !r.OK {
		status, mark, detail = "FAIL", report.StatusFail, r.Reason
	}
	if r.NoEDNS {
		detail += ", without EDNS"
	}
	return fmt.Sprintf("%s %s %s %s/%s %s %s %.2f ms  %s", r.Time.Format(time.RFC3339),
		p.Paint(mark, fmt.Sprintf("%-4s", status)), r.Sensor, r.Server, r.Transport, r.Target, r.Record, r.LatencyMS, detail)
}
