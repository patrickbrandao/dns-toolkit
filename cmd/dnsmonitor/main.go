// Command dnsmonitor watches recursive and authoritative DNS servers, once or
// continuously, and reports failures and recoveries to stdout, a JSON Lines
// file, syslog and webhooks.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorapi"
	"dnstoolkit/internal/monitorconf"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
	"dnstoolkit/internal/version"
)

const prog = "dnsmonitor"

// tokenEnv holds the API token: a flag would show it in the process list.
const tokenEnv = "DNSMONITOR_API_TOKEN"

// closeGrace is how long pending notifications may take at exit.
const closeGrace = 15 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	configPath string
	once       bool
	json       bool
	quiet      bool
	verbose    bool
	version    bool

	kind, transport, record      string
	interval, timeout, maxLat    time.Duration
	failures                     int
	insecure                     bool
	tlsServerName, dohURL        string
	jsonl, syslogAddr, webhookTo string
	api                          string
}

// sensorFlags describe the command-line sensor; they conflict with -config.
var sensorFlags = map[string]bool{
	"kind": true, "transport": true, "record": true, "interval": true, "timeout": true,
	"max-latency": true, "failures": true, "insecure": true, "tls-server-name": true, "doh-url": true,
}

// run returns 0 on success, 1 when -once found failures and 2 on usage or
// configuration errors.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var o options
	fs := flag.NewFlagSet(prog, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.configPath, "config", "", "JSON file with sensors and destinations")
	fs.BoolVar(&o.once, "once", false, "probe everything once and exit (1 if anything failed)")
	fs.BoolVar(&o.json, "json", false, "write JSON Lines instead of text to stdout")
	fs.BoolVar(&o.quiet, "quiet", false, "write nothing to stdout")
	fs.BoolVar(&o.verbose, "verbose", false, "also write every probe result to stdout")
	fs.StringVar(&o.kind, "kind", "recursive", "server kind: recursive or authoritative")
	fs.StringVar(&o.transport, "transport", "udp", "udp, tcp, dot or doh")
	fs.StringVar(&o.record, "record", "", "record type queried on recursive servers (default A)")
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
	fs.StringVar(&o.api, "api", "", "serve the read-only status API on this address, such as :8053 (token in $"+tokenEnv+")")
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
  %[1]s -kind authoritative ns1.example.com example.com example.org
  %[1]s -config monitor.json -jsonl events.jsonl
  %[3]s=... %[1]s -config monitor.json -api :8053

Flags:
`, prog, version.Version, tokenEnv)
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
	var apiListener net.Listener
	if cfg.API != nil && !o.once {
		if apiListener, err = cfg.API.Open(); err != nil {
			return fail(err)
		}
	}
	// In a one-shot run stdout gets the full results, not the events.
	if !o.once && !o.quiet {
		notifiers = append(notifiers, &notify.Writer{W: stdout, JSON: o.json})
	}
	fanout := notify.NewFanout(notifiers, func(name string, err error) {
		fmt.Fprintf(stderr, "error: %s: %v\n", name, err)
	})
	defer fanout.Close(closeGrace)

	mon := &monitor.Monitor{Sensors: cfg.Sensors}
	printResult := func(r monitor.Result) {
		if o.json {
			b, _ := json.Marshal(r)
			fmt.Fprintf(stdout, "%s\n", b)
			return
		}
		fmt.Fprintln(stdout, resultLine(r))
	}

	if o.once {
		code := 0
		for _, r := range mon.RunOnce(ctx) {
			if !o.quiet {
				printResult(r)
			}
			if !r.OK {
				code = 1
				fanout.Send(monitor.FailureEvent(r))
			}
		}
		return code
	}

	targets := 0
	for _, s := range cfg.Sensors {
		targets += len(s.Targets())
	}
	fmt.Fprintf(stderr, "Monitoring %d sensor(s), %d target(s); Ctrl-C to stop\n", len(cfg.Sensors), targets)
	board := monitor.NewBoard()
	mon.OnResult = func(r monitor.Result) {
		board.Result(r)
		if o.verbose && !o.quiet {
			printResult(r)
		}
	}
	mon.OnEvent = func(ev monitor.Event) {
		board.Event(ev)
		fanout.Send(ev)
	}
	if apiListener != nil {
		fmt.Fprintf(stderr, "Status API on %s\n", apiListener.Addr())
		if cfg.API.Exposed() {
			fmt.Fprintln(stderr, "warning: the API is plain HTTP: anyone on the network path can read the token; use tls_cert and tls_key or an HTTPS proxy")
		}
		served := make(chan struct{})
		go func() {
			defer close(served)
			err := monitorapi.Serve(ctx, apiListener, cfg.API.Token, func() monitorapi.Status {
				return monitorapi.Status{Version: version.Version, Sensors: board.Status(cfg.Sensors), Events: board.Events(monitorapi.MaxEvents)}
			})
			if err != nil { // monitoring matters more: keep going
				fmt.Fprintln(stderr, "error: api:", err)
			}
		}()
		defer func() { <-served }()
	}
	mon.Run(ctx)
	return 0
}

// buildConfig reads the -config file or describes the command-line sensor,
// and applies the destination flags on top.
func buildConfig(o options, fs *flag.FlagSet) (monitorconf.Config, error) {
	var cfg monitorconf.Config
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
		var err error
		if cfg, err = monitorconf.Load(o.configPath); err != nil {
			return cfg, err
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
			Transport: o.transport, Record: o.record, TLSServerName: o.tlsServerName,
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
	if token := os.Getenv(tokenEnv); o.api != "" || (cfg.API != nil && token != "") {
		if cfg.API == nil {
			cfg.API = &monitorapi.Config{}
		}
		if o.api != "" {
			cfg.API.Listen = o.api
		}
		if token != "" {
			cfg.API.Token = token
		}
	}
	return cfg, cfg.Normalize()
}

func resultLine(r monitor.Result) string {
	status, detail := "OK", r.Rcode
	if r.Serial != 0 {
		detail += fmt.Sprintf(" serial=%d", r.Serial)
	}
	if !r.OK {
		status, detail = "FAIL", r.Reason
	}
	return fmt.Sprintf("%s %-4s %s %s/%s %s %s %.2f ms  %s", r.Time.Format(time.RFC3339),
		status, r.Sensor, r.Server, r.Transport, r.Target, r.Record, r.LatencyMS, detail)
}
