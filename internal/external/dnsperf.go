package external

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/bench"
)

// DNSPerf loads a server, as dns-bench does.
const DNSPerf = "dnsperf"

// CheckLoad says why dnsperf cannot make the same run as dns-bench, if it cannot.
func CheckLoad(cfg bench.Config) error {
	switch {
	case cfg.Server.Transport != "udp" && cfg.Server.Transport != "tcp":
		return errors.New("dnsperf is only used over UDP and TCP, since it does not check certificates")
	case cfg.UpdateZone != "":
		return errors.New("dnsperf is only used for queries, not for updates")
	case cfg.Key != nil:
		return errors.New("dnsperf takes the TSIG key as an argument, which other users of the computer can see")
	}
	for _, q := range cfg.Questions {
		if !SafeName(q.Name) || !SafeName(q.Type) {
			return fmt.Errorf("%s has characters that are not passed to dnsperf", q)
		}
	}
	return cfg.Validate()
}

var perfLine = regexp.MustCompile(`(?m)^\s*(Queries sent|Queries completed|Queries lost|Queries per second|Average Latency \(s\)|Version):?\s+(\S+)`)

// Load runs dnsperf with the server, names, rate, duration and queries in flight of
// the run of dns-bench. The address must have been checked before, with bench.Pin.
func Load(ctx context.Context, cfg bench.Config) Result {
	res := Result{Tool: DNSPerf, Notice: Notice, Status: "SKIP"}
	if err := CheckLoad(cfg); err != nil {
		res.Detail = "not run: " + err.Error()
		return res
	}
	ctx, stop := untilHangup(ctx)
	defer stop()
	// A file, because dnsperf goes back to the start of it when the names end.
	dir, err := os.MkdirTemp("", "dns-bench")
	if err != nil {
		res.Detail = "not run: " + err.Error()
		return res
	}
	defer os.RemoveAll(dir)
	var names strings.Builder
	for _, q := range cfg.Questions {
		fmt.Fprintf(&names, "%s %s\n", q.Name, q.Type)
	}
	file := filepath.Join(dir, "names.txt")
	if err := os.WriteFile(file, []byte(names.String()), 0o600); err != nil {
		res.Detail = "not run: " + err.Error()
		return res
	}
	c := cfg.Server.Client
	port := c.Port
	if port == 0 {
		port = 53
	}
	args := []string{"-s", c.Server, "-p", strconv.Itoa(port), "-m", cfg.Server.Transport, "-d", file,
		"-Q", strconv.Itoa(cfg.QPS), "-q", strconv.Itoa(cfg.InFlight), "-l", seconds(cfg.Duration), "-t", seconds(c.Timeout)}
	switch {
	case cfg.DO:
		args = append(args, "-D")
	case !cfg.NoEDNS:
		args = append(args, "-e")
	}
	out, ok := run(ctx, &res, cfg.Duration+c.Timeout+30*time.Second, step{args: args})
	if !ok {
		return res
	}
	res.attach(out)
	got := map[string]string{}
	for _, m := range perfLine.FindAllStringSubmatch(string(out), -1) {
		got[m[1]] = m[2]
	}
	res.Version = got["Version"]
	if got["Queries sent"] == "" {
		res.Status, res.Detail = "SKIP", "failed: it did not write the statistics that were expected; see its output"
		return res
	}
	res.Detail = fmt.Sprintf("%s sent, %s completed, %s lost, %s answers per second, average latency %s s",
		got["Queries sent"], got["Queries completed"], got["Queries lost"], got["Queries per second"], got["Average Latency (s)"])
	if !cfg.Server.Recursive {
		res.Detail += "; dnsperf always asks for recursion"
	}
	return res
}

func seconds(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', -1, 64) }
