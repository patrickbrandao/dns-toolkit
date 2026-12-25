// Command homologation runs the finished programs the way a user does, on this
// computer and in their Docker images, and checks what they report against
// independent references: BIND 9, dig and receivers that count what arrives.
//
//	make build docker
//	go run ./scripts/homologation [-target mac,docker] [-run text] [-offline]
//
// It is not part of "make check": it needs Docker, the BIND image and, unless
// -offline is given, the Internet.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"dnstoolkit/internal/version"
)

// target is one place where the programs run.
type target struct {
	name    string // mac or docker
	docker  bool
	host    string // how the programs reach receivers on this computer
	a, b, r endpoint
}

// endpoint is one server, as seen from a target.
type endpoint struct {
	host          string
	dns, dot, doh int
}

func (e endpoint) udp() string { return fmt.Sprintf("%s:%d", e.host, e.dns) }
func (e endpoint) tcp() string { return "tcp://" + e.udp() }
func (e endpoint) tls() string { return fmt.Sprintf("dot://%s:%d", e.host, e.dot) }
func (e endpoint) url() string { return fmt.Sprintf("https://%s:%d/dns-query", e.host, e.doh) }

// testCase is one check. The ones marked alone measure rates and run without company.
type testCase struct {
	tool, name string
	only       string // run on this target only
	why        string // the reason for only
	internet   bool
	alone      bool
	slow       bool
	limit      time.Duration // default 90 s
	run        func(*C)
}

// C is the state of a case that is running.
type C struct {
	t      *target
	ctx    context.Context
	errs   []string
	notes  []string
	defers []func()
}

func (c *C) check(ok bool, format string, a ...any) bool {
	if !ok {
		c.errs = append(c.errs, fmt.Sprintf(format, a...))
	}
	return ok
}
func (c *C) note(format string, a ...any) { c.notes = append(c.notes, fmt.Sprintf(format, a...)) }
func (c *C) cleanup(f func())             { c.defers = append(c.defers, f) }

// opts changes how a program is started.
type opts struct {
	dir    string // folder shared with the program
	mounts []string
	stdin  string
	after  time.Duration // send sig after this long
	sig    os.Signal
	image  string // another image, such as bundle
}

type output struct {
	code     int
	out, err string
	took     time.Duration
}

func (o output) String() string {
	return fmt.Sprintf("exit %d; stdout: %s; stderr: %s", o.code, clip(o.out), clip(o.err))
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 600 {
		s = s[:300] + " […] " + s[len(s)-300:]
	}
	return s
}

// path is where the program sees a file of o.dir.
func (c *C) path(o opts, file string) string {
	if c.t.docker {
		return "/data/" + file
	}
	return filepath.Join(o.dir, file)
}

// image is the name "make docker" gives to a program's image.
func image(program string) string {
	if program == "bundle" {
		program = "dns-toolkit"
	}
	return "tmsoftbrasil/" + program + ":" + version.Version
}

var containerSeq int64

func (c *C) command(o opts, tool string, args ...string) *exec.Cmd {
	if !c.t.docker {
		return exec.CommandContext(c.ctx, filepath.Join("bin", tool), args...)
	}
	a := []string{"run", "--rm", "-i", "--network", network, "--label", label,
		"--name", fmt.Sprintf("%s-run-%d", network, atomic.AddInt64(&containerSeq, 1))}
	if o.dir != "" {
		a = append(a, "-u", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "-v", o.dir+":/data")
	}
	for _, m := range o.mounts {
		a = append(a, "-v", m)
	}
	if o.image != "" {
		a = append(a, image(o.image), tool)
	} else {
		a = append(a, image(tool))
	}
	return exec.CommandContext(c.ctx, "docker", append(a, args...)...)
}

func (c *C) runWith(o opts, tool string, args ...string) output {
	cmd := c.command(o, tool, args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.Stdin = &out, &errOut, strings.NewReader(o.stdin)
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return output{code: -1, err: err.Error()}
	}
	if o.sig != nil {
		// A signal sent before the container runs is lost, so the time counts
		// from there. Under emulation starting can take seconds.
		stopped := make(chan struct{})
		defer close(stopped)
		go func() {
			if c.t.docker {
				name := cmd.Args[slices.Index(cmd.Args, "--name")+1]
				for out := ""; strings.TrimSpace(out) != "true" && c.ctx.Err() == nil; time.Sleep(100 * time.Millisecond) {
					out, _ = sh(c.ctx, "", "docker", "inspect", "--format", "{{.State.Running}}", name)
				}
			}
			select {
			case <-time.After(o.after):
				_ = cmd.Process.Signal(o.sig)
			case <-stopped:
			}
		}()
	}
	_ = cmd.Wait()
	return output{cmd.ProcessState.ExitCode(), out.String(), errOut.String(), time.Since(start)}
}

func (c *C) run(tool string, args ...string) output { return c.runWith(opts{}, tool, args...) }

// decode parses stdout, which must be one JSON document and nothing else.
func (c *C) decode(o output, v any) bool {
	d := json.NewDecoder(strings.NewReader(o.out))
	if err := d.Decode(v); !c.check(err == nil, "invalid JSON: %v; %s", err, o) {
		return false
	}
	// Every result of a report says how strongly its RFC states the requirement.
	var r struct {
		Results []struct {
			ID, RFC, Level string
			Required       *bool
		}
	}
	if json.Unmarshal([]byte(o.out), &r) == nil {
		for _, x := range r.Results {
			if x.RFC != "" && x.Required != nil {
				c.check(slices.Contains([]string{"MUST", "SHOULD", "MAY", "NONE"}, x.Level), "%s has the level %q", x.ID, x.Level)
			}
		}
	}
	_, err := d.Token()
	return c.check(errors.Is(err, io.EOF), "text after the JSON document: %s", o)
}

func (c *C) exit(o output, want int) bool {
	return c.check(o.code == want, "want exit %d: %s", want, o)
}

func (c *C) tempDir() string {
	dir, err := os.MkdirTemp("", "homologation-")
	c.check(err == nil, "%v", err)
	c.cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func sh(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		err = fmt.Errorf("%s %s: %w: %s", name, clip(strings.Join(args, " ")), err, clip(string(out)))
	}
	return string(out), err
}

type outcome struct {
	status string // PASS, FAIL or N/A
	text   string
	took   time.Duration
}

func main() {
	defaultTargets := "docker"
	if runtime.GOOS == "darwin" {
		defaultTargets = "mac,docker"
	}
	var (
		targets = flag.String("target", defaultTargets, "where to run: mac, docker or both")
		filter  = flag.String("run", "", "only the cases whose program or name contains this")
		offline = flag.Bool("offline", false, "skip the cases that need the Internet")
		md      = flag.String("markdown", "", "write the results as a Markdown table to this file")
	)
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(homologate(ctx, strings.Split(*targets, ","), *filter, *offline, *md))
}

func homologate(ctx context.Context, names []string, filter string, offline bool, md string) int {
	if err := claimNetwork(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	defer stopServers() // only now: until here they may be of another run
	if err := startServers(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "error: starting the reference servers:", err)
		return 2
	}
	var ts []*target
	for _, n := range names {
		switch n {
		case "mac":
			ts = append(ts, &target{name: n, host: "127.0.0.1", a: published(0), b: published(1), r: published(2)})
		case "docker":
			ts = append(ts, &target{name: n, docker: true, host: "host.docker.internal",
				a: endpoint{"a", 53, 853, 443}, b: endpoint{"b", 53, 853, 443}, r: endpoint{"r", 53, 853, 443}})
		default:
			fmt.Fprintf(os.Stderr, "error: unknown target %q\n", n)
			return 2
		}
	}
	type job struct {
		tc testCase
		t  *target
		*outcome
	}
	var jobs []job
	for _, tc := range cases() {
		if !strings.Contains(tc.tool+" "+tc.name, filter) || offline && tc.internet {
			continue
		}
		for _, t := range ts {
			jobs = append(jobs, job{tc, t, &outcome{}})
		}
	}
	var mu sync.Mutex
	do := func(j job) {
		if j.tc.only != "" && j.tc.only != j.t.name {
			*j.outcome = outcome{status: "N/A", text: j.tc.why}
		} else {
			*j.outcome = runCase(ctx, j.tc, j.t)
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Printf("%-4s %-6s %-14s %s (%.1fs) %s\n", j.status, j.t.name, j.tc.tool, j.tc.name, j.took.Seconds(), j.text)
	}
	slots := make(chan struct{}, 12)
	var wg sync.WaitGroup
	// The cases that wait for the Internet or for timers start first.
	order := append([]job(nil), jobs...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].tc.slow && !order[j].tc.slow })
	for _, j := range order {
		if j.tc.alone {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func(j job) {
			defer func() { <-slots; wg.Done() }()
			do(j)
		}(j)
	}
	wg.Wait()
	for _, j := range jobs {
		if j.tc.alone {
			do(j)
		}
	}
	count := map[string]int{}
	table := "| Ferramenta | Caso | Ambiente | Resultado | Evidência |\n|---|---|---|---|---|\n"
	for _, j := range jobs {
		count[j.status]++
		table += fmt.Sprintf("| `%s` | %s | %s | %s | %s |\n", j.tc.tool, j.tc.name, j.t.name, j.status, strings.ReplaceAll(j.text, "|", "\\|"))
	}
	if md != "" {
		if err := os.WriteFile(md, []byte(table), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	var parts []string
	for s, n := range count {
		parts = append(parts, fmt.Sprintf("%d %s", n, s))
	}
	sort.Strings(parts)
	fmt.Println("\n" + strings.Join(parts, ", "))
	if count["FAIL"] > 0 || count["PASS"] == 0 || ctx.Err() != nil {
		return 1
	}
	return 0
}

func runCase(ctx context.Context, tc testCase, t *target) outcome {
	limit := tc.limit
	if limit == 0 {
		limit = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	c := &C{t: t, ctx: ctx}
	start := time.Now()
	func() {
		defer func() {
			for i := len(c.defers) - 1; i >= 0; i-- {
				c.defers[i]()
			}
		}()
		tc.run(c)
	}()
	c.check(ctx.Err() == nil, "the case did not finish in time")
	if len(c.errs) > 0 {
		return outcome{"FAIL", strings.Join(c.errs, " // "), time.Since(start)}
	}
	return outcome{"PASS", strings.Join(c.notes, "; "), time.Since(start)}
}
