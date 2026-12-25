// Package external runs DNS tools of other projects, when they are installed, and
// keeps what they say apart from the results of these programs.
//
// They only run when asked for. No shell is involved: the arguments go as a list,
// and a name can never be taken for an option. Time and output are limited.
package external

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/report"
)

// Notice goes with the results, in every format.
const Notice = "Results of tools of other projects, run on this computer. They are not checks of this program, " +
	"which only repeats them, and they do not change its exit code."

// Limits.
const (
	MaxTimeout = time.Hour
	maxOutput  = 1 << 20  // kept in the report
	maxPiped   = 32 << 20 // passed from one step to the next
	maxStderr  = 4 << 10
	maxShown   = 50 // findings listed
)

// Result is what a tool said.
type Result struct {
	Tool     string        `json:"tool"`
	Notice   string        `json:"notice"` // always the constant
	Status   report.Status `json:"status"` // INFO when it ran to the end, or SKIP
	Detail   string        `json:"detail"`
	Version  string        `json:"version,omitempty"`
	Commands [][]string    `json:"commands,omitempty"`
	Seconds  float64       `json:"seconds,omitempty"`

	Findings []Finding `json:"findings,omitempty"` // as the tool words them
	More     int       `json:"findings_not_listed,omitempty"`
	Output   string    `json:"output,omitempty"` // what it wrote, up to 1 MiB
	Cut      bool      `json:"output_truncated,omitempty"`
}

// Finding is one message of a tool, with its own severity.
type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code,omitempty"`
	Text     string `json:"text"`
}

// step is one command. What a step writes is the input of the next.
type step struct {
	args  []string
	limit int
}

// hostname is what the tools get as a name: letters, digits, hyphens and
// underscores, and never a hyphen in front.
var hostname = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}(\.[A-Za-z0-9_][A-Za-z0-9_-]{0,62})*\.?$`)

// SafeName reports whether the name can be given to another program.
func SafeName(name string) bool { return len(name) <= 254 && hostname.MatchString(name) }

// Parse reads a comma-separated list of tools, which must be among the allowed.
func Parse(list string, allowed ...string) ([]string, error) {
	var out []string
	for _, t := range strings.Split(list, ",") {
		t = strings.TrimSpace(t)
		switch {
		case t == "":
		case !slices.Contains(allowed, t):
			return nil, fmt.Errorf("unknown external tool %q; it can be %s", t, strings.Join(allowed, " or "))
		case !slices.Contains(out, t):
			out = append(out, t)
		}
	}
	return out, nil
}

var errTooMuch = errors.New("it wrote too much")

// run executes the steps of a tool, one after the other. The output is the one of the
// last step. A failure is written to res, and then ok is false.
func run(ctx context.Context, res *Result, timeout time.Duration, steps ...step) (out []byte, ok bool) {
	res.Status = report.StatusSkip
	path, err := exec.LookPath(res.Tool)
	if err != nil {
		res.Detail = "not installed: " + res.Tool + " is not in the PATH"
		if errors.Is(err, exec.ErrDot) {
			res.Detail = "not run: " + res.Tool + " was only found in the current folder"
		}
		return nil, false
	}
	if path, err = filepath.Abs(path); err != nil {
		res.Detail = "not run: " + client.Clean(err.Error())
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	defer func() { res.Seconds = float64(time.Since(start).Milliseconds()) / 1000 }()
	for i, s := range steps {
		res.Commands = append(res.Commands, append([]string{res.Tool}, s.args...))
		last := i == len(steps)-1
		limit := maxPiped
		if s.limit > 0 {
			limit = s.limit
		}
		var stderr tail
		stdout := &capped{limit: limit, stop: cancel, cut: last}
		cmd := exec.CommandContext(ctx, path, s.args...)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(out), stdout, &stderr
		cmd.Env = environment(os.Environ())
		cmd.WaitDelay = 2 * time.Second
		// Its own group, so that what it started ends with it.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		err := cmd.Run()
		if cmd.Process != nil { // what it left behind; Cancel is only for the time limit
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		out = stdout.Bytes()
		res.Cut = last && stdout.full
		switch {
		case stdout.full && !last:
			err = errTooMuch
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			err = fmt.Errorf("it did not finish in %s", timeout)
		case ctx.Err() != nil:
			err = errors.New("interrupted")
		}
		if err != nil {
			res.Detail = "failed: " + client.Clean(err.Error())
			if said := stderr.line(); said != "" {
				res.Detail += ": " + said
			}
			return nil, false
		}
	}
	res.Status = report.StatusInfo
	return out, true
}

// untilHangup ends ctx also when the terminal is closed, which the tools, in groups of
// their own, do not notice. Under nohup it changes nothing.
func untilHangup(ctx context.Context) (context.Context, context.CancelFunc) {
	if signal.Ignored(syscall.SIGHUP) {
		return context.WithCancel(ctx)
	}
	return signal.NotifyContext(ctx, syscall.SIGHUP)
}

// environment leaves out the variables that may hold secrets: they are not for the
// tools of others.
func environment(all []string) []string {
	return slices.DeleteFunc(slices.Clone(all), func(kv string) bool {
		name, _, _ := strings.Cut(strings.ToUpper(kv), "=")
		for _, word := range []string{"KEY", "TOKEN", "SECRET", "PASSW", "CREDENTIAL"} {
			if strings.Contains(name, word) {
				return true
			}
		}
		return false
	})
}

// capped keeps the first bytes. Past the limit, it drops the rest when cut is set,
// and otherwise stops the program.
type capped struct {
	bytes.Buffer
	limit     int
	stop      func()
	cut, full bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.limit - c.Len(); n > room {
		p, c.full = p[:room], true
		if !c.cut {
			c.stop()
		}
	}
	c.Buffer.Write(p)
	return n, nil
}

// ReadFrom would let io.Copy go around Write.
func (c *capped) ReadFrom(r io.Reader) (int64, error) { return io.Copy(struct{ io.Writer }{c}, r) }

// tail keeps the end of the standard error, where the reason of a failure is.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > maxStderr {
		t.b = append([]byte(nil), t.b[len(t.b)-maxStderr:]...)
	}
	return len(p), nil
}

// line is the last line written.
func (t *tail) line() string {
	lines := strings.Split(strings.TrimSpace(string(t.b)), "\n")
	s := client.Clean(strings.ToValidUTF8(strings.TrimSpace(lines[len(lines)-1]), "?"))
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "..."
	}
	return s
}

// attach keeps the output for the report.
func (r *Result) attach(out []byte) {
	if len(out) > maxOutput {
		out, r.Cut = out[:maxOutput], true
	}
	r.Output = strings.ToValidUTF8(string(out), "?")
}

// find lists the findings, the worst first, and counts them in the detail.
func (r *Result) find(all []Finding, order []string) {
	rank := func(f Finding) int {
		if i := slices.Index(order, f.Severity); i >= 0 {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(all, func(a, b Finding) int { return rank(a) - rank(b) })
	counts := map[string]int{}
	for i := range all {
		all[i].Severity, all[i].Code, all[i].Text = client.Clean(all[i].Severity), client.Clean(all[i].Code), client.Clean(all[i].Text)
		counts[all[i].Severity]++
	}
	var parts []string
	for _, f := range all {
		if n := counts[f.Severity]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, f.Severity))
			delete(counts, f.Severity)
		}
	}
	r.Detail = "no problem reported"
	if len(parts) > 0 {
		r.Detail = strings.Join(parts, ", ")
	}
	if len(all) > maxShown {
		all, r.More = all[:maxShown], len(all)-maxShown
	}
	r.Findings = all
}
