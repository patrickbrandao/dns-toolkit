package external

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/ui"
)

// install makes a folder with a false tool the whole PATH, besides the system's.
func install(t *testing.T, name, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if script != "" {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir
}

func zone(tool, name string) Result {
	return Zone(context.Background(), []string{tool}, name, true, 20*time.Second)[0]
}

const zonemasterOut = `{"results":[{"level":"NOTICE","tag":"A_NOTICE","message":"a notice"},` +
	`{"level":"ERROR","tag":"AN_ERROR","testcase":"DNSSEC02","message":"an error\u001b[31m"},{"level":"NOTICE","tag":"B","message":"b"}]}`

func TestZonemaster(t *testing.T) {
	dir := install(t, Zonemaster, `for a in "$@"; do echo "$a" >> "$(dirname "$0")/args"; done; echo '`+zonemasterOut+`'`)
	r := zone(Zonemaster, "example.com.")
	if r.Status != report.StatusInfo || r.Detail != "1 ERROR, 2 NOTICE" || len(r.Findings) != 3 || r.Cut ||
		r.Findings[0] != (Finding{"ERROR", "DNSSEC02 AN_ERROR", "an error?[31m"}) || !strings.Contains(r.Output, "A_NOTICE") {
		t.Errorf("%+v", r)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if string(args) != "--json\n--no-raw\n--level=NOTICE\n--\nexample.com\n" {
		t.Errorf("arguments: %q", args)
	}
	if !slices.Equal(r.Commands[0], []string{Zonemaster, "--json", "--no-raw", "--level=NOTICE", "--", "example.com"}) {
		t.Errorf("command: %q", r.Commands)
	}
	var out bytes.Buffer
	Print(ui.New(&out, false, true), &out, []Result{r})
	if !strings.Contains(out.String(), "THIRD-PARTY") || !strings.Contains(out.String(), "ERROR    an error") || !strings.Contains(out.String(), Notice) {
		t.Errorf("text: %s", out.String())
	}
}

const dnsvizOut = `{"b.test.": {"delegation": {"status": "BOGUS", "errors": [{"description": "no entry", "code": "NO_SEP"}]},` +
	`"queries": {"b.test./IN/A": {"answer": [{"id": "b.test./IN/A", "rrsig": [{"id": "b.test./13/1", "warnings": [{"description": "ttl", "code": "T"}]}]},` +
	`{"id": "b.test./IN/A", "rrsig": [{"id": "b.test./13/1", "warnings": [{"description": "ttl", "code": "T"}]}]}]}}, "warnings": ["old form"]}}`

func TestDNSViz(t *testing.T) {
	dir := install(t, DNSViz, `echo "$@" >> "$(dirname "$0")/args"; case "$1" in probe) echo probed;; grok) read x; [ "$x" = probed ] && echo '`+dnsvizOut+`';; esac`)
	r := zone(DNSViz, "b.test")
	want := []Finding{{"error", "NO_SEP", "b.test.: no entry"}, {"warning", "T", "b.test./13/1: ttl"}, {"warning", "", "b.test.: old form"}}
	if r.Status != report.StatusInfo || r.Detail != "1 error, 2 warning" || !slices.Equal(r.Findings, want) {
		t.Errorf("%+v", r)
	}
	if args, _ := os.ReadFile(filepath.Join(dir, "args")); string(args) != "probe -d 1 -A -a . -- b.test\ngrok -l warning -c\n" {
		t.Errorf("arguments: %q", args)
	}
	install(t, DNSViz, `cat > /dev/null`) // what it does for a zone without problems
	if r := zone(DNSViz, "b.test"); r.Status != report.StatusInfo || r.Detail != "no problem reported" {
		t.Errorf("no problems: %+v", r)
	}
}

// A name can only be a name, whatever the tool does with its arguments.
func TestNames(t *testing.T) {
	dir := install(t, Zonemaster, `touch "$(dirname "$0")/ran"`)
	for _, name := range []string{"-rf.example", "--profile=x", "a b.test", "a;b.test", "$(id).test", "a/../b", `a\046b.test`, "é.test", "", ".", "a..b", "x\n--y", strings.Repeat("a.", 130)} {
		if SafeName(name) {
			t.Errorf("%q is taken as a name", name)
		}
		if r := zone(Zonemaster, name); r.Status != report.StatusSkip || len(r.Commands) != 0 {
			t.Errorf("%q: %+v", name, r)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("the tool ran")
	}
	for _, name := range []string{"example.com", "example.com.", "_dmarc.example.com", "xn--e1afmkfd.test", "1.2.0.192.in-addr.arpa"} {
		if !SafeName(name) {
			t.Errorf("%q is not taken as a name", name)
		}
	}
}

func TestFailures(t *testing.T) {
	for name, tc := range map[string]struct{ script, want string }{
		"missing":  {"", "not installed"},
		"fails":    {"echo first >&2; printf 'the reason\\033[0m\\n' >&2; exit 3", "failed: exit status 3: the reason?[0m"},
		"not JSON": {"echo hello", "not the JSON"},
		"no list":  {"echo '{}'", "not the JSON"},
	} {
		install(t, Zonemaster, tc.script)
		if r := zone(Zonemaster, "a.test"); r.Status != report.StatusSkip || !strings.Contains(r.Detail, tc.want) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// The limit of time also holds for what the tool starts.
func TestTimeLimit(t *testing.T) {
	dir := install(t, Zonemaster, `(sleep 3; touch "$(dirname "$0")/late") & sleep 30`)
	start := time.Now()
	r := Zone(context.Background(), []string{Zonemaster}, "a.test", true, 300*time.Millisecond)[0]
	if took := time.Since(start); r.Status != report.StatusSkip || !strings.Contains(r.Detail, "did not finish in 300ms") || took > 2500*time.Millisecond {
		t.Errorf("%s: %+v", took, r)
	}
	time.Sleep(3200*time.Millisecond - time.Since(start))
	if _, err := os.Stat(filepath.Join(dir, "late")); err == nil {
		t.Error("a child of the tool went on")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := Zone(ctx, []string{Zonemaster}, "a.test", true, time.Minute)[0]; r.Status != report.StatusSkip {
		t.Errorf("interrupted: %+v", r)
	}
}

func TestOutputLimits(t *testing.T) {
	res := Result{Tool: "big"}
	install(t, "big", "head -c 100000 /dev/zero")
	out, ok := run(context.Background(), &res, 10*time.Second, step{limit: 1000})
	if !ok || len(out) != 1000 || !res.Cut {
		t.Errorf("last step: %v, %d bytes, %+v", ok, len(out), res)
	}
	res = Result{Tool: "big"}
	if _, ok = run(context.Background(), &res, 10*time.Second, step{limit: 1000}, step{}); ok || !strings.Contains(res.Detail, "too much") {
		t.Errorf("between steps: %+v", res)
	}
	res = Result{}
	res.attach(bytes.Repeat([]byte("x"), maxOutput+1))
	if len(res.Output) != maxOutput || !res.Cut {
		t.Errorf("attached %d bytes", len(res.Output))
	}
	res = Result{}
	res.find(make([]Finding, maxShown+5), nil)
	if len(res.Findings) != maxShown || res.More != 5 {
		t.Errorf("%d findings, %d more", len(res.Findings), res.More)
	}
}

func TestSecretsStayHere(t *testing.T) {
	got := environment([]string{"PATH=/bin", "HOME=/h", "X_API_KEY=1", "GITHUB_TOKEN=2", "my_secret=3", "DB_PASSWORD=4", "LANG=C"})
	if !slices.Equal(got, []string{"PATH=/bin", "HOME=/h", "LANG=C"}) {
		t.Errorf("%q", got)
	}
}

func TestParse(t *testing.T) {
	if got, err := Parse(" dnsviz, zonemaster-cli,dnsviz", Zonemaster, DNSViz); err != nil || !slices.Equal(got, []string{DNSViz, Zonemaster}) {
		t.Errorf("%q %v", got, err)
	}
	for _, s := range []string{"dnsperf", "/bin/sh", "../dnsviz"} {
		if _, err := Parse(s, Zonemaster, DNSViz); err == nil {
			t.Errorf("%q was accepted", s)
		}
	}
}

const perfOut = `DNS Performance Testing Tool
Version 2.14.0

Statistics:

  Queries sent:         200
  Queries completed:    199 (99.50%)
  Queries lost:         1 (0.50%)

  Queries per second:   99.4

  Average Latency (s):  0.000123 (min 0.0, max 0.1)
`

func TestDNSPerf(t *testing.T) {
	dir := install(t, DNSPerf, `while [ $# -gt 0 ]; do if [ "$1" = -d ]; then cat "$2" > "$(dirname "$0")/names"; shift; else echo "$1" >> "$(dirname "$0")/args"; fi; shift; done
cat <<'X'
`+perfOut+`X
`)
	srv, err := answer.ParseServer("127.0.0.1:5300", 1500*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := bench.Config{Server: srv, Questions: []answer.Question{{Name: "a.test", Type: "A"}, {Name: "b.test", Type: "MX"}},
		QPS: 100, Duration: 2 * time.Second, InFlight: 50}
	r := Load(context.Background(), cfg)
	if r.Status != report.StatusInfo || r.Version != "2.14.0" || r.Detail != "200 sent, 199 completed, 1 lost, 99.4 answers per second, average latency 0.000123 s" {
		t.Errorf("%+v", r)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	names, _ := os.ReadFile(filepath.Join(dir, "names"))
	if got := strings.Join(strings.Fields(string(args)), " "); got != "-s 127.0.0.1 -p 5300 -m udp -Q 100 -q 50 -l 2 -t 1.5 -e" || string(names) != "a.test A\nb.test MX\n" {
		t.Errorf("arguments %q, names %q", got, names)
	}
	for name, change := range map[string]func(*bench.Config){
		"rate":      func(c *bench.Config) { c.QPS = bench.MaxQPS + 1 },
		"duration":  func(c *bench.Config) { c.Duration = bench.MaxDuration + 1 },
		"in flight": func(c *bench.Config) { c.InFlight = bench.MaxInFlight + 1 },
		"transport": func(c *bench.Config) { c.Server.Transport = "dot" },
		"updates":   func(c *bench.Config) { c.UpdateZone = "a.test" },
		"name":      func(c *bench.Config) { c.Questions = []answer.Question{{Name: "-x", Type: "A"}} },
	} {
		c := cfg
		change(&c)
		if r := Load(context.Background(), c); r.Status != report.StatusSkip || len(r.Commands) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// alive waits a little for the process whose number is in the file to end.
func alive(t *testing.T, file string) bool {
	t.Helper()
	data, err := os.ReadFile(file)
	pid, bad := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || bad != nil {
		t.Fatalf("%q: %v", data, err)
	}
	for i := 0; i < 100; i++ {
		if syscall.Kill(pid, 0) != nil {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return true
}

func TestNothingIsLeftRunning(t *testing.T) {
	dir := install(t, Zonemaster, `sleep 60 >/dev/null 2>&1 & echo $! > "$(dirname "$0")/pid"; echo '`+zonemasterOut+`'`)
	if r := zone(Zonemaster, "example.com"); r.Status != report.StatusInfo {
		t.Errorf("%+v", r)
	}
	if alive(t, filepath.Join(dir, "pid")) {
		t.Error("what the tool started is still running")
	}
}

func TestTheTerminalIsClosed(t *testing.T) {
	dir := install(t, Zonemaster, `echo $$ > "$(dirname "$0")/pid"; exec sleep 60`)
	pid := filepath.Join(dir, "pid")
	go func() {
		for i := 0; i < 500; i++ {
			if data, _ := os.ReadFile(pid); len(data) > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
	}()
	start := time.Now()
	r := zone(Zonemaster, "example.com")
	if !strings.Contains(r.Detail, "interrupted") || time.Since(start) > 15*time.Second || alive(t, pid) {
		t.Errorf("after %s: %+v", time.Since(start), r)
	}
}
