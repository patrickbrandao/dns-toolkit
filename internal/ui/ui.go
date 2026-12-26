// Package ui renders the compliance report with ANSI colours.
package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"dnstoolkit/internal/report"
)

// ANSI SGR codes.
const (
	Reset   = "\033[0m"
	Bold    = "\033[1m"
	Dim     = "\033[2m"
	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
	White   = "\033[37m"
	Gray    = "\033[90m"
)

// Printer writes the human-readable report.
type Printer struct {
	Out   io.Writer
	Color bool
}

// New builds a Printer. forceColor overrides terminal detection, noColor
// disables colour unconditionally.
func New(out io.Writer, forceColor, noColor bool) *Printer {
	p := &Printer{Out: out}
	p.Color = forceColor || autoColor(out)
	if noColor || os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		p.Color = false
	}
	return p
}

func autoColor(out io.Writer) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

func (p *Printer) paint(code, s string) string {
	if !p.Color || code == "" {
		return s
	}
	return code + s + Reset
}

func (p *Printer) bold(s string) string   { return p.paint(Bold, s) }
func (p *Printer) dim(s string) string    { return p.paint(Dim, s) }
func (p *Printer) cyan(s string) string   { return p.paint(Cyan, s) }
func (p *Printer) green(s string) string  { return p.paint(Green, s) }
func (p *Printer) red(s string) string    { return p.paint(Red, s) }
func (p *Printer) yellow(s string) string { return p.paint(Yellow, s) }
func (p *Printer) gray(s string) string   { return p.paint(Gray, s) }

func (p *Printer) statusStyle(s report.Status) (string, string, string) {
	switch s {
	case report.StatusPass:
		return Green, "✓", "PASS"
	case report.StatusFail:
		return Red, "✗", "FAIL"
	case report.StatusWarn:
		return Yellow, "!", "WARN"
	case report.StatusInfo:
		return Cyan, "i", "INFO"
	default:
		return Gray, "-", "SKIP"
	}
}

func fmtMS(d time.Duration) string {
	if d <= 0 {
		return ""
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%.2f ms", float64(d.Microseconds())/1000)
	}
	return fmt.Sprintf("%.2f ms", float64(d.Microseconds())/1000)
}

func labels(r *report.Report) report.Labels {
	l := r.Labels
	if l == (report.Labels{}) {
		l = report.Labels{
			Title: "DNS COMPLIANCE REPORT", Refs: "RFC 1035 · 6891 · 7766 · 7858 · 8484",
			Pass: "COMPLIANT", Core: "COMPLIANT (core)", Fail: "NON-COMPLIANT",
		}
	}
	if r.Profile != nil { // the other words would say more than the profile checks
		l.Pass = "NO ERROR IN THE CHECKS OF THE PROFILE " + r.Profile.Name
		l.Core, l.Fail = l.Pass, "ERRORS FOUND WITH THE PROFILE "+r.Profile.Name
	}
	return l
}

// PrintReport renders the whole report.
func (p *Printer) PrintReport(r *report.Report) {
	w := p.Out
	l := labels(r)
	line := strings.Repeat("━", 78)
	fmt.Fprintln(w)
	fmt.Fprintln(w, p.cyan(line))
	fmt.Fprintln(w, p.bold(p.cyan("  "+l.Title))+"  "+p.dim(l.Refs))
	fmt.Fprintln(w, p.cyan(line))
	if r.Server != "" {
		fmt.Fprintf(w, "  %s %s\n", p.dim("Server:  "), p.bold(r.Server))
	}
	fmt.Fprintf(w, "  %s %s\n", p.dim("Names:   "), strings.Join(r.Names, ", "))
	fmt.Fprintf(w, "  %s %s\n", p.dim("Started: "), r.StartedAt.Format(time.RFC3339))
	fmt.Fprintf(w, "  %s %.2fs  %s %s\n", p.dim("Duration:"), float64(r.Duration.Microseconds())/1e6,
		p.dim("Mode:"), r.Mode)
	if r.Profile != nil {
		fmt.Fprintf(w, "  %s %s\n", p.dim("Profile: "), p.bold(r.Profile.Name))
	}
	fmt.Fprintln(w)

	group := ""
	for _, res := range r.Results {
		if res.Group != group {
			group = res.Group
			fmt.Fprintln(w, p.bold("  "+strings.ToUpper(group)))
		}
		code, icon, label := p.statusStyle(res.Status)
		iconStr := p.paint(code, icon)
		labelStr := p.paint(code, fmt.Sprintf("%-4s", label))
		name := res.Check
		if res.Name != "" {
			name = res.Check + " " + p.gray("["+res.Name+"]")
		}
		lat := ""
		if res.HasTime {
			lat = p.dim(fmtMS(res.Latency))
		}
		pad := 54 - len(res.Check) - len(res.Name)
		if pad < 1 {
			pad = 1
		}
		fmt.Fprintf(w, "  %s %s %s%s  %s\n", iconStr, labelStr, name, strings.Repeat(" ", pad), lat)
		if res.Detail != "" {
			fmt.Fprintf(w, "        %s %s\n", p.gray("└"), p.dim(res.Detail))
		}
		if res.RFC != "" {
			rfc := res.RFC
			if res.Level != "" && res.Level != report.LevelNone {
				rfc += " · " + string(res.Level)
			}
			if res.Case != "" {
				rfc += " · compare with " + res.Case
			}
			fmt.Fprintf(w, "        %s %s\n", p.gray("§"), p.gray(rfc))
		}
	}
	p.printStats(r)
	p.printCapabilities(r)
	p.printProfile(r)
	p.printSummary(r)
}

func (p *Printer) printProfile(r *report.Report) {
	if r.Profile == nil {
		return
	}
	fmt.Fprintln(p.Out)
	fmt.Fprintln(p.Out, p.bold("  PROFILE "+r.Profile.Name))
	fmt.Fprintf(p.Out, "  %s\n", r.Profile.Notice)
	fmt.Fprintf(p.Out, "  %s %s\n", p.yellow("Not covered:"), strings.Join(r.Profile.NotCovered, "; "))
}

func (p *Printer) printCapabilities(r *report.Report) {
	caps := r.Capabilities()
	if len(caps) == 0 {
		return
	}
	fmt.Fprintln(p.Out)
	fmt.Fprintln(p.Out, p.bold("  CAPABILITIES"))
	for _, c := range caps {
		var icon, state string
		switch c.State {
		case "supported":
			icon, state = p.green("✓"), p.green(fmt.Sprintf("%-11s", "supported"))
		case "unsupported":
			icon, state = p.red("✗"), p.red(fmt.Sprintf("%-11s", "unsupported"))
		default:
			icon, state = p.yellow("?"), p.yellow(fmt.Sprintf("%-11s", "unknown"))
		}
		detail := c.Detail
		if len(detail) > 72 {
			detail = detail[:69] + "..."
		}
		fmt.Fprintf(p.Out, "  %s %-18s %s %s\n", icon, c.Name, state, p.dim(detail))
	}
}

func (p *Printer) printStats(r *report.Report) {
	stats := r.Stats()
	if len(stats) == 0 {
		return
	}
	fmt.Fprintln(p.Out)
	fmt.Fprintln(p.Out, p.bold("  LATENCY"))
	fmt.Fprintf(p.Out, "  %-10s %8s %8s %8s %8s %8s\n",
		p.dim("transport"), p.dim("min"), p.dim("avg"), p.dim("p50"), p.dim("p95"), p.dim("max"))
	for _, s := range stats {
		fmt.Fprintf(p.Out, "  %-10s %8s %8s %8s %8s %8s\n",
			p.cyan(s.Transport),
			fmt.Sprintf("%.2f", s.MinMS), fmt.Sprintf("%.2f", s.AvgMS),
			fmt.Sprintf("%.2f", s.P50MS), fmt.Sprintf("%.2f", s.P95MS),
			fmt.Sprintf("%.2f", s.MaxMS))
	}
	fmt.Fprintf(p.Out, "  %s\n", p.dim("values in milliseconds"))
}

func (p *Printer) printSummary(r *report.Report) {
	s, l := r.Summary, labels(r)
	optional := "unsupported"
	if r.Labels.Core != "" {
		optional = "failed"
	}
	fmt.Fprintln(p.Out)
	fmt.Fprintln(p.Out, p.cyan(strings.Repeat("━", 78)))
	parts := []string{
		p.green(fmt.Sprintf("✓ %d passed", s.Pass)),
		p.red(fmt.Sprintf("✗ %d failed", s.Fail)),
		p.yellow(fmt.Sprintf("! %d warnings", s.Warn)),
		p.cyan(fmt.Sprintf("i %d info", s.Info)),
		p.gray(fmt.Sprintf("- %d skipped", s.Skip)),
	}
	fmt.Fprintln(p.Out, "  "+strings.Join(parts, "   "))
	if score, ok := r.Score(); ok {
		fmt.Fprintf(p.Out, "  %s %s\n", p.dim("Score:"), p.bold(fmt.Sprintf("%d/100", score)))
	}
	p.printScores(r.RecordScores)
	if top := r.TopFindings(); len(top) > 0 {
		fmt.Fprintln(p.Out, "  "+p.dim("Main findings:"))
		for _, res := range top {
			fmt.Fprintf(p.Out, "    %s %s\n", p.Mark(res.Status, res.Check+":"), res.Detail)
		}
	}
	switch r.Verdict() {
	case report.VerdictNonCompliant:
		kind := "mandatory check(s)"
		if r.Profile != nil {
			kind = "check(s)"
		}
		fmt.Fprintln(p.Out, "  "+p.red(p.bold(fmt.Sprintf("RESULT: %s — %d %s failed", l.Fail, s.RequiredFailure, kind))))
	case report.VerdictInconclusive:
		fmt.Fprintln(p.Out, "  "+p.yellow(p.bold("RESULT: INCONCLUSIVE — "+r.Inconclusive)))
	case report.VerdictCore:
		fmt.Fprintln(p.Out, "  "+p.yellow(p.bold(fmt.Sprintf("RESULT: %s — %d optional check(s) %s", l.Core, s.OptionalFailure, optional))))
	default:
		note := "all checks passed"
		if s.Warn > 0 {
			note = fmt.Sprintf("no failures, %d warning(s)", s.Warn)
		}
		fmt.Fprintln(p.Out, "  "+p.green(p.bold("RESULT: "+l.Pass+" — "+note)))
	}
	fmt.Fprintln(p.Out, p.cyan(strings.Repeat("━", 78)))
	fmt.Fprintln(p.Out)
}

// maxScores is how many of the records below 100 are printed; JSON has them all.
const maxScores = 5

func (p *Printer) printScores(s *report.RecordScores) {
	if s == nil {
		return
	}
	text := fmt.Sprintf("%d/100 on average, lowest %d", s.Average, s.Lowest)
	fmt.Fprintf(p.Out, "  %s %s %s\n", p.dim("Records:"), p.bold(text), p.dim(fmt.Sprintf("(%d of %d below 100)", s.Below, s.Judged)))
	for i, r := range s.Records {
		if i == maxScores {
			fmt.Fprintln(p.Out, "    "+p.dim(fmt.Sprintf("and %d more; -json has them", s.Below-i)))
			break
		}
		fmt.Fprintln(p.Out, "    "+p.scoreLine(r))
	}
}

func (p *Printer) scoreLine(r report.RecordScore) string {
	st := report.StatusPass
	switch {
	case r.Score < 50:
		st = report.StatusFail
	case r.Score < 100:
		st = report.StatusWarn
	}
	data := []rune(r.Data)
	if len(data) > 60 {
		data = append(data[:57:57], []rune("...")...)
	}
	return p.Mark(st, fmt.Sprintf("%3d", r.Score)) + " " + r.Name + " " + r.Type + " " + string(data)
}

// RecordScore writes a record with its score, and below it each problem with the points
// that it takes.
func (p *Printer) RecordScore(r report.RecordScore) {
	fmt.Fprintln(p.Out, p.scoreLine(r))
	p.Problems(r.Problems)
}

// Problems writes what is wrong with a record.
func (p *Printer) Problems(list []report.RecordProblem) {
	for _, x := range list {
		points := ""
		if x.Weight > 0 {
			points = fmt.Sprintf(" -%d", x.Weight)
		}
		fmt.Fprintln(p.Out, "      "+p.Paint(x.Status, string(x.Status)+points), x.Detail, p.dim("("+x.RFC+")"))
	}
}

// Mark returns text after the icon of s, in its colour. Tools with their own
// output format use it to look like the report.
func (p *Printer) Mark(s report.Status, text string) string {
	code, icon, _ := p.statusStyle(s)
	return p.paint(code, icon+" "+text)
}

// Paint returns text in the colour of s.
func (p *Printer) Paint(s report.Status, text string) string {
	code, _, _ := p.statusStyle(s)
	return p.paint(code, text)
}

// Dim returns secondary text.
func (p *Printer) Dim(text string) string { return p.dim(text) }

// Title returns a heading.
func (p *Printer) Title(text string) string { return p.bold(text) }

// Name returns a DNS name or another identifier in its colour.
func (p *Printer) Name(text string) string { return p.cyan(text) }

// Record colours a record written as in a zone file: name, TTL, class, type and
// data. Other text returns as it is.
func (p *Printer) Record(text string) string {
	f := strings.SplitN(text, " ", 5)
	if !p.Color || len(f) < 5 {
		return text
	}
	return p.cyan(f[0]) + " " + p.dim(f[1]+" "+f[2]) + " " + p.yellow(f[3]) + " " + f[4]
}
