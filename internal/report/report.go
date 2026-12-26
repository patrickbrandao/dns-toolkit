// Package report holds the result model shared by the checks and the
// renderers: results, summary, latency statistics and JSON output.
package report

import (
	"encoding/json"
	"sort"
	"time"
)

// SchemaVersion is the version of docs/report.schema.json that the JSON output
// follows. Raise it only for changes that can break a reader, such as removing
// or renaming a member; new members do not count.
const SchemaVersion = 1

// Status is the outcome of a single compliance check.
type Status string

const (
	StatusPass Status = "PASS"
	StatusFail Status = "FAIL"
	StatusWarn Status = "WARN"
	StatusInfo Status = "INFO"
	StatusSkip Status = "SKIP"
)

// Result is one compliance check.
type Result struct {
	ID        string        `json:"id"` // stable check identifier, e.g. "edns.badvers"
	Group     string        `json:"group"`
	Check     string        `json:"check"`
	Name      string        `json:"name,omitempty"`
	Status    Status        `json:"status"`
	Required  bool          `json:"required"`
	Detail    string        `json:"detail,omitempty"`
	RFC       string        `json:"rfc,omitempty"`
	Level     Level         `json:"level"` // how strongly the RFC states it
	Latency   time.Duration `json:"-"`
	LatencyMS float64       `json:"latency_ms,omitempty"`
	HasTime   bool          `json:"has_latency,omitempty"`

	// Untested says that the check could not be made, so that a warning about it
	// is not taken as something that the server lacks.
	Untested bool `json:"-"`

	// Variant tells apart the kinds of problem of a check that a profile may give
	// different severities to. Most checks have only one, and leave it empty.
	Variant string `json:"-"`

	// Case is what a profile compares the check with: a case of another suite.
	Case string `json:"case,omitempty"`
}

// Profile says that the checks and their severities were chosen by a profile.
type Profile struct {
	Name       string   `json:"name"`
	Notice     string   `json:"notice"`      // what the profile is not
	NotCovered []string `json:"not_covered"` // of the suite that inspired it
}

// Latency samples for one transport.
type Latency struct {
	Transport string          `json:"transport"`
	Samples   []time.Duration `json:"-"`
}

// Labels words the printed report for a tool other than dns-compliance, whose
// texts are the defaults. Pass, Core and Fail name the verdicts.
type Labels struct {
	Title, Refs      string
	Pass, Core, Fail string
}

// Summary aggregates result counts.
type Summary struct {
	Pass            int `json:"pass"`
	Fail            int `json:"fail"`
	Warn            int `json:"warn"`
	Info            int `json:"info"`
	Skip            int `json:"skip"`
	RequiredFailure int `json:"required_failure"`
	OptionalFailure int `json:"optional_failure"`
}

// Report is the complete outcome of a run.
type Report struct {
	Server      string        `json:"server,omitempty"`
	Port        int           `json:"port,omitempty"`
	Names       []string      `json:"names"`
	StartedAt   time.Time     `json:"started_at"`
	Duration    time.Duration `json:"-"`
	Results     []Result      `json:"results"`
	Latencies   []Latency     `json:"-"`
	Summary     Summary       `json:"summary"`
	Mode        string        `json:"mode"`
	ToolVersion string        `json:"tool_version"`

	// Inconclusive explains why the run could not judge the server; empty
	// when it could.
	Inconclusive string `json:"inconclusive,omitempty"`

	// Partial means that Inconclusive is about only a part of what was asked.
	Partial bool `json:"-"`

	// Profile is set when the run used one.
	Profile *Profile `json:"profile,omitempty"`

	// RecordScores is set when the content of records was judged.
	RecordScores *RecordScores `json:"record_scores,omitempty"`

	// Labels is the wording of the printed report.
	Labels Labels `json:"-"`

	// Overview adds the score and the main findings.
	Overview bool `json:"-"`

	// CapabilityDefs selects the checks summarized by Capabilities.
	CapabilityDefs []CapabilityDef `json:"-"`
}

// Add appends a result.
func (r *Report) Add(res Result) { r.Results = append(r.Results, res) }

// Arrange puts the results of each group together, in the order given.
func (r *Report) Arrange(groups ...string) {
	at := map[string]int{}
	for i, g := range groups {
		at[g] = i
	}
	sort.SliceStable(r.Results, func(i, j int) bool { return at[r.Results[i].Group] < at[r.Results[j].Group] })
}

// AddLatency records one sample for transport.
func (r *Report) AddLatency(transport string, d time.Duration) {
	for i := range r.Latencies {
		if r.Latencies[i].Transport == transport {
			r.Latencies[i].Samples = append(r.Latencies[i].Samples, d)
			return
		}
	}
	r.Latencies = append(r.Latencies, Latency{Transport: transport, Samples: []time.Duration{d}})
}

// Compute fills Summary from Results.
func (r *Report) Compute() {
	r.Summary = Summary{}
	for _, res := range r.Results {
		switch res.Status {
		case StatusPass:
			r.Summary.Pass++
		case StatusFail:
			r.Summary.Fail++
			if res.Required {
				r.Summary.RequiredFailure++
			} else {
				r.Summary.OptionalFailure++
			}
		case StatusWarn:
			r.Summary.Warn++
		case StatusInfo:
			r.Summary.Info++
		case StatusSkip:
			r.Summary.Skip++
		}
	}
}

// ExitCode returns the process exit code: 0 when all required checks pass,
// 1 when any required check failed. With strict, warnings also fail the run.
func (r *Report) ExitCode(strict bool) int {
	if r.Summary.RequiredFailure > 0 {
		return 1
	}
	if strict {
		if r.Summary.Warn > 0 || r.Summary.Fail > 0 {
			return 1
		}
	}
	return 0
}

// Verdict is the overall conclusion of a run.
type Verdict string

const (
	VerdictCompliant    Verdict = "compliant"      // nothing failed; there may be warnings
	VerdictCore         Verdict = "compliant-core" // only optional checks failed
	VerdictInconclusive Verdict = "inconclusive"   // the server did not answer for the name
	VerdictNonCompliant Verdict = "non-compliant"  // a required check failed
)

// Verdict derives the conclusion from the summary.
func (r *Report) Verdict() Verdict {
	switch {
	case r.Summary.RequiredFailure > 0:
		return VerdictNonCompliant
	case r.Inconclusive != "":
		return VerdictInconclusive
	case r.Summary.Fail > 0:
		return VerdictCore
	}
	return VerdictCompliant
}

// Weights of the score. A server that fails a required check stays below half,
// however many optional ones it passes.
const (
	requiredWeight  = 5
	scoreWithFailed = 49
)

// Score is the share of the conclusive checks that passed, from 0 to 100: a
// warning is worth half, and a required check counts as five. INFO and SKIP do
// not count. ok is false when the report has no overview or could not judge the
// server.
func (r *Report) Score() (score int, ok bool) {
	if !r.Overview || r.Verdict() == VerdictInconclusive {
		return 0, false
	}
	got, total := 0, 0 // in halves
	for _, res := range r.Results {
		weight := 1
		if res.Required {
			weight = requiredWeight
		}
		switch res.Status {
		case StatusPass:
			got += 2 * weight
		case StatusWarn:
			got += weight
		case StatusFail:
		default:
			continue
		}
		total += 2 * weight
	}
	if total == 0 {
		return 0, false
	}
	score = got * 100 / total // rounded down: 100 means that nothing is wrong
	if r.Summary.RequiredFailure > 0 && score > scoreWithFailed {
		score = scoreWithFailed
	}
	return score, true
}

// maxFindings is how many results TopFindings returns.
const maxFindings = 3

// TopFindings returns the most serious problems: required failures, then other
// failures, then warnings, each in report order. A check that failed for
// several names appears once.
func (r *Report) TopFindings() []Result {
	if !r.Overview {
		return nil
	}
	var out []Result
	seen := map[string]bool{}
	for _, wanted := range []func(Result) bool{
		func(res Result) bool { return res.Status == StatusFail && res.Required },
		func(res Result) bool { return res.Status == StatusFail },
		func(res Result) bool { return res.Status == StatusWarn },
	} {
		for _, res := range r.Results {
			if len(out) == maxFindings {
				return out
			}
			if wanted(res) && !seen[res.ID] {
				seen[res.ID] = true
				out = append(out, res)
			}
		}
	}
	return out
}

// LatencyStats summarizes one transport's samples.
type LatencyStats struct {
	Transport string    `json:"transport"`
	Count     int       `json:"count"`
	MinMS     float64   `json:"min_ms"`
	AvgMS     float64   `json:"avg_ms"`
	P50MS     float64   `json:"p50_ms"`
	P95MS     float64   `json:"p95_ms"`
	MaxMS     float64   `json:"max_ms"`
	JitterMS  float64   `json:"jitter_ms"`
	Samples   []float64 `json:"samples_ms,omitempty"`
}

// Stats computes statistics for every collected transport.
func (r *Report) Stats() []LatencyStats {
	var out []LatencyStats
	for _, l := range r.Latencies {
		if len(l.Samples) == 0 {
			continue
		}
		ds := append([]time.Duration(nil), l.Samples...)
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		st := LatencyStats{Transport: l.Transport, Count: len(ds)}
		var sum time.Duration
		for _, d := range ds {
			sum += d
			st.Samples = append(st.Samples, float64(d.Microseconds())/1000.0)
		}
		st.MinMS = Millis(ds[0])
		st.MaxMS = Millis(ds[len(ds)-1])
		st.AvgMS = Millis(sum / time.Duration(len(ds)))
		st.P50MS = Millis(ds[percentileIndex(len(ds), 50)])
		st.P95MS = Millis(ds[percentileIndex(len(ds), 95)])
		// Jitter is the mean difference between consecutive samples, so it
		// needs the arrival order, not the sorted copy.
		var jitter time.Duration
		for i := 1; i < len(l.Samples); i++ {
			jitter += (l.Samples[i] - l.Samples[i-1]).Abs()
		}
		if len(ds) > 1 {
			st.JitterMS = Millis(jitter / time.Duration(len(ds)-1))
		}
		out = append(out, st)
	}
	return out
}

// percentileIndex is the nearest rank: at least p% of the samples are not above
// the one at the index.
func percentileIndex(n, p int) int {
	return max((n*p+99)/100-1, 0)
}

// Millis converts d to fractional milliseconds with microsecond precision.
func Millis(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }

// Capability is a consolidated supported/unsupported view derived from the
// individual checks. State is "supported", "unsupported" or "unknown".
type Capability struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// CapabilityDef maps a capability name to the check that proves it.
type CapabilityDef struct {
	Name    string
	CheckID string
}

// Capabilities summarizes the server's feature matrix from CapabilityDefs.
func (r *Report) Capabilities() []Capability {
	out := make([]Capability, 0, len(r.CapabilityDefs))
	for _, def := range r.CapabilityDefs {
		c := Capability{Name: def.Name, State: "unknown"}
		for _, res := range r.Results {
			if res.ID != def.CheckID {
				continue
			}
			if c.Detail == "" || !res.Untested {
				c.Detail = res.Detail
			}
			if res.Untested {
				continue
			}
			switch res.Status {
			case StatusPass:
				c.State = "supported"
			case StatusFail, StatusWarn:
				c.State = "unsupported"
			}
			break
		}
		out = append(out, c)
	}
	return out
}

// Find returns the first result of the check with the given ID, or nil.
func (r *Report) Find(id string) *Result {
	for i := range r.Results {
		if r.Results[i].ID == id {
			return &r.Results[i]
		}
	}
	return nil
}

// JSON renders the report as indented JSON including latency statistics.
func (r *Report) JSON() ([]byte, error) {
	type jsonReport struct {
		SchemaVersion int `json:"schema_version"`
		*Report
		Verdict      Verdict        `json:"verdict"`
		Score        *int           `json:"score,omitempty"`
		TopFindings  []Result       `json:"top_findings,omitempty"`
		DurationMS   float64        `json:"duration_ms"`
		Latency      []LatencyStats `json:"latency_stats"`
		Capabilities []Capability   `json:"capabilities"`
	}
	var score *int
	if n, ok := r.Score(); ok {
		score = &n
	}
	return json.MarshalIndent(jsonReport{
		SchemaVersion: SchemaVersion,

		Report:       r,
		Verdict:      r.Verdict(),
		Score:        score,
		TopFindings:  r.TopFindings(),
		DurationMS:   Millis(r.Duration),
		Latency:      r.Stats(),
		Capabilities: r.Capabilities(),
	}, "", "  ")
}
