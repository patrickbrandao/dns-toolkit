package checker

import (
	"encoding/json"
	"sort"
	"time"
)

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
	Group     string        `json:"group"`
	Check     string        `json:"check"`
	Name      string        `json:"name,omitempty"`
	Status    Status        `json:"status"`
	Required  bool          `json:"required"`
	Detail    string        `json:"detail,omitempty"`
	RFC       string        `json:"rfc,omitempty"`
	Latency   time.Duration `json:"-"`
	LatencyMS float64       `json:"latency_ms,omitempty"`
	HasTime   bool          `json:"has_latency,omitempty"`
}

// Latency samples for one transport.
type Latency struct {
	Transport string          `json:"transport"`
	Samples   []time.Duration `json:"-"`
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
	Server      string        `json:"server"`
	Port        int           `json:"port"`
	Names       []string      `json:"names"`
	StartedAt   time.Time     `json:"started_at"`
	Duration    time.Duration `json:"-"`
	Results     []Result      `json:"results"`
	Latencies   []Latency     `json:"-"`
	Summary     Summary       `json:"summary"`
	Mode        string        `json:"mode"`
	ToolVersion string        `json:"tool_version"`
}

// Add appends a result.
func (r *Report) Add(res Result) { r.Results = append(r.Results, res) }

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
		st.MinMS = ms(ds[0])
		st.MaxMS = ms(ds[len(ds)-1])
		st.AvgMS = ms(sum / time.Duration(len(ds)))
		st.P50MS = ms(ds[percentileIndex(len(ds), 50)])
		st.P95MS = ms(ds[percentileIndex(len(ds), 95)])
		var jitter time.Duration
		for i := 1; i < len(ds); i++ {
			jitter += ds[i] - ds[i-1]
		}
		if len(ds) > 1 {
			st.JitterMS = ms(jitter / time.Duration(len(ds)-1))
		}
		out = append(out, st)
	}
	return out
}

func percentileIndex(n, p int) int {
	idx := (n - 1) * p / 100
	if idx < 0 {
		return 0
	}
	if idx >= n {
		return n - 1
	}
	return idx
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000.0 }

// Capability is a consolidated supported/unsupported view derived from the
// individual checks. State is "supported", "unsupported" or "unknown".
type Capability struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail,omitempty"`
}

// Capabilities summarizes the server's feature matrix.
func (r *Report) Capabilities() []Capability {
	find := func(group, check string) *Result {
		for i := range r.Results {
			if r.Results[i].Group == group && r.Results[i].Check == check {
				return &r.Results[i]
			}
		}
		return nil
	}
	capability := func(name, group, check string, passIsSupported bool) Capability {
		res := find(group, check)
		c := Capability{Name: name, State: "unknown"}
		if res == nil {
			return c
		}
		c.Detail = res.Detail
		switch res.Status {
		case StatusPass:
			if passIsSupported {
				c.State = "supported"
			} else {
				c.State = "unsupported"
			}
		case StatusFail:
			c.State = "unsupported"
		case StatusWarn:
			c.State = "unsupported"
		case StatusInfo, StatusSkip:
			c.State = "unknown"
		}
		return c
	}
	return []Capability{
		capability("UDP", groupTransports, "UDP query (A)", true),
		capability("TCP", groupTransports, "TCP query (A)", true),
		capability("TCP reuse", groupTransports, "TCP connection reuse (2 queries, 1 conn)", true),
		capability("DNS-over-TLS", groupTransports, "DNS-over-TLS (853)", true),
		capability("DoH POST", groupTransports, "DoH POST (RFC 8484)", true),
		capability("DoH GET", groupTransports, "DoH GET (RFC 8484)", true),
		capability("EDNS0", groupEDNS, "EDNS0 support (OPT record)", true),
		capability("EDNS BADVERS", groupEDNS, "EDNS version negotiation (BADVERS)", true),
		capability("NSID", groupEDNS, "NSID (server identifier)", true),
		capability("DNS Cookies", groupEDNS, "DNS Cookies (RFC 7873)", true),
		capability("DNSSEC signed", groupDNSSEC, "DNSKEY + RRSIG", true),
		capability("TC + TCP fallback", groupProtocol, "UDP truncation (TC at 512B)", true),
		capability("AXFR blocked", groupSecurity, "Zone transfer refused (AXFR/TCP)", true),
	}
}

// JSON renders the report as indented JSON including latency statistics.
func (r *Report) JSON() ([]byte, error) {
	type jsonReport struct {
		*Report
		DurationMS   float64        `json:"duration_ms"`
		Latency      []LatencyStats `json:"latency_stats"`
		Capabilities []Capability   `json:"capabilities"`
	}
	return json.MarshalIndent(jsonReport{
		Report:       r,
		DurationMS:   ms(r.Duration),
		Latency:      r.Stats(),
		Capabilities: r.Capabilities(),
	}, "", "  ")
}
