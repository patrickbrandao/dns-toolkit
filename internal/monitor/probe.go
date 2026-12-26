package monitor

import (
	"fmt"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/sensor"
)

// Result is the outcome of probing one target of a sensor.
type Result struct {
	Time      time.Time   `json:"time"`
	Sensor    string      `json:"sensor"`
	Kind      sensor.Kind `json:"kind"`
	Server    string      `json:"server"`
	Transport string      `json:"transport"`
	Target    string      `json:"target"`
	Record    string      `json:"record"`
	OK        bool        `json:"ok"`
	Reason    string      `json:"reason,omitempty"` // why the probe failed
	Rcode     string      `json:"rcode,omitempty"`
	LatencyMS float64     `json:"latency_ms,omitempty"`
	Serial    uint32      `json:"serial,omitempty"` // SOA serial of an authoritative domain
	// NoEDNS says that the server refused EDNS and was asked without it.
	NoEDNS bool `json:"no_edns,omitempty"`
}

// Probe queries one target of s and judges the answer.
func Probe(s sensor.Sensor, target string) Result {
	res := Result{
		Time: time.Now().UTC(), Sensor: s.Name, Kind: s.Kind, Server: s.Server,
		Transport: s.Transport, Target: target, Record: dnsmsg.TypeName(s.RecordType()),
	}
	m, lat, noEDNS, err := exchange(s, target)
	res.NoEDNS = noEDNS
	if lat > 0 {
		res.LatencyMS = report.Millis(lat)
	}
	if err != nil {
		res.Reason = client.DescribeErr(err)
		return res
	}
	res.Rcode = m.ExtendedRcodeName()
	res.Serial = soaSerial(m, target)
	res.Reason = evaluate(s, target, m, lat)
	res.OK = res.Reason == ""
	return res
}

func exchange(s sensor.Sensor, target string) (*dnsmsg.Message, time.Duration, bool, error) {
	c := &client.Client{
		Server: s.Server, Port: s.Port, TLSPort: s.Port,
		DoHURL: s.DoHURL, TLSServerName: s.TLSServerName, DoHServerName: s.TLSServerName,
		Insecure: s.Insecure, Timeout: time.Duration(s.Timeout),
	}
	if s.Transport == "doh" && c.DoHURL == "" && s.Port != 0 {
		c.DoHURL = client.DoHURL(s.Server, s.Port)
	}
	if s.DoHURL != "" {
		// The sensor watches this server, wherever the name in the URL points to.
		c.DoHAddr = s.Server
	}
	spec := client.QuerySpec{Name: target, Type: s.RecordType(), RD: s.Kind == sensor.Recursive, EDNS: true}
	return client.AskOrdinary(spec, func(q client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return c.Exchange(s.Transport, q)
	})
}

// evaluate returns why m is not an acceptable answer, or "" when it is.
func evaluate(s sensor.Sensor, target string, m *dnsmsg.Message, lat time.Duration) string {
	if issues := m.ResponseIssues(target, s.RecordType()); len(issues) > 0 {
		return "invalid response: " + strings.Join(issues, "; ")
	}
	if m.ExtRcode() != dnsmsg.RcodeNoError {
		return "server answered " + m.ExtendedRcodeName()
	}
	if s.Kind == sensor.Authoritative {
		if !m.AA() {
			return "answer is not authoritative (AA=0)"
		}
		if !hasSOA(m, target) {
			return "no SOA record for the domain in the answer"
		}
	} else {
		if !m.RA() {
			return "server does not offer recursion (RA=0)"
		}
		typ := dnsmsg.TypeName(s.RecordType())
		got := answer.FromMessage(m).Values(typ)
		if len(got) == 0 {
			return "no " + s.Record + " record in the answer"
		}
		if want, missing := answer.Missing(typ, got, s.Expect); missing {
			return fmt.Sprintf("expected value %q is missing from the answer", want)
		}
		if s.ExpectExact {
			if value, extra := answer.Missing(typ, s.Expect, got); extra {
				return fmt.Sprintf("value %.80q is in the answer and was not expected", value)
			}
		}
	}
	if max := time.Duration(s.MaxLatency); max > 0 && lat > max {
		return fmt.Sprintf("latency %.1f ms exceeds the %s limit", report.Millis(lat), max)
	}
	return ""
}

func findSOA(m *dnsmsg.Message, domain string) (dnsmsg.SOA, bool) {
	for _, rr := range m.Answers {
		if rr.Type == dnsmsg.TypeSOA && dnsmsg.EqualName(rr.Name, domain) {
			if soa, err := m.ParseSOA(rr); err == nil {
				return soa, true
			}
		}
	}
	return dnsmsg.SOA{}, false
}

func hasSOA(m *dnsmsg.Message, domain string) bool { _, ok := findSOA(m, domain); return ok }

func soaSerial(m *dnsmsg.Message, domain string) uint32 {
	soa, _ := findSOA(m, domain)
	return soa.Serial
}
