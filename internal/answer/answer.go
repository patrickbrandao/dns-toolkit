// Package answer queries a server and reduces the response to a form that can
// be compared with another one: order, letter case of names and message
// compression do not matter.
package answer

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// Question is a name and record type.
type Question struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

func (q Question) String() string { return q.Name + " " + q.Type }

// Record is one record of the answer section.
type Record struct {
	Name string `json:"name"` // lowercase
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"` // names in lowercase
}

// Answer is what a server said. Error is set when there was no valid response,
// and then the other fields are empty.
type Answer struct {
	Rcode     string   `json:"rcode,omitempty"`
	Flags     []string `json:"flags,omitempty"` // of AA, RA and AD, those that are set
	Records   []Record `json:"records,omitempty"`
	LatencyMS float64  `json:"latency_ms,omitempty"`
	// Scope is the prefix length for which the server says that the answer is
	// good, when it was asked with a client subnet and took it into account.
	Scope  *int   `json:"subnet_scope,omitempty"`
	NoEDNS bool   `json:"no_edns,omitempty"` // the server refused EDNS and was asked without it
	Error  string `json:"error,omitempty"`
}

// Values returns the data of the records of the given type, sorted. CNAME
// chains leading to them are left out.
func (a Answer) Values(typ string) []string {
	var out []string
	for _, r := range a.Records {
		if r.Type == typ {
			out = append(out, r.Data)
		}
	}
	return out
}

// MinTTL returns the lowest TTL among the records, or 0 without records.
func (a Answer) MinTTL() uint32 {
	var min uint32
	for i, r := range a.Records {
		if i == 0 || r.TTL < min {
			min = r.TTL
		}
	}
	return min
}

// Server is where and how to ask.
type Server struct {
	Client    client.Client
	Transport string // udp, tcp, dot or doh
	Recursive bool   // set RD
	Options   []dnsmsg.EDNSOption
}

// ParseServer understands "host[:port]", optionally after a transport as in
// "tcp://host" or "dot://host", and "https://host/path" for DoH.
func ParseServer(s string, timeout time.Duration, insecure bool) (Server, error) {
	srv := Server{Transport: "udp", Recursive: true, Client: client.Client{Timeout: timeout, Insecure: insecure}}
	if strings.HasPrefix(s, "https://") {
		host := strings.TrimPrefix(s, "https://")
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		} else {
			s += "/dns-query"
		}
		if host == "" {
			return srv, fmt.Errorf("no host in %q", s)
		}
		srv.Transport, srv.Client.Server, srv.Client.DoHURL = "doh", host, s
		return srv, nil
	}
	rest := s
	if i := strings.Index(s, "://"); i >= 0 {
		srv.Transport, rest = s[:i], s[i+3:]
		if srv.Transport != "udp" && srv.Transport != "tcp" && srv.Transport != "dot" {
			return srv, fmt.Errorf("unknown transport in %q: use udp://, tcp://, dot:// or https://", s)
		}
	}
	port := 53
	if srv.Transport == "dot" {
		port = 853
	}
	host, port, err := client.ParseServer(strings.TrimSuffix(rest, "/"), port)
	if err != nil {
		return srv, err
	}
	srv.Client.Server, srv.Client.Port, srv.Client.TLSPort = strings.Trim(host, "[]"), port, port
	return srv, nil
}

// String identifies the server in reports.
func (s Server) String() string {
	switch s.Transport {
	case "doh":
		return s.Client.DoHURL
	case "udp":
		if s.Client.Port == 53 {
			return s.Client.Server
		}
		return net.JoinHostPort(s.Client.Server, strconv.Itoa(s.Client.Port))
	}
	return s.Transport + "://" + net.JoinHostPort(s.Client.Server, strconv.Itoa(s.Client.Port))
}

// Ask sends q. A UDP timeout is retried once, because a single lost datagram
// says nothing about the server, and a query that is refused because of EDNS is sent
// again without it.
func (s Server) Ask(q Question) Answer { return s.ask(q, FromMessage) }

// AskReferral is Ask for who compares servers: the answer about a delegated name has
// the records of WithReferral.
func (s Server) AskReferral(q Question) Answer { return s.ask(q, WithReferral) }

func (s Server) ask(q Question, reduce func(*dnsmsg.Message) Answer) Answer {
	typ, ok := dnsmsg.TypeByName(q.Type)
	if !ok {
		return Answer{Error: "unknown record type " + q.Type}
	}
	spec := client.QuerySpec{Name: q.Name, Type: typ, RD: s.Recursive, EDNS: true, Options: s.Options}
	m, lat, noEDNS, err := client.AskOrdinary(spec, s.exchange)
	if err = usable(spec, m, err); err != nil {
		return Answer{Error: err.Error()}
	}
	a := reduce(m)
	a.LatencyMS, a.NoEDNS = report.Millis(lat), noEDNS
	if scope, ok := m.SubnetScope(); ok {
		a.Scope = &scope
	}
	return a
}

// Send is Ask for a query of any form, sent as it is. The error is ready to be shown.
func (s Server) Send(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	m, lat, err := s.exchange(spec)
	if err = usable(spec, m, err); err != nil {
		return nil, lat, err
	}
	return m, lat, nil
}

// exchange sends spec, and again if a UDP query gets no answer.
func (s Server) exchange(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
	c := s.Client
	m, lat, err := c.Exchange(s.Transport, spec)
	if s.Transport == "udp" && client.IsTimeout(err) {
		m, lat, err = c.Exchange(s.Transport, spec)
	}
	return m, lat, err
}

// usable returns nil if m answers spec, or an error that is ready to be shown.
func usable(spec client.QuerySpec, m *dnsmsg.Message, err error) error {
	if err != nil {
		return errors.New(client.DescribeErr(err))
	}
	if issues := m.ResponseIssues(spec.Name, spec.Type); len(issues) > 0 {
		return errors.New("invalid response: " + strings.Join(issues, "; "))
	}
	return nil
}

// FromMessage reduces a response.
func FromMessage(m *dnsmsg.Message) Answer {
	a := Answer{Rcode: m.ExtendedRcodeName()}
	for _, f := range []struct {
		name string
		set  bool
	}{{"AA", m.AA()}, {"RA", m.RA()}, {"AD", m.AD()}} {
		if f.set {
			a.Flags = append(a.Flags, f.name)
		}
	}
	for _, rr := range m.Answers {
		a.Records = append(a.Records, Record{
			Name: strings.ToLower(dnsmsg.Fqdn(rr.Name)), Type: dnsmsg.TypeName(rr.Type), TTL: rr.TTL, Data: data(m, rr),
		})
	}
	sort.Slice(a.Records, func(i, j int) bool {
		x, y := a.Records[i], a.Records[j]
		if x.Name != y.Name {
			return x.Name < y.Name
		}
		if x.Type != y.Type {
			return x.Type < y.Type
		}
		return x.Data < y.Data
	})
	return a
}

// WithReferral is FromMessage and, in a referral, which has no answers, the servers
// that it points to.
func WithReferral(m *dnsmsg.Message) Answer {
	a := FromMessage(m)
	if m.AA() || len(m.Answers) > 0 || m.ExtRcode() != dnsmsg.RcodeNoError {
		return a
	}
	referral := *m
	referral.Answers = nil
	for _, rr := range m.Authorities {
		switch rr.Type {
		case dnsmsg.TypeSOA:
			return a
		case dnsmsg.TypeNS, dnsmsg.TypeDS:
			referral.Answers = append(referral.Answers, rr)
		}
	}
	a.Records = FromMessage(&referral).Records
	return a
}

// data renders RDATA so that equal records give equal text.
func data(m *dnsmsg.Message, rr dnsmsg.RR) string {
	if raw, err := m.Expand(rr); err == nil {
		if raw, err = dnsmsg.LowerNames(rr.Type, raw); err == nil {
			rr.Data, rr.DataOffset, m = raw, 0, &dnsmsg.Message{Wire: raw}
		}
	}
	text := m.RRText(rr)
	if strings.HasPrefix(text, `\# `) { // RRText shortens types it does not know
		return fmt.Sprintf(`\# %d %s`, len(rr.Data), strings.ToUpper(hex.EncodeToString(rr.Data)))
	}
	return text
}

// ParseQuestions reads names, each followed by nothing or by types, as in
// "example.com", "example.com MX" or "example.com A,MX". Names without a type
// get the defaults.
func ParseQuestions(lines []string, defaults []string) ([]Question, error) {
	var out []Question
	seen := map[Question]bool{}
	for _, line := range lines {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' || r == '\r' })
		if len(f) == 0 {
			continue
		}
		name, err := dnsmsg.SanitizeName(f[0])
		if err != nil {
			return nil, fmt.Errorf("invalid name %q: %w", f[0], err)
		}
		types := f[1:]
		if len(types) == 0 {
			types = defaults
		}
		for _, t := range types {
			t = strings.ToUpper(t)
			typ, ok := dnsmsg.TypeByName(t)
			if !ok {
				return nil, fmt.Errorf("unknown record type %q", t)
			}
			// The same name of the type as in the records: TYPE1 is A.
			q := Question{strings.ToLower(dnsmsg.Fqdn(name)), dnsmsg.TypeName(typ)}
			if !seen[q] {
				seen[q] = true
				out = append(out, q)
			}
		}
	}
	return out, nil
}
