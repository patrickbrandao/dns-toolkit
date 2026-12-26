// Package propagation tells which resolvers already have the current answer
// for a name. The current answer comes from the zone's own servers or from
// the values the user expects.
package propagation

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/pool"
)

// maxParallel bounds the servers queried at the same time.
const maxParallel = 32

// Resolver is a recursive server to check.
type Resolver struct {
	Name   string
	Server answer.Server
}

// PublicResolvers lists well-known open resolvers that answer without content
// filtering, as "address operator (country)". Most are anycast: the answer
// comes from the node nearest to this host.
var PublicResolvers = []string{
	"8.8.8.8 Google (US)",
	"1.1.1.1 Cloudflare (US)",
	"9.9.9.10 Quad9 unfiltered (CH)",
	"208.67.222.222 OpenDNS (US)",
	"64.6.64.6 UltraDNS (US)",
	"74.82.42.42 Hurricane Electric (US)",
	"76.76.2.0 Control D unfiltered (CA)",
	"94.140.14.140 AdGuard unfiltered (CY)",
	"185.222.222.222 DNS.SB (DE)",
	"84.200.69.80 DNS.WATCH (DE)",
	"86.54.11.100 DNS4EU unfiltered (EU)",
	"77.88.8.8 Yandex (RU)",
	"223.5.5.5 AliDNS (CN)",
	"119.29.29.29 DNSPod (CN)",
	"114.114.114.114 114DNS (CN)",
	"168.126.63.1 KT (KR)",
	"101.101.101.101 Quad101 (TW)",
}

// ParseResolvers reads "server [name...]" lines; "#" starts a comment.
func ParseResolvers(lines []string, timeout time.Duration, insecure bool) ([]Resolver, error) {
	var out []Resolver
	for _, line := range lines {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		s, err := answer.ParseServer(f[0], timeout, insecure)
		if err != nil {
			return nil, err
		}
		out = append(out, Resolver{Name: strings.Join(f[1:], " "), Server: s})
	}
	return out, nil
}

// Expected is the answer that resolvers should have.
type Expected struct {
	// Values must all be present in the answer. When nil, the answer must
	// equal one of Sets instead.
	Values []string `json:"values,omitempty"`
	// Sets holds the distinct answers of the zone's own servers. More than
	// one means that they disagree.
	Sets []Set `json:"authoritative,omitempty"`
	// Unanswered lists the zone's servers that gave no usable answer.
	Unanswered []string `json:"unanswered,omitempty"`
}

// Set is an answer and the authoritative servers that give it.
type Set struct {
	Rcode   string   `json:"rcode"`
	Records []string `json:"records"` // "TYPE data" at the name itself
	Servers []string `json:"servers"`
}

func (s Set) key() string { return s.Rcode + "\n" + strings.Join(s.Records, "\n") }

// String describes the answer in one line.
func (s Set) String() string {
	if len(s.Records) > 0 {
		return strings.Join(s.Records, ", ")
	}
	if s.Rcode == "NOERROR" {
		return "no record of this type"
	}
	return s.Rcode
}

// published reduces an answer to what the zone publishes at the name itself:
// records of the type, or the CNAME that replaces them. What lies beyond a
// CNAME belongs to another name and propagates on its own.
func published(q answer.Question, a answer.Answer) Set {
	s := Set{Rcode: a.Rcode, Records: []string{}}
	for _, r := range a.Records {
		if r.Name == q.Name && (r.Type == q.Type || r.Type == "CNAME") {
			s.Records = append(s.Records, r.Type+" "+r.Data)
		}
	}
	if len(s.Records) > 0 {
		s.Rcode = "NOERROR" // the RCODE is about the end of the CNAME chain
	}
	return s
}

// Authoritative asks every server of the zone that holds q.Name.
func Authoritative(w *iterate.Walker, q answer.Question) (Expected, error) {
	var exp Expected
	typ, ok := dnsmsg.TypeByName(q.Type)
	if !ok {
		return exp, fmt.Errorf("unknown record type %q", q.Type)
	}
	cut, err := w.Enclosing(q.Name)
	if err != nil {
		return exp, err
	}
	if typ == dnsmsg.TypeDS && cut.Zone == q.Name && cut.Parent != nil {
		cut = cut.Parent // DS is published by the parent (RFC 4035 §3.1.4.1)
	}
	servers, err := w.Servers(cut, 0)
	if err != nil {
		return exp, err
	}
	answers := make([]*Set, len(servers))
	problems := make([]string, len(servers))
	pool.Run(len(servers), maxParallel, func(i int) {
		spec := client.QuerySpec{Name: q.Name, Type: typ, EDNS: true}
		m, _, _, err := client.AskOrdinary(spec, func(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			return w.Exchange(servers[i].Addr, "udp", spec)
		})
		switch {
		case err != nil:
			problems[i] = client.DescribeErr(err)
		case len(m.ResponseIssues(q.Name, typ)) > 0:
			problems[i] = "invalid response"
		case !m.AA() || m.Rcode() != dnsmsg.RcodeNoError && m.Rcode() != dnsmsg.RcodeNXDomain:
			problems[i] = fmt.Sprintf("not authoritative (%s, AA=%v)", m.ExtendedRcodeName(), m.AA())
		default:
			s := published(q, answer.FromMessage(m))
			answers[i] = &s
		}
	})
	index := map[string]int{}
	for i, s := range answers {
		if s == nil {
			exp.Unanswered = append(exp.Unanswered, servers[i].String()+": "+problems[i])
			continue
		}
		at, ok := index[s.key()]
		if !ok {
			at = len(exp.Sets)
			index[s.key()] = at
			exp.Sets = append(exp.Sets, *s)
		}
		exp.Sets[at].Servers = append(exp.Sets[at].Servers, servers[i].String())
	}
	if len(exp.Sets) == 0 {
		return exp, fmt.Errorf("no server of zone %s gave an authoritative answer: %s", cut.Zone, strings.Join(exp.Unanswered, "; "))
	}
	// The most common answer first.
	sort.SliceStable(exp.Sets, func(i, j int) bool { return len(exp.Sets[i].Servers) > len(exp.Sets[j].Servers) })
	return exp, nil
}

// State is what a resolver's answer says about the propagation.
type State string

const (
	Current     State = "current"     // has the expected answer
	Outdated    State = "outdated"    // has another answer
	Failing     State = "failing"     // SERVFAIL or similar: cannot resolve the name
	Unavailable State = "unavailable" // no answer, or refuses to serve us: says nothing
)

// Status is the outcome for one resolver.
type Status struct {
	Resolver  string   `json:"resolver"`
	Name      string   `json:"name,omitempty"`
	State     State    `json:"state"`
	Answer    []string `json:"answer,omitempty"`
	Rcode     string   `json:"rcode,omitempty"`
	TTL       uint32   `json:"ttl,omitempty"` // seconds until the cached answer expires
	LatencyMS float64  `json:"latency_ms,omitempty"`
	Error     string   `json:"error,omitempty"`
}

// Round is one check of every resolver.
type Round struct {
	Time     time.Time `json:"time"`
	Expected Expected  `json:"expected"`
	Statuses []Status  `json:"resolvers"`
	Counts   struct {
		Current     int `json:"current"`
		Outdated    int `json:"outdated"`
		Failing     int `json:"failing"`
		Unavailable int `json:"unavailable"`
	} `json:"counts"`
	Complete bool `json:"complete"`
}

// Check asks every resolver and compares with exp. The propagation is
// complete when every resolver that answered has the expected answer and the
// zone's own servers agree.
func Check(q answer.Question, exp Expected, resolvers []Resolver) Round {
	r := Round{Time: time.Now().UTC(), Expected: exp, Statuses: make([]Status, len(resolvers))}
	pool.Run(len(resolvers), maxParallel, func(i int) {
		a := resolvers[i].Server.Ask(q)
		st := judge(q, exp, a)
		st.Resolver, st.Name = resolvers[i].Server.String(), resolvers[i].Name
		r.Statuses[i] = st
	})
	r.count()
	return r
}

// Reply is an answer that something else already got from a resolver.
type Reply struct {
	Resolver, Name string
	Answer         answer.Answer
}

// Judge is Check for answers that were already obtained.
func Judge(q answer.Question, exp Expected, replies []Reply) Round {
	r := Round{Time: time.Now().UTC(), Expected: exp, Statuses: make([]Status, len(replies))}
	for i, reply := range replies {
		st := judge(q, exp, reply.Answer)
		st.Resolver, st.Name = reply.Resolver, reply.Name
		r.Statuses[i] = st
	}
	r.count()
	return r
}

func (r *Round) count() {
	for _, st := range r.Statuses {
		switch st.State {
		case Current:
			r.Counts.Current++
		case Outdated:
			r.Counts.Outdated++
		case Failing:
			r.Counts.Failing++
		default:
			r.Counts.Unavailable++
		}
	}
	r.Complete = r.Counts.Current > 0 && r.Counts.Outdated == 0 && r.Counts.Failing == 0 && len(r.Expected.Sets) < 2
}

func judge(q answer.Question, exp Expected, a answer.Answer) Status {
	st := Status{Rcode: a.Rcode, LatencyMS: a.LatencyMS, Error: a.Error}
	// Other records, such as those after a CNAME, expire on their own and say
	// nothing about when what is judged changes.
	for _, r := range a.Records {
		if (r.Type == q.Type || r.Type == "CNAME") && (exp.Values != nil || r.Name == q.Name) {
			st.TTL = max(st.TTL, r.TTL)
		}
	}
	switch a.Rcode {
	case "NOERROR", "NXDOMAIN":
	case "", "REFUSED", "NOTAUTH":
		st.State = Unavailable
		if st.Error == "" {
			st.Error = "the resolver answered " + a.Rcode
		}
		return st
	default:
		st.State, st.Error = Failing, "the resolver answered "+a.Rcode
		return st
	}
	st.State = Outdated
	if exp.Values != nil {
		st.Answer = a.Values(q.Type)
		if _, missing := answer.Missing(q.Type, st.Answer, exp.Values); !missing && len(exp.Values) > 0 {
			st.State = Current
		}
		return st
	}
	got := published(q, a)
	st.Answer, st.Rcode = got.Records, got.Rcode
	for _, s := range exp.Sets {
		if s.key() == got.key() {
			st.State = Current
		}
	}
	return st
}
