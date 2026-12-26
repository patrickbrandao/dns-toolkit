// Package trace follows a name from the root to the servers that answer for
// it, asking every server of every zone on the way.
package trace

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
)

// Outcomes of asking one server.
const (
	Referral = "referral" // sent us to the servers of a zone below
	Answer   = "answer"
	NoData   = "nodata"
	NoName   = "nxdomain"
	Lame     = "lame"      // does not serve the zone it should
	Failed   = "failed"    // no valid response
	NotAsked = "not-asked" // the time for the whole run was over
)

// Config describes a trace.
type Config struct {
	Name     string
	Type     uint16
	Roots    []iterate.Server
	Exchange iterate.Exchanger
	IPv6     bool
	First    bool // ask only the first server that gives a usable response
	DO       bool
	Parallel int
	Limit    *iterate.Limit // of the whole run; nil for none
}

// Response is what one server said.
type Response struct {
	Server    string   `json:"server"`
	Address   string   `json:"address,omitempty"`
	Outcome   string   `json:"outcome"`
	Zone      string   `json:"zone,omitempty"` // of a referral
	NS        []string `json:"ns,omitempty"`
	Records   []string `json:"records,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	LatencyMS float64  `json:"latency_ms,omitempty"`
	NoEDNS    bool     `json:"no_edns,omitempty"` // it refused EDNS and was asked without it

	glue map[string][]netip.Addr
	key  string // what must be equal between the servers of a zone
}

// Step is one zone on the way.
type Step struct {
	Zone      string     `json:"zone"`
	Responses []Response `json:"responses"`
}

// Result is a finished trace.
type Result struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Steps    []Step   `json:"steps"`
	Outcome  string   `json:"outcome"` // answer, nodata, nxdomain or failed
	Zone     string   `json:"zone"`    // where it ended
	Records  []string `json:"records,omitempty"`
	Problems []string `json:"problems,omitempty"`
	TimedOut bool     `json:"timed_out,omitempty"` // some server was not asked, for lack of time
}

const maxSteps = 32

// Run traces cfg.Name.
func Run(cfg Config) *Result {
	res := &Result{Name: dnsmsg.LowerName(cfg.Name), Type: dnsmsg.TypeName(cfg.Type), Outcome: Failed, Zone: ".", Steps: []Step{}}
	cfg.Exchange = cfg.Limit.Exchanger(cfg.Exchange)
	walker := &iterate.Walker{Roots: cfg.Roots, Exchange: cfg.Exchange, IPv6: cfg.IPv6}
	problem := func(format string, a ...any) { res.Problems = append(res.Problems, fmt.Sprintf(format, a...)) }
	zone, servers := ".", cfg.Roots
	var missing []Response
	for len(res.Steps) < maxSteps {
		if cfg.Limit.Over() {
			problem("%s: not asked: %v", zone, iterate.ErrDeadline)
			res.TimedOut = true
			return res
		}
		step := Step{Zone: zone, Responses: append(ask(cfg, zone, servers), missing...)}
		res.Steps, res.Zone = append(res.Steps, step), zone
		votes := map[string]int{}
		unasked := 0
		for _, r := range step.Responses {
			switch r.Outcome {
			case NotAsked:
				unasked++
			case Failed, Lame:
				problem("%s: %s: %s", zone, name(r), r.Detail)
			default:
				votes[r.key]++
			}
		}
		if unasked > 0 {
			problem("%s: %d server(s) not asked: %v", zone, unasked, iterate.ErrDeadline)
			res.TimedOut = true
		}
		if len(votes) == 0 {
			problem("no server of zone %s gave a usable response", zone)
			return res
		}
		best := winner(votes)
		if len(votes) > 1 {
			for _, r := range step.Responses {
				if r.key != "" && r.key != best {
					problem("%s: %s disagrees with the others: %s", zone, name(r), summary(r))
				}
			}
		}
		ref := iterate.Referral{Glue: map[string][]netip.Addr{}}
		next := ""
		for _, r := range step.Responses {
			if r.key != best {
				continue
			}
			if r.Outcome != Referral {
				res.Outcome, res.Records = r.Outcome, r.Records
				return res
			}
			next, ref.NS = r.Zone, r.NS
			for h, addrs := range r.glue {
				if len(ref.Glue[h]) == 0 {
					ref.Glue[h] = addrs
				}
			}
		}
		zone = next
		servers, missing = nil, nil
		for _, h := range ref.NS {
			// As in iterate.Servers, glue that cannot be used is as good as none.
			usable := func(addrs []netip.Addr) (found bool) {
				for _, a := range addrs {
					if a.Is4() || cfg.IPv6 {
						servers = append(servers, iterate.Server{Name: h, Addr: a})
						found = true
					}
				}
				return found
			}
			if usable(ref.Glue[h]) {
				continue
			}
			host, err := walker.Addresses(h)
			if usable(host.Addrs) {
				continue
			}
			if cfg.Limit.Over() {
				missing = append(missing, Response{Server: h, Outcome: NotAsked, Detail: iterate.ErrDeadline.Error()})
				continue
			}
			switch {
			case len(host.Addrs)+len(ref.Glue[h]) > 0:
				err = errors.New("it only has IPv6 addresses, which are not used here")
			case err == nil:
				err = errors.New("the name has no address")
			}
			missing = append(missing, Response{Server: h, Outcome: Failed, Detail: err.Error()})
		}
	}
	problem("stopped after %d zones", maxSteps)
	return res
}

func name(r Response) string { return strings.TrimSuffix(r.Server+" ("+r.Address+")", " ()") }

func summary(r Response) string {
	switch r.Outcome {
	case Referral:
		return "referral to " + r.Zone + ": " + strings.Join(r.NS, ", ")
	case Answer:
		return strings.Join(r.Records, "; ")
	}
	return r.Outcome
}

// winner is the response most servers gave; ties go to the first in order.
func winner(votes map[string]int) string {
	keys := make([]string, 0, len(votes))
	for k := range votes {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if votes[keys[i]] != votes[keys[j]] {
			return votes[keys[i]] > votes[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys[0]
}

func ask(cfg Config, zone string, servers []iterate.Server) []Response {
	one := func(s iterate.Server) Response {
		spec := client.QuerySpec{Name: cfg.Name, Type: cfg.Type, EDNS: true, DO: cfg.DO}
		m, lat, noEDNS, err := client.AskOrdinary(spec, func(q client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			return cfg.Exchange(s.Addr, "udp", q)
		})
		r := classify(m, err, zone, cfg)
		r.Server, r.Address, r.LatencyMS, r.NoEDNS = s.Name, s.Addr.String(), report.Millis(lat), noEDNS
		return r
	}
	if cfg.First {
		var out []Response
		for _, s := range servers {
			r := one(s)
			out = append(out, r)
			if r.Outcome != Failed && r.Outcome != Lame {
				break
			}
		}
		return out
	}
	parallel := cfg.Parallel
	if parallel < 1 {
		parallel = 16
	}
	out := make([]Response, len(servers))
	pool.Run(len(servers), parallel, func(i int) { out[i] = one(servers[i]) })
	return out
}

func classify(m *dnsmsg.Message, err error, zone string, cfg Config) Response {
	if errors.Is(err, iterate.ErrDeadline) {
		return Response{Outcome: NotAsked, Detail: err.Error()}
	}
	if err != nil {
		return Response{Outcome: Failed, Detail: client.DescribeErr(err)}
	}
	if issues := m.ResponseIssues(cfg.Name, cfg.Type); len(issues) > 0 {
		return Response{Outcome: Failed, Detail: "invalid response: " + strings.Join(issues, "; ")}
	}
	if rc := m.Rcode(); rc != dnsmsg.RcodeNoError && rc != dnsmsg.RcodeNXDomain {
		return Response{Outcome: Lame, Detail: "answered " + m.ExtendedRcodeName()}
	}
	if m.AA() {
		r := Response{Outcome: NoData}
		if m.Rcode() == dnsmsg.RcodeNXDomain {
			r.Outcome = NoName
		}
		var keys []string
		alias := false
		for _, rr := range m.Answers {
			r.Records = append(r.Records, query.Line(m, rr))
			alias = alias || rr.Type == dnsmsg.TypeCNAME && dnsmsg.EqualName(rr.Name, cfg.Name)
			if rr.Type != dnsmsg.TypeRRSIG { // each server may sign on its own
				keys = append(keys, fmt.Sprintf("%s %d %x", dnsmsg.LowerName(rr.Name), rr.Type, canonical(m, rr)))
			}
		}
		// With an alias, NXDOMAIN is about its target (RFC 6604): the name exists.
		if alias || len(r.Records) > 0 && r.Outcome == NoData {
			r.Outcome = Answer
		}
		sort.Strings(keys)
		r.key = r.Outcome + strings.Join(keys, "\n")
		return r
	}
	if len(m.Answers) > 0 {
		return Response{Outcome: Lame, Detail: "answered without authority (AA=0), as a resolver does"}
	}
	for _, rr := range m.Authorities {
		child := dnsmsg.LowerName(rr.Name)
		if rr.Type != dnsmsg.TypeNS || !dnsmsg.SubdomainOf(cfg.Name, child) {
			continue
		}
		if child == zone || !dnsmsg.SubdomainOf(child, zone) {
			return Response{Outcome: Lame, Detail: "sent us back to the servers of " + child}
		}
		ns := iterate.Hosts(m, m.Authorities, child)
		if len(ns) > iterate.MaxNS {
			return Response{Outcome: Failed, Detail: fmt.Sprintf("%d nameservers listed; more than %d are not followed", len(ns), iterate.MaxNS)}
		}
		return Response{Outcome: Referral, Zone: child, NS: ns, glue: iterate.Glue(m, zone, ns), key: Referral + child + strings.Join(ns, " ")}
	}
	return Response{Outcome: Lame, Detail: "neither authority nor a referral"}
}

// canonical is the RDATA in the form that is equal when the data is.
func canonical(m *dnsmsg.Message, rr dnsmsg.RR) []byte {
	if data, err := m.Expand(rr); err == nil {
		if data, err = dnsmsg.CanonicalRDATA(rr.Type, data); err == nil {
			return data
		}
	}
	return rr.Data
}
