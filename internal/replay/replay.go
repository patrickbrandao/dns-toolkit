// Package replay takes the queries out of a capture and sends them again, so that
// the answers can be compared with the captured ones or with another server's.
//
// Only plain queries are sent: opcode QUERY, class IN, one question, no zone
// transfer and no signature. The addresses in the capture are never used to send
// anything; at most, they choose which queries to take.
package replay

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/bench"
	"dnstoolkit/internal/capture"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/compare"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/report"
)

// Hard limits, lower than those of the load tests: this compares, and does not
// measure.
const (
	MaxQueries  = 100000
	MaxQPS      = 1000
	MaxDuration = bench.MaxDuration
	MaxParallel = 256
)

// Limits bounds what is sent to each server.
type Limits struct {
	Queries  int           // different queries
	QPS      int           // queries per second, not counting a repeated or truncated one
	Duration time.Duration // time sending
	Parallel int           // queries waiting for an answer
}

// Validate checks the limits.
func (l Limits) Validate() error {
	switch {
	case l.Queries < 1 || l.Queries > MaxQueries:
		return fmt.Errorf("the queries must be between 1 and %d", MaxQueries)
	case l.QPS < 1 || l.QPS > MaxQPS:
		return fmt.Errorf("the rate must be between 1 and %d queries per second", MaxQPS)
	case l.Duration <= 0 || l.Duration > MaxDuration:
		return fmt.Errorf("the duration must be positive and at most %s", MaxDuration)
	case l.Parallel < 1 || l.Parallel > MaxParallel:
		return fmt.Errorf("the parallel queries must be between 1 and %d", MaxParallel)
	}
	return nil
}

// Query is a query of the capture, taken once however often it appears.
type Query struct {
	answer.Question
	Form  string // the flags and EDNS it had, as in "RD DO"
	Count int    // times in the capture

	Recorded *answer.Answer // the last complete answer in the capture, or nil
	Varied   bool           // the capture has other answers to it too

	spec client.QuerySpec
}

// Counters tells what became of the messages in the capture.
type Counters struct {
	Queries   int `json:"queries"`   // that may be sent
	Responses int `json:"responses"` // paired with one of these queries

	NotQueries int `json:"other_opcodes,omitempty"` // UPDATE, NOTIFY and the like
	Transfers  int `json:"transfers,omitempty"`     // AXFR, IXFR and types that are not data
	Signed     int `json:"signed,omitempty"`        // with TSIG or SIG(0): the signature would not hold
	Unusual    int `json:"unusual,omitempty"`       // another class or EDNS version, or not exactly one question
	Unreadable int `json:"unreadable,omitempty"`
	Truncated  int `json:"truncated_responses,omitempty"` // incomplete, so not compared
	Unpaired   int `json:"unpaired_responses,omitempty"`  // without the query, or to one that is not sent
	NoOptions  int `json:"options_left_out,omitempty"`    // queries with EDNS options, sent without them
	TooMany    int `json:"over_the_limit,omitempty"`      // different queries beyond MaxQueries
}

// Reader collects the queries of a capture. See is the function for capture.Read.
type Reader struct {
	Counters
	Server  netip.Prefix // if valid, only the traffic of these servers
	queries []*Query
	byForm  map[string]*Query
	waiting map[flow]*Query
}

type flow struct {
	client, server netip.AddrPort
	proto          string
	id             uint16
	name           string
	typ            uint16
}

// maxWaiting bounds the queries without an answer yet.
const maxWaiting = 200000

// See takes one message of the capture.
func (r *Reader) See(e capture.Event) {
	if r.byForm == nil {
		r.byForm, r.waiting = map[string]*Query{}, map[flow]*Query{}
	}
	server := e.Dst
	if e.Msg != nil && e.Msg.QR() {
		server = e.Src
	}
	if r.Server.IsValid() && !r.Server.Contains(server.Addr().Unmap()) {
		return
	}
	switch {
	case e.Msg == nil:
		r.Unreadable++
	case e.Msg.QR():
		r.response(e)
	default:
		r.query(e)
	}
}

func (r *Reader) query(e capture.Event) {
	m := e.Msg
	if m.Opcode() != dnsmsg.OpcodeQuery {
		r.NotQueries++
		return
	}
	if len(m.Questions) != 1 || m.Questions[0].Class != dnsmsg.ClassIN {
		r.Unusual++
		return
	}
	q := m.Questions[0]
	if !isData(q.Type) {
		r.Transfers++
		return
	}
	for _, rr := range m.Additionals {
		if rr.Type == dnsmsg.TypeTSIG || rr.Type == typeSIG {
			r.Signed++
			return
		}
	}
	name := dnsmsg.LowerName(dnsmsg.Fqdn(q.Name))
	spec := client.QuerySpec{Name: name, Type: q.Type, RD: m.RD(), CD: m.CD(), AD: m.AD()}
	if opt, ok := m.OPT(); ok {
		info, err := dnsmsg.ParseOPT(opt)
		if err != nil || info.Version != 0 { // a test of the server, not a question
			r.Unusual++
			return
		}
		spec.EDNS, spec.DO, spec.UDPSize = true, info.DO, info.UDPSize
		if len(info.Options) > 0 {
			r.NoOptions++ // cookies and client subnets belong to who sent them
		}
	}
	r.Queries++
	form := describe(spec)
	key := name + " " + dnsmsg.TypeName(q.Type) + " " + form
	known := r.byForm[key]
	if known == nil {
		if len(r.queries) >= MaxQueries {
			r.TooMany++
			return
		}
		known = &Query{Question: answer.Question{Name: name, Type: dnsmsg.TypeName(q.Type)}, Form: form, spec: spec}
		r.byForm[key] = known
		r.queries = append(r.queries, known)
	}
	known.Count++
	at := flow{e.Src, e.Dst, e.Proto, m.ID, name, q.Type}
	if _, again := r.waiting[at]; again || len(r.waiting) < maxWaiting {
		r.waiting[at] = known
	}
}

// typeSIG is SIG, which signs a whole message as SIG(0) (RFC 2931).
const typeSIG = 24

// isData leaves out OPT, and the types from 128 to 254, which ask the server to do
// something (RFC 6895 section 3.1). ANY, 255, is a common query.
func isData(typ uint16) bool {
	return typ != 0 && typ != dnsmsg.TypeOPT && (typ < 128 || typ >= 255)
}

func describe(s client.QuerySpec) string {
	var out []string
	for _, f := range []struct {
		name string
		set  bool
	}{{"RD", s.RD}, {"AD", s.AD}, {"CD", s.CD}, {"DO", s.DO}} {
		if f.set {
			out = append(out, f.name)
		}
	}
	if s.EDNS {
		return strings.TrimSpace(fmt.Sprintf("%s EDNS=%d", strings.Join(out, " "), s.UDPSize))
	}
	return strings.TrimSpace(strings.Join(out, " ") + " no EDNS")
}

func (r *Reader) response(e capture.Event) {
	m := e.Msg
	q, _ := m.FirstQuestion()
	at := flow{e.Dst, e.Src, e.Proto, m.ID, dnsmsg.LowerName(dnsmsg.Fqdn(q.Name)), q.Type}
	asked := r.waiting[at]
	if asked == nil {
		r.Unpaired++
		return
	}
	delete(r.waiting, at)
	if m.TC() {
		r.Truncated++
		return
	}
	r.Responses++
	a := reduce(m)
	if asked.Recorded != nil && len(compare.Diff(*asked.Recorded, a, compare.Options{Flags: true})) > 0 {
		asked.Varied = true
	}
	asked.Recorded = &a
}

// reduce is answer.FromMessage and, in a referral, which has no answers, the
// servers that it points to.
func reduce(m *dnsmsg.Message) answer.Answer {
	a := answer.FromMessage(m)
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
	a.Records = answer.FromMessage(&referral).Records
	return a
}

// Plan returns the queries to send, at most limit, in the order of the capture, and
// how many were left out by the limit. Without a second server only the ones with
// an answer in the capture can be compared, and unanswered counts the others.
func (r *Reader) Plan(limit int, recorded bool) (queries []*Query, over, unanswered int) {
	for _, q := range r.queries {
		if recorded && q.Recorded == nil {
			unanswered++
			continue
		}
		if len(queries) == limit {
			over++
			continue
		}
		queries = append(queries, q)
	}
	return queries, over, unanswered
}

// Run sends every query to every server, and returns the answers by server and
// query. It stops at the end of the duration or of ctx: sent is how many queries, from
// the first on, were asked.
func Run(ctx context.Context, servers []answer.Server, queries []*Query, l Limits) (answers [][]answer.Answer, sent int, err error) {
	if err := l.Validate(); err != nil {
		return nil, 0, err
	}
	if len(servers) == 0 || len(queries) == 0 {
		return nil, 0, errors.New("nothing to send")
	}
	answers = make([][]answer.Answer, len(servers))
	for i := range answers {
		answers[i] = make([]answer.Answer, len(queries))
	}
	ctx, cancel := context.WithTimeout(ctx, l.Duration)
	defer cancel()
	tick := time.NewTicker(time.Second / time.Duration(l.QPS))
	defer tick.Stop()
	slots := make(chan struct{}, l.Parallel)
	var wait sync.WaitGroup
	for ; sent < len(queries); sent++ {
		if sent > 0 { // a late tick is not made up for, so the rate is never above
			select {
			case <-tick.C:
			case <-ctx.Done():
			}
		}
		if ctx.Err() == nil {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			break
		}
		wait.Add(1)
		go func(i int) {
			defer wait.Done()
			defer func() { <-slots }()
			pool.Run(len(servers), len(servers), func(s int) { answers[s][i] = ask(servers[s], queries[i].spec) })
		}(sent)
	}
	// Not by filling the slots: the end may come right after one was taken, unused.
	wait.Wait()
	return answers, sent, nil
}

func ask(s answer.Server, spec client.QuerySpec) answer.Answer {
	m, lat, err := s.Send(spec)
	if err != nil {
		return answer.Answer{Error: err.Error()}
	}
	a := reduce(m)
	a.LatencyMS = report.Millis(lat)
	return a
}
