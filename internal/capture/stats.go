package capture

import (
	_ "embed"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
)

//go:embed tlds.txt
var tldText string

var tlds = func() map[string]bool {
	out := map[string]bool{}
	for _, l := range strings.Fields(strings.ToLower(tldText[strings.Index(tldText, "\n")+1:])) {
		out[l] = true
	}
	return out
}()

// KnownTLD reports whether the last label of name is in IANA's list, which is
// part of the program and ages with it.
func KnownTLD(name string) bool {
	l := dnsmsg.Labels(dnsmsg.LowerName(name))
	return len(l) == 0 || tlds[l[len(l)-1]]
}

// Filters are the questions that usually show a problem.
var Filters = map[string]struct {
	Text  string
	Match func(q dnsmsg.Question, rcode int, response bool) bool
}{
	"unknown-tlds": {"names whose last label is not a top-level domain", func(q dnsmsg.Question, _ int, _ bool) bool { return !KnownTLD(q.Name) }},
	"a-for-a": {"A queries for something that already is an address", func(q dnsmsg.Question, _ int, _ bool) bool {
		_, err := netip.ParseAddr(dnsmsg.Fqdn(q.Name))
		return q.Type == dnsmsg.TypeA && err == nil
	}},
	"rfc1918-ptr": {"reverse lookups of private addresses", func(q dnsmsg.Question, _ int, _ bool) bool {
		l := dnsmsg.Labels(dnsmsg.LowerName(q.Name))
		n := len(l)
		if q.Type != dnsmsg.TypePTR || n < 4 || l[n-1] != "arpa" || l[n-2] != "in-addr" {
			return false
		}
		b, err := netip.ParseAddr(l[n-3] + "." + l[n-4] + ".0.1")
		return err == nil && b.IsPrivate()
	}},
	"qtype-any": {"ANY queries", func(q dnsmsg.Question, _ int, _ bool) bool { return q.Type == dnsmsg.TypeANY }},
	"refused":   {"answers with REFUSED", func(_ dnsmsg.Question, rc int, resp bool) bool { return resp && rc == dnsmsg.RcodeRefused }},
	"servfail":  {"answers with SERVFAIL", func(_ dnsmsg.Question, rc int, resp bool) bool { return resp && rc == dnsmsg.RcodeServFail }},
	"nxdomain":  {"answers with NXDOMAIN", func(_ dnsmsg.Question, rc int, resp bool) bool { return resp && rc == dnsmsg.RcodeNXDomain }},
}

// OnlyResponses reports whether the filter chooses by the answer, so that no
// query passes.
func OnlyResponses(filter string) bool {
	return filter == "refused" || filter == "servfail" || filter == "nxdomain"
}

// Select chooses the messages to count.
type Select struct {
	Filter string       // a name of Filters
	Name   string       // this name and those below it
	Type   uint16       // 0 for any
	Host   netip.Prefix // either end; the zero value is any
}

// Match reports whether the message is chosen. Messages without a question,
// or that cannot be read, only pass when nothing about names is asked.
func (s Select) Match(e Event) bool {
	if s.Host.IsValid() && !s.Host.Contains(e.Src.Addr().Unmap()) && !s.Host.Contains(e.Dst.Addr().Unmap()) {
		return false
	}
	if s.Filter == "" && s.Name == "" && s.Type == 0 {
		return true
	}
	if e.Msg == nil {
		return false
	}
	q, ok := e.Msg.FirstQuestion()
	if !ok || s.Name != "" && !dnsmsg.SubdomainOf(q.Name, s.Name) || s.Type != 0 && s.Type != q.Type {
		return false
	}
	return s.Filter == "" || Filters[s.Filter].Match(q, e.Msg.ExtRcode(), e.Msg.QR())
}

// Count is one line of a table.
type Count struct {
	Key     string  `json:"key"`
	Count   int     `json:"count"`
	Percent float64 `json:"percent"`
}

// maxKeys bounds each table, since the traffic decides how many keys it has.
const maxKeys = 200000

type table struct {
	counts map[string]int
	total  int
	others int // did not fit
}

func (t *table) add(k string) {
	if t.counts == nil {
		t.counts = map[string]int{}
	}
	t.total++
	if _, ok := t.counts[k]; !ok && len(t.counts) >= maxKeys {
		t.others++
		return
	}
	t.counts[k]++
}

func (t *table) top(n int) []Count {
	out := []Count{}
	for k, c := range t.counts {
		out = append(out, Count{k, c, 100 * float64(c) / float64(t.total)})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Count > out[j].Count || out[i].Count == out[j].Count && out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		rest := 0
		for _, c := range out[n:] {
			rest += c.Count
		}
		out = append(out[:n], Count{fmt.Sprintf("(%d others)", len(out)-n), rest, 100 * float64(rest) / float64(t.total)})
	}
	if t.others > 0 {
		out = append(out, Count{"(not kept apart)", t.others, 100 * float64(t.others) / float64(t.total)})
	}
	return out
}

type pending struct {
	client, server netip.AddrPort
	proto          string
	id             uint16
	name           string
	typ            uint16
	doubt          bool // the ports say that the server is the other end
}

// exchange is what a response always repeats from its query: the question may be
// missing in errors and after the first message of a zone transfer.
type exchange struct {
	client, server netip.AddrPort
	proto          string
	id             uint16
	doubt          bool
}

func (k pending) exchange() exchange {
	return exchange{k.client, k.server, k.proto, k.id, k.doubt}
}

// transfer is a zone transfer that was answered and may bring more messages.
type transfer struct {
	key pending
	at  time.Time // the last message
}

// Stats counts messages.
type Stats struct {
	Levels  int           // labels of the names in the table of names
	Timeout time.Duration // a query without answer for this long is lost
	Mask    bool          // hide the last part of client addresses
	// ByResponse counts names, clients and servers from the responses, for when
	// only they are chosen.
	ByResponse bool
	// Ports are those of DNS servers. With them, Mask notices a wrong QR bit.
	Ports []uint16

	first, last                                time.Time
	queries, responses, malformed, truncated   int
	unmatched, repeated, unanswered, undecided int
	edns, do                                   int
	tables                                     map[string]*table
	waiting                                    map[pending]time.Time
	asked                                      map[exchange]pending  // the last of those waiting
	transfers                                  map[exchange]transfer // over streams only
	swept                                      time.Time             // the last pass over waiting
	latency                                    report.Report
	byServer                                   map[string]*server
}

type server struct {
	queries, answers, lost int
	total, max             time.Duration
}

// Tables lists what is counted, in the order of the report.
var Tables = []struct{ ID, Title string }{
	{"types", "Query types"}, {"rcodes", "Response codes"}, {"opcodes", "Opcodes"}, {"transports", "Transports"},
	{"clients", "Clients"}, {"servers", "Servers"}, {"names", "Names"}, {"client_names", "Clients and names"}, {"flows", "Who asks whom"}, {"sizes", "Response sizes"},
	{"suspects", "Suspicious queries"},
}

func (s *Stats) table(id string) *table {
	if s.tables == nil {
		s.tables = map[string]*table{}
	}
	if s.tables[id] == nil {
		s.tables[id] = &table{}
	}
	return s.tables[id]
}

// host is the text of an address. Only those of clients are masked.
func (s *Stats) host(a netip.Addr, client bool) string {
	a = a.Unmap()
	if !a.IsValid() {
		return "unknown"
	}
	if s.Mask && client {
		bits := 24
		if a.Is6() {
			bits = 48
		}
		p, _ := a.Prefix(bits)
		return p.String()
	}
	return a.String()
}

// doubtful reports whether the ports contradict the QR bit about which end is
// the client, so that neither may be shown in full.
func (s *Stats) doubtful(e Event) bool {
	client, srv := e.Src, e.Dst
	if e.Msg.QR() {
		client, srv = srv, client
	}
	return slices.Contains(s.Ports, client.Port()) && !slices.Contains(s.Ports, srv.Port())
}

// Level cuts a name to its last n labels.
func Level(name string, n int) string {
	l := dnsmsg.Labels(dnsmsg.LowerName(name))
	if n > 0 && len(l) > n {
		l = l[len(l)-n:]
	}
	if len(l) == 0 {
		return "."
	}
	return strings.Join(l, ".")
}

// Add counts one message.
func (s *Stats) Add(e Event) {
	if s.waiting == nil {
		s.waiting, s.byServer = map[pending]time.Time{}, map[string]*server{}
		s.asked, s.transfers = map[exchange]pending{}, map[exchange]transfer{}
	}
	if !e.Time.IsZero() {
		if s.first.IsZero() || e.Time.Before(s.first) {
			s.first = e.Time
		}
		if e.Time.After(s.last) {
			s.last = e.Time
		}
	}
	if e.Msg == nil {
		s.malformed++
		return
	}
	m := e.Msg
	q, hasQuestion := m.FirstQuestion()
	client, srv := e.Src, e.Dst
	if m.QR() {
		client, srv = srv, client
	}
	doubt := s.doubtful(e)
	key := pending{client, srv, e.Proto, m.ID, dnsmsg.LowerName(q.Name), q.Type, doubt}
	if m.QR() && !hasQuestion {
		if k, ok := s.asked[key.exchange()]; ok {
			key = k
		}
	}
	at := s.host(srv.Addr(), doubt)
	if srv.IsValid() && s.byServer[at] == nil && len(s.byServer) < maxKeys {
		s.byServer[at] = &server{}
	}
	peer := s.byServer[at]
	if peer == nil {
		peer = &server{}
	}
	asked, ok := s.waiting[key]
	if ok && !asked.IsZero() && e.Time.Sub(asked) >= s.Timeout {
		s.lose(key) // too late for an answer, and a query now is another one
		ok = false
	}
	if m.QR() {
		s.responses++
		rcode := m.ExtendedRcodeName()
		s.table("rcodes").add(rcode)
		s.table("sizes").add(sizeClass(e.Size))
		if m.TC() {
			s.truncated++
		}
		if s.ByResponse {
			s.about(e, srv, client, doubt)
			return
		}
		if !ok {
			if !s.continues(key, hasQuestion, e.Time) {
				s.unmatched++
			}
			return
		}
		s.forget(key)
		if (key.typ == dnsmsg.TypeAXFR || key.typ == dnsmsg.TypeIXFR) && !strings.HasSuffix(e.Proto, "udp") && len(s.transfers) < maxKeys {
			s.transfers[key.exchange()] = transfer{key, e.Time}
		}
		peer.answers++
		if d := e.Time.Sub(asked); d >= 0 && !e.Time.IsZero() && !asked.IsZero() {
			s.latency.AddLatency(e.Proto, d)
			peer.total += d
			if d > peer.max {
				peer.max = d
			}
		}
		return
	}
	s.queries++
	peer.queries++
	if opt, ok := m.OPT(); ok {
		s.edns++
		if info, err := dnsmsg.ParseOPT(opt); err == nil && info.DO {
			s.do++
		}
	}
	s.about(e, srv, client, doubt)
	if ok {
		s.repeated++
		return // measured from the first
	}
	if max(len(s.waiting), len(s.transfers)) >= maxKeys && e.Time.Sub(s.swept).Abs() >= s.Timeout/10 {
		s.swept = e.Time // a pass for each query would be too slow
		s.expire(e.Time)
	}
	if len(s.waiting) < maxKeys {
		s.waiting[key] = e.Time
		s.asked[key.exchange()] = key
		delete(s.transfers, key.exchange()) // the ID is in use again
	}
}

// continues reports whether a response is one more message of a zone transfer
// (RFC 5936 §2.2), in which only the first must have the question.
func (s *Stats) continues(key pending, hasQuestion bool, now time.Time) bool {
	t, ok := s.transfers[key.exchange()]
	if !ok || hasQuestion && t.key != key {
		return false
	}
	if now.Sub(t.at) >= s.Timeout {
		delete(s.transfers, key.exchange())
		return false
	}
	t.at = now
	s.transfers[key.exchange()] = t
	return true
}

// forget takes a query off the list of those waiting.
func (s *Stats) forget(k pending) {
	delete(s.waiting, k)
	if s.asked[k.exchange()] == k {
		delete(s.asked, k.exchange())
	}
}

// about counts who asked what and to whom.
func (s *Stats) about(e Event, srv, client netip.AddrPort, doubt bool) {
	s.table("opcodes").add(query.OpcodeName(e.Msg.Opcode()))
	s.table("transports").add(transport(e))
	who, at := s.host(client.Addr(), true), s.host(srv.Addr(), doubt)
	s.table("clients").add(who)
	s.table("servers").add(at)
	s.table("flows").add(who + " → " + at)
	q, ok := e.Msg.FirstQuestion()
	if !ok {
		return
	}
	name := Level(q.Name, s.Levels)
	s.table("types").add(dnsmsg.TypeName(q.Type))
	s.table("names").add(name)
	s.table("client_names").add(who + " " + name)
	for _, f := range []string{"unknown-tlds", "a-for-a", "rfc1918-ptr", "qtype-any"} {
		if Filters[f].Match(q, 0, false) {
			s.table("suspects").add(f + ": " + Filters[f].Text)
		}
	}
}

func transport(e Event) string {
	family := "IPv4"
	if a := e.Src.Addr(); a.Is6() && !a.Is4In6() {
		family = "IPv6"
	}
	return e.Proto + " " + family
}

func sizeClass(n int) string {
	for _, max := range []int{128, 256, 512, 1232, 4096} {
		if n <= max {
			return fmt.Sprintf("up to %d bytes", max)
		}
	}
	return "over 4096 bytes"
}

// lose counts a query as without an answer.
func (s *Stats) lose(k pending) {
	s.unanswered++
	if p := s.byServer[s.host(k.server.Addr(), k.doubt)]; p != nil {
		p.lost++
	}
	s.forget(k)
}

// expire gives up on the queries that were asked too long before now.
func (s *Stats) expire(now time.Time) {
	for k, at := range s.waiting {
		if now.Sub(at) >= s.Timeout {
			s.lose(k)
		}
	}
	for x, t := range s.transfers {
		if now.Sub(t.at) >= s.Timeout {
			delete(s.transfers, x)
		}
	}
}

// ServerView is how one server did.
type ServerView struct {
	Server  string  `json:"server"`
	Queries int     `json:"queries"`
	Answers int     `json:"answers"`
	Lost    int     `json:"unanswered"`
	AvgMS   float64 `json:"avg_ms"`
	MaxMS   float64 `json:"max_ms"`
}

// View is the summary.
type View struct {
	First      string                `json:"first,omitempty"`
	Last       string                `json:"last,omitempty"`
	Seconds    float64               `json:"seconds"`
	Queries    int                   `json:"queries"`
	Responses  int                   `json:"responses"`
	QPS        float64               `json:"queries_per_second"`
	Malformed  int                   `json:"malformed"`
	Truncated  int                   `json:"truncated"`
	EDNS       int                   `json:"queries_with_edns"`
	DO         int                   `json:"queries_with_do"`
	Repeated   int                   `json:"repeated_queries"`
	Unanswered int                   `json:"unanswered"`
	Undecided  int                   `json:"unanswered_at_the_end"` // asked too close to the end to tell
	Unmatched  int                   `json:"responses_without_query"`
	Latency    []report.LatencyStats `json:"latency"`
	Slowest    []ServerView          `json:"server_performance"`
	Tables     map[string][]Count    `json:"tables"`
}

// View closes the count. top bounds each table; 0 is everything.
func (s *Stats) View(top int) View {
	s.expire(s.last)
	s.undecided = len(s.waiting)
	v := View{Queries: s.queries, Responses: s.responses, Malformed: s.malformed, Truncated: s.truncated, EDNS: s.edns, DO: s.do,
		Repeated: s.repeated, Unanswered: s.unanswered, Undecided: s.undecided, Unmatched: s.unmatched, Tables: map[string][]Count{}}
	if !s.first.IsZero() {
		v.First, v.Last = s.first.UTC().Format(time.RFC3339Nano), s.last.UTC().Format(time.RFC3339Nano)
		if d := s.last.Sub(s.first); d > 0 {
			v.Seconds = d.Seconds()
			v.QPS = float64(s.queries) / d.Seconds()
		}
	}
	v.Latency = s.latency.Stats()
	for i := range v.Latency {
		v.Latency[i].Samples = nil
	}
	for name, p := range s.byServer {
		if p.queries == 0 {
			continue
		}
		sv := ServerView{Server: name, Queries: p.queries, Answers: p.answers, Lost: p.lost, MaxMS: report.Millis(p.max)}
		if p.answers > 0 {
			sv.AvgMS = report.Millis(p.total / time.Duration(p.answers))
		}
		v.Slowest = append(v.Slowest, sv)
	}
	sort.Slice(v.Slowest, func(i, j int) bool {
		a, b := v.Slowest[i], v.Slowest[j]
		return a.Queries > b.Queries || a.Queries == b.Queries && a.Server < b.Server
	})
	if top > 0 && len(v.Slowest) > top {
		v.Slowest = v.Slowest[:top]
	}
	for _, t := range Tables {
		v.Tables[t.ID] = s.table(t.ID).top(top)
	}
	return v
}

// Line describes one message.
type Line struct {
	Time    string   `json:"time,omitempty"`
	Src     string   `json:"src"`
	Dst     string   `json:"dst"`
	Proto   string   `json:"transport"`
	Size    int      `json:"size"`
	Kind    string   `json:"kind"` // query, response or malformed
	ID      uint16   `json:"id"`
	Opcode  string   `json:"opcode,omitempty"`
	Rcode   string   `json:"rcode,omitempty"`
	Flags   []string `json:"flags,omitempty"`
	Name    string   `json:"name,omitempty"`
	Type    string   `json:"type,omitempty"`
	Answers []string `json:"answers,omitempty"`
	Problem string   `json:"problem,omitempty"`
}

// Describe builds the line of a message.
func (s *Stats) Describe(e Event) Line {
	side := func(a netip.AddrPort, client bool) string {
		if client && s.Mask || !a.IsValid() {
			return s.host(a.Addr(), client)
		}
		return a.String()
	}
	l := Line{Proto: e.Proto, Size: e.Size, Kind: "malformed"}
	response := e.Msg != nil && e.Msg.QR()
	// The client is not known when the message cannot be read, or lies about it.
	unknown := e.Msg == nil || s.doubtful(e)
	l.Src, l.Dst = side(e.Src, unknown || !response), side(e.Dst, unknown || response)
	if !e.Time.IsZero() {
		l.Time = e.Time.UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	if e.Msg == nil {
		l.Problem = e.Err.Error()
		return l
	}
	m := e.Msg
	l.Kind, l.ID, l.Opcode, l.Flags = "query", m.ID, query.OpcodeName(m.Opcode()), query.Flags(m)
	if q, ok := m.FirstQuestion(); ok {
		l.Name, l.Type = dnsmsg.Dotted(q.Name), dnsmsg.TypeName(q.Type)
	}
	if response {
		l.Kind, l.Rcode = "response", m.ExtendedRcodeName()
		for _, rr := range m.Answers {
			l.Answers = append(l.Answers, query.Line(m, rr))
		}
	}
	return l
}

func (l Line) String() string {
	if l.Kind == "malformed" {
		return fmt.Sprintf("%s %s → %s %s malformed: %s", l.Time, l.Src, l.Dst, l.Proto, l.Problem)
	}
	text := fmt.Sprintf("%s %s → %s %s %s %d %s %s", l.Time, l.Src, l.Dst, l.Proto, l.Kind, l.ID, l.Name, l.Type)
	if l.Opcode != "QUERY" {
		text += " " + l.Opcode
	}
	if l.Kind == "response" {
		text += fmt.Sprintf(" %s, %d answers, %d bytes", l.Rcode, len(l.Answers), l.Size)
	}
	return strings.TrimSpace(text)
}
