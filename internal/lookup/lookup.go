// Package lookup asks a recursive resolver for records and reduces the answers to
// what a diagnosis needs. Answers are kept, so that several checks may ask the same.
package lookup

import (
	"context"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/pool"
	"dnstoolkit/internal/query"
)

// Asker sends one query and returns the response.
type Asker func(spec client.QuerySpec) (*dnsmsg.Message, error)

// Server returns the Asker of a server.
func Server(srv answer.Server) Asker {
	return func(spec client.QuerySpec) (*dnsmsg.Message, error) {
		m, _, err := srv.Send(spec)
		return m, err
	}
}

// Resolver asks questions and remembers the answers. It may be used by many at once.
type Resolver struct {
	ask Asker
	ctx context.Context
	max int

	mu    sync.Mutex
	kept  map[key]*entry
	asked int
	inUse chan struct{}
}

type key struct {
	name string
	typ  uint16
	cd   bool
}

type entry struct {
	once sync.Once
	r    Result
}

// ErrLimit is the error of the questions beyond the limit of a run.
var ErrLimit = errors.New("the limit of questions of this run was reached")

// New returns a Resolver that sends at most max questions, 16 at a time.
func New(ctx context.Context, ask Asker, max int) *Resolver {
	return &Resolver{ask: ask, ctx: ctx, max: max, kept: map[key]*entry{}, inUse: make(chan struct{}, 16)}
}

// Record is a record of an answer.
type Record struct {
	Name string
	TTL  uint32
	Text string // the data as in a zone file
	Data []byte // without compression
}

// Result is what the resolver said about a name and type.
type Result struct {
	Err      error // no answer, or one that is of no use, such as SERVFAIL
	Rcode    int
	NX       bool     // the name does not exist
	AD       bool     // the resolver says that DNSSEC proves it
	Records  []Record // of the type asked
	CNAMEs   []string // the aliases on the way, from the first target
	Negative uint32   // for how long the absence may be kept, from the SOA
}

// Failed reports whether there was no usable answer: then nothing is known, not even
// that the records do not exist.
func (r Result) Failed() bool { return r.Err != nil }

// Texts returns the data of the records.
func (r Result) Texts() []string {
	out := []string{}
	for _, rec := range r.Records {
		out = append(out, rec.Text)
	}
	return out
}

// TTL returns the lowest among the records.
func (r Result) TTL() uint32 {
	var low uint32
	for i, rec := range r.Records {
		if i == 0 || rec.TTL < low {
			low = rec.TTL
		}
	}
	return low
}

// Get asks for the records of a type, following aliases as the resolver did.
func (r *Resolver) Get(name string, typ uint16) Result { return r.get(name, typ, false) }

// GetUnchecked asks with CD=1, for answers that fail DNSSEC validation.
func (r *Resolver) GetUnchecked(name string, typ uint16) Result { return r.get(name, typ, true) }

func (r *Resolver) get(name string, typ uint16, cd bool) Result {
	k := key{dnsmsg.LowerName(dnsmsg.Fqdn(name)), typ, cd}
	r.mu.Lock()
	e := r.kept[k]
	if e == nil {
		if r.asked >= r.max {
			r.mu.Unlock()
			return Result{Err: ErrLimit}
		}
		r.asked++
		e = &entry{}
		r.kept[k] = e
	}
	r.mu.Unlock()
	e.once.Do(func() {
		select {
		case r.inUse <- struct{}{}:
			defer func() { <-r.inUse }()
		case <-r.ctx.Done():
		}
		if err := r.ctx.Err(); err != nil {
			e.r = Result{Err: err}
			return
		}
		m, err := r.ask(client.QuerySpec{Name: k.name, Type: typ, RD: true, EDNS: true, AD: true, CD: cd})
		e.r = Read(m, err, typ)
	})
	return e.r
}

// Read reduces a response.
func Read(m *dnsmsg.Message, err error, typ uint16) Result {
	if err != nil {
		return Result{Err: err}
	}
	r := Result{Rcode: m.ExtRcode(), AD: m.AD()}
	switch r.Rcode {
	case dnsmsg.RcodeNoError:
	case dnsmsg.RcodeNXDomain:
		r.NX = true
	default:
		r.Err = errors.New("the answer was " + m.ExtendedRcodeName())
		return r
	}
	for _, rr := range m.Answers {
		data, err := m.Expand(rr)
		if err != nil {
			continue
		}
		switch rr.Type {
		case typ:
			r.Records = append(r.Records, Record{rr.Name, rr.TTL, m.RRText(rr), data})
		case dnsmsg.TypeCNAME:
			if t, _, err := dnsmsg.DecodeName(data, 0); err == nil {
				r.CNAMEs = append(r.CNAMEs, t)
			}
		}
	}
	for _, rr := range m.Authorities {
		if rr.Type == dnsmsg.TypeSOA {
			if soa, err := m.ParseSOA(rr); err == nil {
				r.Negative = min(rr.TTL, soa.Minimum)
			}
		}
	}
	return r
}

// TXT returns the text of each TXT record, with its strings joined.
func (r *Resolver) TXT(name string) ([]string, Result) {
	res := r.Get(name, dnsmsg.TypeTXT)
	out := []string{}
	for _, rec := range res.Records {
		out = append(out, Join(rec.Data))
	}
	return out, res
}

// Join returns the text of the data of a TXT record.
func Join(data []byte) string {
	var b strings.Builder
	for len(data) > 0 {
		n := int(data[0])
		if n >= len(data) {
			n = len(data) - 1
		}
		b.Write(data[1 : 1+n])
		data = data[1+n:]
	}
	return b.String()
}

// Addresses returns the IPv4 and IPv6 addresses of a name. failed says that one of
// the two could not be known.
func (r *Resolver) Addresses(name string) (addrs []netip.Addr, failed error, nx bool) {
	var res [2]Result
	pool.Run(2, 2, func(i int) { res[i] = r.Get(name, []uint16{dnsmsg.TypeA, dnsmsg.TypeAAAA}[i]) })
	for _, x := range res {
		if x.Err != nil {
			failed = x.Err
		}
		for _, rec := range x.Records {
			if a, ok := netip.AddrFromSlice(rec.Data); ok {
				addrs = append(addrs, a)
			}
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	return addrs, failed, res[0].NX
}

// Warm asks many questions at the same time, so that who asks them later, one by one,
// finds the answers ready.
func (r *Resolver) Warm(types []uint16, names ...string) {
	pool.Run(len(names)*len(types), 16, func(i int) { r.Get(names[i/len(types)], types[i%len(types)]) })
}

// Name decodes data that is only a name, or a name after skip bytes.
func Name(data []byte, skip int) string {
	if len(data) < skip {
		return ""
	}
	n, _, err := dnsmsg.DecodeName(data, skip)
	if err != nil {
		return ""
	}
	return n
}

// Host writes a name without the final dot, as people do.
func Host(name string) string {
	if name == "." {
		return name
	}
	return strings.TrimSuffix(name, ".")
}

// Age writes a TTL for people.
func Age(ttl uint32) string { return (time.Duration(ttl) * time.Second).String() }

// Reverse returns the names in the PTR records of an address.
func (r *Resolver) Reverse(a netip.Addr) []string {
	out := []string{}
	for _, rec := range r.Get(query.ReverseName(a.Unmap()), dnsmsg.TypePTR).Records {
		out = append(out, Host(Name(rec.Data, 0)))
	}
	return out
}
