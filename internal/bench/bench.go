// Package bench sends queries to a server at a fixed rate and measures the
// answers. The rate does not adapt to the server: a slow one is not spared,
// which is what makes the latencies comparable between runs.
package bench

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"sync"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/report"
)

// Hard limits, so that a typing mistake cannot turn into a flood.
const (
	MaxQPS      = 50000
	MaxDuration = time.Hour
	MaxInFlight = 10000
)

// Config describes a run.
type Config struct {
	Server    answer.Server
	Questions []answer.Question // used in turn
	QPS       int
	Duration  time.Duration
	InFlight  int // queries waiting for an answer at the same time
}

// Validate checks the limits.
func (c Config) Validate() error {
	switch {
	case c.QPS < 1 || c.QPS > MaxQPS:
		return fmt.Errorf("the rate must be between 1 and %d queries per second", MaxQPS)
	case c.Duration <= 0 || c.Duration > MaxDuration:
		return fmt.Errorf("the duration must be positive and at most %s", MaxDuration)
	case c.InFlight < 1 || c.InFlight > MaxInFlight:
		return fmt.Errorf("the queries in flight must be between 1 and %d", MaxInFlight)
	case len(c.Questions) == 0:
		return errors.New("no names to ask about")
	}
	return nil
}

// Result is the outcome of a run.
type Result struct {
	Server      string         `json:"server"`
	TargetQPS   int            `json:"target_qps"`
	Seconds     float64        `json:"seconds"` // time spent sending
	Interrupted bool           `json:"interrupted,omitempty"`
	Sent        int            `json:"sent"`
	Answered    int            `json:"answered"`
	Timeouts    int            `json:"timeouts"`
	NetErrors   int            `json:"network_errors"`
	Invalid     int            `json:"invalid_responses"`
	Truncated   int            `json:"truncated"` // UDP answers with TC=1, counted as answered
	NotSent     int            `json:"not_sent"`  // due while InFlight queries were already waiting
	SentQPS     float64        `json:"sent_qps"`
	AnsweredQPS float64        `json:"answered_qps"`
	LossPercent float64        `json:"loss_percent"`
	Rcodes      map[string]int `json:"rcodes"`
	Latency     Latency        `json:"latency_ms"`
	LastError   string         `json:"last_error,omitempty"`
}

// Latency summarizes the valid answers, in milliseconds. Percentiles are
// accurate to about 2%.
type Latency struct {
	Min float64 `json:"min"`
	Avg float64 `json:"avg"`
	P50 float64 `json:"p50"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
}

// IsLocal reports whether addr belongs to a private network or to this host.
// Anything else may be someone else's server.
func IsLocal(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified()
}

// Run sends the queries until the duration ends or ctx is cancelled, then
// waits for the answers still due.
func Run(ctx context.Context, cfg Config) (Result, error) {
	if err := cfg.Validate(); err != nil {
		return Result{}, err
	}
	specs := make([]client.QuerySpec, len(cfg.Questions))
	for i, q := range cfg.Questions {
		typ, ok := dnsmsg.TypeByName(q.Type)
		if !ok {
			return Result{}, fmt.Errorf("unknown record type %q", q.Type)
		}
		specs[i] = client.QuerySpec{Name: q.Name, Type: typ, RD: cfg.Server.Recursive, EDNS: true}
	}
	send, stop := sender(cfg)
	defer stop()

	r := &recorder{res: Result{Server: cfg.Server.String(), TargetQPS: cfg.QPS, Rcodes: map[string]int{}}}
	slots := make(chan struct{}, cfg.InFlight)
	var wg sync.WaitGroup
	gap := time.Second / time.Duration(cfg.QPS)
	total := int(cfg.Duration.Seconds() * float64(cfg.QPS))
	if total < 1 {
		total = 1
	}
	start := time.Now()
	timer := time.NewTimer(0)
	defer timer.Stop()
	<-timer.C
	for i := 0; i < total; i++ {
		if d := time.Until(start.Add(time.Duration(i) * gap)); d > 0 {
			timer.Reset(d)
			select {
			case <-timer.C:
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			r.res.Interrupted = true
			break
		}
		select {
		case slots <- struct{}{}:
		default:
			r.res.NotSent++
			continue
		}
		r.res.Sent++
		spec := specs[i%len(specs)]
		wg.Add(1)
		go func() {
			defer func() { <-slots; wg.Done() }()
			m, lat, err := send(spec)
			r.add(spec, m, lat, err)
		}()
	}
	// The last query also takes its share of the time.
	elapsed := time.Since(start) + gap
	wg.Wait()
	return r.finish(elapsed), nil
}

type sendFunc func(client.QuerySpec) (*dnsmsg.Message, time.Duration, error)

// sender returns how to send one query over the server's transport. TCP, DoT
// and DoH connections are reused, as real clients do.
func sender(cfg Config) (send sendFunc, stop func()) {
	c := cfg.Server.Client
	switch cfg.Server.Transport {
	case "tcp":
		return pooled(cfg.InFlight, func() (*client.TCPConn, error) {
			conn, _, err := c.DialTCP()
			return conn, err
		})
	case "dot":
		return pooled(cfg.InFlight, c.DialTLS)
	case "doh":
		stop = c.KeepDoHAlive(cfg.InFlight)
		return func(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			m, res, err := c.ExchangeDoH(spec, true)
			if res == nil {
				return m, 0, err
			}
			return m, res.Latency, err
		}, stop
	}
	return func(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		m, _, lat, err := c.ExchangeUDP(spec)
		return m, lat, err
	}, func() {}
}

// pooled keeps idle connections for the next queries. The latency includes
// opening a connection when none is idle.
func pooled(size int, dial func() (*client.TCPConn, error)) (sendFunc, func()) {
	idle := make(chan *client.TCPConn, size)
	send := func(spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		raw, id, err := client.BuildQuery(spec)
		if err != nil {
			return nil, 0, err
		}
		start := time.Now()
		var conn *client.TCPConn
		reused := true
		select {
		case conn = <-idle:
		default:
			reused = false
			if conn, err = dial(); err != nil {
				return nil, time.Since(start), err
			}
		}
		resp, err := conn.Exchange(raw)
		if err != nil && reused && !client.IsTimeout(err) {
			// The server may close an idle connection at any time (RFC 7766
			// section 6.2.3); that is not a failure to answer.
			conn.Close()
			if conn, err = dial(); err != nil {
				return nil, time.Since(start), err
			}
			resp, err = conn.Exchange(raw)
		}
		lat := time.Since(start)
		if err != nil {
			conn.Close()
			return nil, lat, err
		}
		idle <- conn // never blocks: at most size queries are in flight
		m, err := dnsmsg.Unpack(resp)
		if err != nil {
			return nil, lat, fmt.Errorf("%w: %w", client.ErrMalformed, err)
		}
		if m.ID != id {
			return m, lat, fmt.Errorf("response ID %d does not match query ID %d", m.ID, id)
		}
		return m, lat, nil
	}
	return send, func() {
		for {
			select {
			case conn := <-idle:
				conn.Close()
			default:
				return
			}
		}
	}
}

// recorder adds up the outcomes.
type recorder struct {
	mu   sync.Mutex
	res  Result
	hist histogram
}

func (r *recorder) add(spec client.QuerySpec, m *dnsmsg.Message, lat time.Duration, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		switch {
		case client.IsTimeout(err):
			r.res.Timeouts++
		case errors.Is(err, client.ErrMalformed) || m != nil:
			r.res.Invalid++
		default:
			r.res.NetErrors++
		}
		r.res.LastError = client.DescribeErr(err)
		return
	}
	if issues := m.ResponseIssues(spec.Name, spec.Type); len(issues) > 0 {
		r.res.Invalid++
		r.res.LastError = "invalid response: " + issues[0]
		return
	}
	r.res.Answered++
	r.res.Rcodes[m.ExtendedRcodeName()]++
	if m.TC() {
		r.res.Truncated++
	}
	r.hist.add(lat)
}

func (r *recorder) finish(elapsed time.Duration) Result {
	res := r.res
	res.Seconds = float64(elapsed.Milliseconds()) / 1000
	if s := elapsed.Seconds(); s > 0 {
		res.SentQPS = round1(float64(res.Sent) / s)
		res.AnsweredQPS = round1(float64(res.Answered) / s)
	}
	if res.Sent > 0 {
		res.LossPercent = float64(res.Sent-res.Answered) * 100 / float64(res.Sent)
	}
	res.Latency = r.hist.summary()
	return res
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

// histogram counts latencies in buckets that grow with the value, so memory
// does not depend on the number of queries.
type histogram struct {
	counts   [64 * subBuckets]int
	n        int
	sum      time.Duration
	min, max time.Duration
}

const subBuckets = 64

func bucket(us uint64) int {
	if us < subBuckets {
		return int(us)
	}
	shift := bits.Len64(us) - 7 // keeps 7 significant bits, the first always 1
	return (shift+1)*subBuckets + int(us>>shift) - subBuckets
}

// upper is the largest value, in microseconds, that falls in bucket i.
func upper(i int) uint64 {
	if i < subBuckets {
		return uint64(i)
	}
	shift := i/subBuckets - 1
	return (uint64(i%subBuckets+subBuckets)+1)<<shift - 1
}

func (h *histogram) add(d time.Duration) {
	if d < 0 {
		d = 0
	}
	h.counts[bucket(uint64(d.Microseconds()))]++
	if h.n == 0 || d < h.min {
		h.min = d
	}
	if d > h.max {
		h.max = d
	}
	h.n++
	h.sum += d
}

func (h *histogram) percentile(p int) float64 {
	rank := (h.n*p + 99) / 100 // nearest rank
	seen := 0
	for i, c := range h.counts {
		if seen += c; seen >= rank && c > 0 {
			v := time.Duration(upper(i)) * time.Microsecond
			if v > h.max {
				v = h.max
			}
			return report.Millis(v)
		}
	}
	return 0
}

func (h *histogram) summary() Latency {
	if h.n == 0 {
		return Latency{}
	}
	return Latency{
		Min: report.Millis(h.min), Avg: report.Millis(h.sum / time.Duration(h.n)),
		P50: h.percentile(50), P95: h.percentile(95), P99: h.percentile(99), Max: report.Millis(h.max),
	}
}
