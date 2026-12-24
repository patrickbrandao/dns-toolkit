// Package bench sends queries to a server at a fixed rate and measures the
// answers. The rate does not adapt to the server: a slow one is not spared,
// which is what makes the latencies comparable between runs.
package bench

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"sync"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/query"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/tsig"
	"dnstoolkit/internal/update"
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

	NoEDNS bool
	DO     bool
	Key    *tsig.Key // sign everything
	// UpdateZone sends dynamic updates of this zone instead of queries. They
	// write TXT records below a name of their own, which are removed at the end.
	UpdateZone string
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
	case c.UpdateZone == "" && len(c.Questions) == 0:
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
	Leftover    string         `json:"leftover,omitempty"` // test records that could not be removed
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

	StdDev float64 `json:"stddev"`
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
	next, cleanup, err := messages(cfg)
	if err != nil {
		return Result{}, err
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
		wg.Add(1)
		go func(i int) {
			defer func() { <-slots; wg.Done() }()
			msg, err := next(i)
			if err != nil {
				r.add(message{}, nil, 0, err)
				return
			}
			resp, lat, err := send(msg.raw)
			r.add(msg, resp, lat, err)
		}(i)
	}
	// The last query also takes its share of the time.
	elapsed := time.Since(start) + gap
	wg.Wait()
	res := r.finish(elapsed)
	if cleanup != nil {
		res.Leftover = cleanup()
	}
	return res, nil
}

// message is what is sent, and what is needed to judge the answer.
type message struct {
	raw, mac []byte
	question dnsmsg.Question
	key      *tsig.Key
}

// updateNames is how many names the updates write to, in turn.
const updateNames = 32

// messages returns a function that builds the i-th message.
func messages(cfg Config) (next func(i int) (message, error), cleanup func() (leftover string), err error) {
	if cfg.UpdateZone != "" {
		base := fmt.Sprintf("_dns-bench-%04x%04x.%s", query.NewID(), query.NewID(), cfg.UpdateZone)
		next = func(i int) (message, error) {
			name := fmt.Sprintf("u%d.%s", i%updateNames, base)
			m := update.Message{Zone: cfg.UpdateZone}
			if err := m.Delete(name + " TXT"); err != nil {
				return message{}, err
			}
			if err := m.Add(fmt.Sprintf("%s TXT %d", name, i), 1); err != nil {
				return message{}, err
			}
			raw, mac, err := m.Pack(cfg.Key)
			return message{raw, mac, dnsmsg.Question{Name: cfg.UpdateZone, Type: dnsmsg.TypeSOA}, cfg.Key}, err
		}
		if _, err := next(0); err != nil {
			return nil, nil, err
		}
		return next, func() string {
			for first := 0; first < updateNames; first += 8 {
				m := update.Message{Zone: cfg.UpdateZone}
				for i := first; i < first+8; i++ {
					_ = m.Delete(fmt.Sprintf("u%d.%s", i, base))
				}
				// Removing again what is gone does no harm, so a lost answer
				// is asked for once more.
				rcode, _, err := update.Send(cfg.Server, &m, cfg.Key)
				if client.IsTimeout(err) {
					rcode, _, err = update.Send(cfg.Server, &m, cfg.Key)
				}
				if err != nil {
					return fmt.Sprintf("names below %s: %s", base, client.DescribeErr(err))
				}
				if rcode != "NOERROR" {
					return fmt.Sprintf("names below %s: the removal was answered with %s", base, rcode)
				}
			}
			return ""
		}, nil
	}
	types := make([]uint16, len(cfg.Questions))
	for i, q := range cfg.Questions {
		var ok bool
		if types[i], ok = dnsmsg.TypeByName(q.Type); !ok {
			return nil, nil, fmt.Errorf("unknown record type %q", q.Type)
		}
	}
	return func(i int) (message, error) {
		i %= len(types)
		q := query.Query{Name: cfg.Questions[i].Name, Type: types[i], NoEDNS: cfg.NoEDNS, OPT: dnsmsg.OPTInfo{DO: cfg.DO}, Key: cfg.Key}
		if cfg.Server.Recursive {
			q.Flags = dnsmsg.FlagRD
		}
		raw, mac, err := q.Build()
		if err == nil && cfg.Server.Transport == "doh" && cfg.Key == nil {
			raw[0], raw[1] = 0, 0 // lets HTTP caches work (RFC 8484 section 4.1)
		}
		return message{raw, mac, dnsmsg.Question{Name: q.Name, Type: q.Type}, cfg.Key}, err
	}, nil, nil
}

var errInvalid = errors.New("invalid response")

// read unpacks an answer and checks that it is one to msg.
func (msg message) read(resp []byte) (*dnsmsg.Message, error) {
	m, err := dnsmsg.Unpack(resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", client.ErrMalformed, err)
	}
	if id := binary.BigEndian.Uint16(msg.raw); m.ID != id {
		return nil, fmt.Errorf("%w: response ID %d does not match query ID %d", errInvalid, m.ID, id)
	}
	// Refused updates usually come back without the question.
	if m.Opcode() != dnsmsg.OpcodeUpdate || !m.QR() {
		if issues := m.ResponseIssues(msg.question.Name, msg.question.Type); len(issues) > 0 {
			return nil, fmt.Errorf("%w: %s", errInvalid, issues[0])
		}
	}
	if msg.key != nil {
		if err := tsig.NewVerifier(msg.key, msg.mac).Check(m, time.Now()); err != nil && !(errors.Is(err, tsig.ErrUnsigned) && m.ExtRcode() != 0) {
			return nil, fmt.Errorf("%w: %w", errInvalid, err)
		}
	}
	return m, nil
}

// Ramp raises the rate in equal steps up to cfg.QPS, sharing cfg.Duration
// between them, and stops after the first step that the server does not hold:
// one that loses more than maxLoss percent, or that could not be sent whole.
func Ramp(ctx context.Context, cfg Config, steps int, maxLoss float64, progress func(Result)) (RampResult, error) {
	out := RampResult{Steps: []Result{}}
	if err := cfg.Validate(); err != nil {
		return out, err
	}
	if steps < 2 || steps > 1000 || steps > cfg.QPS {
		return out, errors.New("the ramp needs between 2 and 1000 steps, and not more than the rate")
	}
	step := cfg
	step.Duration = cfg.Duration / time.Duration(steps)
	for i := 1; i <= steps; i++ {
		step.QPS = cfg.QPS * i / steps
		res, err := Run(ctx, step)
		if err != nil {
			return out, err
		}
		out.Steps = append(out.Steps, res)
		if progress != nil {
			progress(res)
		}
		if res.AnsweredQPS > out.MaxAnsweredQPS {
			out.MaxAnsweredQPS = res.AnsweredQPS
		}
		switch {
		case res.Interrupted:
			out.Stopped = "interrupted"
		case res.LossPercent > maxLoss || res.Answered == 0:
			out.Stopped = fmt.Sprintf("at %d/s, %.2f%% of the queries got no valid answer", step.QPS, res.LossPercent)
		case res.NotSent > 0:
			out.Stopped = fmt.Sprintf("at %d/s, too many queries were waiting for an answer", step.QPS)
		case res.SentQPS < 0.95*float64(step.QPS):
			out.Stopped, out.OwnLimit = fmt.Sprintf("this computer could not send %d/s", step.QPS), true
		}
		if out.Stopped != "" {
			return out, nil
		}
		out.HeldQPS = step.QPS
	}
	return out, nil
}

// RampResult is the outcome of Ramp.
type RampResult struct {
	HeldQPS        int      `json:"held_qps"`          // the highest rate within the limits, 0 for none
	MaxAnsweredQPS float64  `json:"max_answered_qps"`  // in any step
	Stopped        string   `json:"stopped,omitempty"` // why it did not reach the end
	OwnLimit       bool     `json:"own_limit,omitempty"`
	Steps          []Result `json:"steps"`
}

type sendFunc func(raw []byte) (resp []byte, lat time.Duration, err error)

// sender returns how to send one message over the server's transport. TCP, DoT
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
		return func(raw []byte) ([]byte, time.Duration, error) {
			res, err := c.QueryDoHPost(raw)
			if res == nil {
				return nil, 0, err
			}
			return res.Response, res.Latency, err
		}, stop
	}
	return c.QueryUDP, func() {}
}

// pooled keeps idle connections for the next queries. The latency includes
// opening a connection when none is idle.
func pooled(size int, dial func() (*client.TCPConn, error)) (sendFunc, func()) {
	idle := make(chan *client.TCPConn, size)
	send := func(raw []byte) ([]byte, time.Duration, error) {
		start := time.Now()
		var err error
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
		return resp, lat, nil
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

func (r *recorder) add(msg message, resp []byte, lat time.Duration, err error) {
	var m *dnsmsg.Message
	if err == nil {
		m, err = msg.read(resp)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		switch {
		case client.IsTimeout(err):
			r.res.Timeouts++
		case errors.Is(err, client.ErrMalformed) || errors.Is(err, errInvalid):
			r.res.Invalid++
		default:
			r.res.NetErrors++
		}
		r.res.LastError = client.DescribeErr(err)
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
	squares  float64 // of the milliseconds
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
	h.squares += ms(d) * ms(d)
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func (h *histogram) stddev() float64 {
	avg := ms(h.sum) / float64(h.n)
	return math.Round(1000*math.Sqrt(math.Max(0, h.squares/float64(h.n)-avg*avg))) / 1000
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
		P50: h.percentile(50), P95: h.percentile(95), P99: h.percentile(99), Max: report.Millis(h.max), StdDev: h.stddev(),
	}
}
