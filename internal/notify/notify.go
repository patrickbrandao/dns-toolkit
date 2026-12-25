// Package notify delivers monitor events to their destinations: a writer
// (stdout), a JSON Lines file, syslog and webhooks.
package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"dnstoolkit/internal/monitor"
)

// Notifier delivers one event. Each Notifier is called by a single goroutine.
type Notifier interface {
	Name() string
	Notify(context.Context, monitor.Event) error
}

// Config selects the destinations besides stdout.
type Config struct {
	JSONL   string         `json:"jsonl,omitempty"` // file path, appended to
	Syslog  *SyslogConfig  `json:"syslog,omitempty"`
	Webhook *WebhookConfig `json:"webhook,omitempty"`
}

// Build validates c and creates its notifiers.
func (c Config) Build() ([]Notifier, error) {
	var out []Notifier
	if c.JSONL != "" {
		n, err := NewJSONL(c.JSONL)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if c.Syslog != nil {
		n, err := NewSyslog(*c.Syslog)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if c.Webhook != nil {
		n, err := NewWebhook(*c.Webhook)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

// validPort reports whether p, the port of a URL, may be used. Without one, the
// default is used.
func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return p == "" || err == nil && n >= 1 && n <= 65535
}

// Text renders an event as one line, without the time.
func Text(ev monitor.Event) string {
	s := fmt.Sprintf("%s sensor=%q kind=%s server=%s transport=%s target=%s record=%s",
		ev.Event, ev.Sensor, ev.Kind, ev.Server, ev.Transport, ev.Target, ev.Record)
	if ev.Event == monitor.Recovery {
		return s + fmt.Sprintf(" down=%s last_reason=%q",
			time.Duration(ev.DownSeconds*float64(time.Second)).Round(time.Second), ev.Reason)
	}
	return s + fmt.Sprintf(" failures=%d reason=%q", ev.Failures, ev.Reason)
}

// Stdout is a function that prints events. The program gives it, because the
// format and the colours are the user's choice.
type Stdout func(monitor.Event) error

func (Stdout) Name() string { return "stdout" }

func (f Stdout) Notify(_ context.Context, ev monitor.Event) error { return f(ev) }

// JSONL appends events to a file, one JSON object per line. The file is opened
// for every event, so external log rotation needs no signal.
type JSONL struct{ path string }

// NewJSONL checks that path can be written.
func NewJSONL(path string) (*JSONL, error) {
	j := &JSONL{path: path}
	f, err := j.open()
	if err != nil {
		return nil, fmt.Errorf("jsonl: %w", err)
	}
	return j, f.Close()
}

func (j *JSONL) open() (*os.File, error) {
	return os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}

func (j *JSONL) Name() string { return "jsonl" }

func (j *JSONL) Notify(_ context.Context, ev monitor.Event) error {
	f, err := j.open()
	if err != nil {
		return err
	}
	if err := writeJSON(f, ev); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// deliveryAttempts is how many times a network destination tries to send an event.
const deliveryAttempts = 3

// deliver calls send until it works, it says that trying again is useless, or ctx
// ends. It waits between attempts, twice as long each time.
func deliver(ctx context.Context, wait time.Duration, send func() (retry bool, err error)) error {
	for attempt := 1; ; attempt++ {
		retry, err := send()
		if err == nil {
			return nil
		}
		if !retry || attempt == deliveryAttempts {
			return fmt.Errorf("attempt %d: %w", attempt, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("attempt %d: %w", attempt, err)
		case <-time.After(wait):
		}
		wait *= 2
	}
}

// queueSize is how many undelivered events a destination may accumulate.
const queueSize = 1024

// stuckGrace is how much longer Close waits for the destinations that do not obey
// the end of the context, such as an output that nobody reads.
const stuckGrace = time.Second

// Fanout sends events to every notifier without blocking the caller: each has
// its own queue, so a slow webhook does not delay probes or other outputs.
type Fanout struct {
	queues  []*queue
	onError func(name string, err error)
	cancel  context.CancelFunc
}

// queue is what one destination has to deliver, in order.
type queue struct {
	Notifier
	jobs    chan func(context.Context) error
	dropped atomic.Int64 // since the last delivery
	done    chan struct{}
}

// NewFanout starts delivery. onError may be called concurrently.
func NewFanout(notifiers []Notifier, onError func(name string, err error)) *Fanout {
	ctx, cancel := context.WithCancel(context.Background())
	f := &Fanout{onError: onError, cancel: cancel}
	for _, n := range notifiers {
		q := &queue{Notifier: n, jobs: make(chan func(context.Context) error, queueSize), done: make(chan struct{})}
		f.queues = append(f.queues, q)
		go func() {
			defer close(q.done)
			for job := range q.jobs {
				if err := job(ctx); err != nil {
					onError(q.Name(), err)
				}
				if n := q.dropped.Swap(0); n > 0 {
					onError(q.Name(), fmt.Errorf("%d item(s) dropped while the queue was full", n))
				}
			}
		}()
	}
	return f
}

// add never waits, not even to say that the queue is full: the terminal that
// shows the errors may be the output that is stopped.
func (f *Fanout) add(q *queue, job func(context.Context) error) {
	select {
	case q.jobs <- job:
	default:
		if q.dropped.Add(1) == 1 {
			go f.onError(q.Name(), fmt.Errorf("queue full, dropping what comes until it moves"))
		}
	}
}

// Send queues ev for every destination. It must not be called after Close.
func (f *Fanout) Send(ev monitor.Event) {
	for _, q := range f.queues {
		f.add(q, func(ctx context.Context) error { return q.Notify(ctx, ev) })
	}
}

// Print queues write for the standard output, in order with the events that go
// there. It must not be called after Close.
func (f *Fanout) Print(write func() error) {
	for _, q := range f.queues {
		if _, ok := q.Notifier.(Stdout); ok {
			f.add(q, func(context.Context) error { return write() })
		}
	}
}

// Close delivers what is queued, giving up on network destinations after grace
// and on the others a little later.
func (f *Fanout) Close(grace time.Duration) {
	for _, q := range f.queues {
		close(q.jobs)
	}
	t := time.AfterFunc(grace, f.cancel)
	defer t.Stop()
	defer f.cancel()
	limit := time.After(grace + stuckGrace)
	for i, q := range f.queues {
		select {
		case <-q.done:
			continue
		case <-limit:
		}
		for _, q := range f.queues[i:] {
			select {
			case <-q.done:
			default:
				f.onError(q.Name(), fmt.Errorf("gave up with %d item(s) not delivered", int64(len(q.jobs))+1+q.dropped.Load()))
			}
		}
		return
	}
}
