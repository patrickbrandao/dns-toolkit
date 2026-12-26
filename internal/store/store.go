// Package store keeps what a server did: each call with its result, and the events of
// the work that goes on in the background. This package has the one in memory; dns-mcp
// brings another, over SQLite.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// States of an entry.
const (
	Working     = "working"
	Completed   = "completed"
	Failed      = "failed"
	Cancelled   = "cancelled"
	Interrupted = "interrupted" // the server ended before the work did
)

// ErrNone is returned for an event of an entry that is not there.
var ErrNone = errors.New("there is no such entry")

// Entry is a call and its result.
type Entry struct {
	ID      string
	Owner   string // who called
	Client  string // the address of who called, if it was over HTTP
	Peer    string // the other side of that connection: a proxy, or the client itself
	Tool    string
	Target  string // the zone, name or address that the call was about
	Args    json.RawMessage
	State   string
	Job     bool // it went on in the background
	Resume  bool // to be started again if the server restarts
	Problem bool // the result shows a problem
	Summary string
	Created time.Time
	Updated time.Time
	Result  json.RawMessage // only in Get
}

// Event is a piece of a result that came while the work was going on.
type Event struct {
	Seq  int64
	Time time.Time
	Data json.RawMessage
}

// Filter chooses entries. Empty fields accept everything.
type Filter struct {
	Owner  string
	Anyone bool // entries of every owner; without it, those of Owner, even if empty
	Tool   string
	Target string // a part of the target
	State  string
	Jobs   bool // only background work
	Resume bool // only what is to be started again
	Before time.Time
	Limit  int // 0 is no limit
}

// Store keeps entries. Its methods may be called at the same time.
type Store interface {
	// Put adds an entry, or replaces the one with the same ID.
	Put(ctx context.Context, e Entry) error
	// Get returns an entry, or nil when there is none.
	Get(ctx context.Context, id string) (*Entry, error)
	// List returns entries without their results, newest first.
	List(ctx context.Context, f Filter) ([]Entry, error)
	// Delete removes an entry and its events.
	Delete(ctx context.Context, id string) error
	// AddEvent appends to an entry, and drops its oldest events beyond max.
	AddEvent(ctx context.Context, id string, data json.RawMessage, max int) (seq int64, err error)
	// Events returns those after a number, oldest first.
	Events(ctx context.Context, id string, after int64, limit int) ([]Event, error)
	// Prune removes entries that ended before a time, and the oldest beyond max
	// entries or maxBytes bytes. What still goes on stays.
	Prune(ctx context.Context, before time.Time, max int, maxBytes int64) (removed int, err error)
	Close() error
}

// Memory is a Store that lasts as long as the process.
type Memory struct {
	max, maxBytes int

	mu      sync.Mutex
	entries map[string]*kept
	order   int64
	bytes   int
}

type kept struct {
	Entry
	order  int64
	events []Event
	seq    int64
	bytes  int
}

// NewMemory returns a store that keeps at most max entries and about maxBytes bytes.
func NewMemory(max, maxBytes int) *Memory {
	return &Memory{max: max, maxBytes: maxBytes, entries: map[string]*kept{}}
}

func (m *Memory) Put(_ context.Context, e Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.entries[e.ID]
	if k == nil {
		m.order++
		k = &kept{order: m.order}
		m.entries[e.ID] = k
	}
	size := len(e.Result) + len(e.Args) + len(e.Summary) - len(k.Result) - len(k.Args) - len(k.Summary)
	k.Entry = e
	k.bytes += size
	m.bytes += size
	m.shrink(time.Time{}, m.max, m.maxBytes)
	return nil
}

// sorted returns the entries, newest first.
func (m *Memory) sorted() []*kept {
	list := make([]*kept, 0, len(m.entries))
	for _, k := range m.entries {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].order > list[j].order })
	return list
}

// shrink removes what ended before a time and what is beyond the limits. The work
// that goes on always stays.
func (m *Memory) shrink(before time.Time, max, maxBytes int) int {
	if before.IsZero() && len(m.entries) <= max && m.bytes <= maxBytes {
		return 0
	}
	n := 0
	list := m.sorted()
	for i := len(list) - 1; i > 0; i-- {
		k := list[i]
		if k.State != Working && (k.Updated.Before(before) || len(m.entries) > max || m.bytes > maxBytes) {
			m.remove(k.ID)
			n++
		}
	}
	return n
}

func (m *Memory) remove(id string) {
	if k := m.entries[id]; k != nil {
		m.bytes -= k.bytes
		delete(m.entries, id)
	}
}

func (m *Memory) Get(_ context.Context, id string) (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.entries[id]
	if k == nil {
		return nil, nil
	}
	e := k.Entry
	return &e, nil
}

func (m *Memory) List(_ context.Context, f Filter) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Entry{}
	for _, k := range m.sorted() {
		if f.Limit > 0 && len(out) == f.Limit {
			break
		}
		if f.match(&k.Entry) {
			e := k.Entry
			e.Result = nil
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *Filter) match(e *Entry) bool {
	return (f.Anyone || f.Owner == e.Owner) && (f.Tool == "" || f.Tool == e.Tool) &&
		strings.Contains(strings.ToLower(e.Target), strings.ToLower(f.Target)) &&
		(f.State == "" || f.State == e.State) && (!f.Jobs || e.Job) && (!f.Resume || e.Resume) &&
		(f.Before.IsZero() || e.Created.Before(f.Before))
}

func (m *Memory) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.remove(id)
	return nil
}

func (m *Memory) AddEvent(_ context.Context, id string, data json.RawMessage, max int) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.entries[id]
	if k == nil {
		return 0, ErrNone
	}
	k.seq++
	k.events = append(k.events, Event{k.seq, time.Now().UTC(), append(json.RawMessage(nil), data...)})
	size := len(data)
	for len(k.events) > max {
		size -= len(k.events[0].Data)
		k.events = k.events[1:]
	}
	k.bytes += size
	m.bytes += size
	return k.seq, nil
}

func (m *Memory) Events(_ context.Context, id string, after int64, limit int) ([]Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Event{}
	if k := m.entries[id]; k != nil {
		for _, e := range k.events {
			if e.Seq > after && len(out) < limit {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func (m *Memory) Prune(_ context.Context, before time.Time, max int, maxBytes int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.shrink(before, max, int(min(maxBytes, int64(m.maxBytes)))), nil
}

func (m *Memory) Close() error { return nil }
