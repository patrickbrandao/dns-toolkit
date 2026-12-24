// Package monitor probes sensors, once or continuously, and turns consecutive
// failures into failure and recovery events. Delivery is up to the caller
// (see internal/notify), so command-line and graphical programs can share it.
package monitor

import (
	"context"
	"sync"
	"time"

	"dnstoolkit/internal/sensor"
)

// EventType says what changed.
type EventType string

const (
	Failure  EventType = "failure"
	Recovery EventType = "recovery"
)

// Event is a state change of one target. In a recovery, Reason is the last
// failure before it.
type Event struct {
	Event EventType `json:"event"`
	Result
	Failures    int       `json:"consecutive_failures"`
	DownSince   time.Time `json:"down_since"`
	DownSeconds float64   `json:"down_seconds"`
}

// FailureEvent reports a single failed result, for one-shot runs.
func FailureEvent(r Result) Event {
	return Event{Event: Failure, Result: r, Failures: 1, DownSince: r.Time}
}

// maxParallel bounds simultaneous queries across all sensors.
const maxParallel = 32

// Monitor probes Sensors, which must have been normalized.
type Monitor struct {
	Sensors []sensor.Sensor

	// OnResult and OnEvent are optional and never called concurrently.
	// They should return quickly: probing waits for them.
	OnResult func(Result)
	OnEvent  func(Event)

	probe func(sensor.Sensor, string) Result // replaced in tests
	slots chan struct{}                      // shared by the monitors of a Manager
}

func (m *Monitor) prober() func(sensor.Sensor, string) Result {
	if m.probe != nil {
		return m.probe
	}
	return Probe
}

// RunOnce probes every target once and returns the results in sensor order.
// Targets not started when ctx ends are left out.
func (m *Monitor) RunOnce(ctx context.Context) []Result {
	slots := m.slots
	if slots == nil {
		slots = make(chan struct{}, maxParallel)
	}
	perSensor := make([][]Result, len(m.Sensors))
	var wg sync.WaitGroup
	for i, s := range m.Sensors {
		wg.Add(1)
		go func(i int, s sensor.Sensor) {
			defer wg.Done()
			perSensor[i] = m.probeAll(ctx, s, slots)
		}(i, s)
	}
	wg.Wait()
	var out []Result
	for _, rs := range perSensor {
		out = append(out, rs...)
	}
	return out
}

// Run probes every sensor at its interval until ctx ends. It returns after the
// probes in progress finish, so no callback runs afterwards.
func (m *Monitor) Run(ctx context.Context) {
	slots := m.slots
	if slots == nil {
		slots = make(chan struct{}, maxParallel)
	}
	var callbacks sync.Mutex
	var wg sync.WaitGroup
	for _, s := range m.Sensors {
		wg.Add(1)
		go func(s sensor.Sensor) {
			defer wg.Done()
			states := map[string]*state{}
			tick := time.NewTicker(time.Duration(s.Interval))
			defer tick.Stop()
			for {
				results := m.probeAll(ctx, s, slots)
				callbacks.Lock()
				for _, r := range results {
					if m.OnResult != nil {
						m.OnResult(r)
					}
					st := states[r.Target]
					if st == nil {
						st = &state{}
						states[r.Target] = st
					}
					if ev, ok := st.update(r, s.Failures); ok && m.OnEvent != nil {
						m.OnEvent(ev)
					}
				}
				callbacks.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}(s)
	}
	wg.Wait()
}

// probeAll probes the targets of s in parallel, limited by slots, and keeps
// their order in the result.
func (m *Monitor) probeAll(ctx context.Context, s sensor.Sensor, slots chan struct{}) []Result {
	targets := s.Targets()
	results := make([]Result, len(targets))
	started := 0
	var wg sync.WaitGroup
	for i, target := range targets {
		if ctx.Err() != nil {
			break
		}
		select {
		case <-ctx.Done():
		case slots <- struct{}{}:
			started = i + 1
			wg.Add(1)
			go func(i int, target string) {
				defer wg.Done()
				defer func() { <-slots }()
				results[i] = m.prober()(s, target)
			}(i, target)
		}
	}
	wg.Wait()
	return results[:started]
}

// state tracks one target between probes.
type state struct {
	down     bool
	failures int
	since    time.Time
	reason   string
}

// update records r and returns an event when the target goes down (after
// threshold consecutive failures) or comes back.
func (st *state) update(r Result, threshold int) (Event, bool) {
	if !r.OK {
		if st.failures == 0 {
			st.since = r.Time
		}
		st.failures++
		st.reason = r.Reason
		if st.down || st.failures < threshold {
			return Event{}, false
		}
		st.down = true
		return st.event(Failure, r), true
	}
	was := *st
	*st = state{}
	if !was.down {
		return Event{}, false
	}
	r.Reason = was.reason
	return was.event(Recovery, r), true
}

func (st *state) event(t EventType, r Result) Event {
	return Event{Event: t, Result: r, Failures: st.failures, DownSince: st.since,
		DownSeconds: r.Time.Sub(st.since).Seconds()}
}
