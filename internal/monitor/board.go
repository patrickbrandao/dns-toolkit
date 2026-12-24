package monitor

import (
	"sync"

	"dnstoolkit/internal/sensor"
)

// Health summarizes a target or a whole sensor.
type Health string

const (
	HealthOK      Health = "ok"
	HealthWaiting Health = "waiting" // no result yet
	HealthFailing Health = "failing" // failing, still below the sensor's threshold
	HealthDown    Health = "down"    // failure reported
)

// severity orders health from best to worst.
var severity = map[Health]int{HealthOK: 0, HealthWaiting: 1, HealthFailing: 2, HealthDown: 3}

// TargetStatus is the current situation of one target.
type TargetStatus struct {
	Target string  `json:"target"`
	Health Health  `json:"health"`
	Last   *Result `json:"last,omitempty"` // nil while waiting
}

// SensorStatus is the current situation of a sensor: the worst of its targets.
type SensorStatus struct {
	Sensor  sensor.Sensor  `json:"sensor"`
	Health  Health         `json:"health"`
	Targets []TargetStatus `json:"targets"`
}

// maxEvents is how many events a Board remembers.
const maxEvents = 500

// Board keeps the latest result of every target and the recent events, for
// programs that show the current situation. It is safe for concurrent use.
type Board struct {
	mu     sync.Mutex
	last   map[boardKey]Result
	down   map[boardKey]bool
	events []Event // newest first
}

type boardKey struct{ sensor, target string }

func NewBoard() *Board {
	return &Board{last: map[boardKey]Result{}, down: map[boardKey]bool{}}
}

// Result records r. Use it as, or from, an OnResult callback.
func (b *Board) Result(r Result) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.last[boardKey{r.Sensor, r.Target}] = r
}

// Event records ev. Use it as, or from, an OnEvent callback.
func (b *Board) Event(ev Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.down[boardKey{ev.Sensor, ev.Target}] = ev.Event == Failure
	b.events = append([]Event{ev}, b.events[:min(len(b.events), maxEvents-1)]...)
}

// Forget drops the results of a sensor that was removed or changed. Its events
// stay in the history.
func (b *Board) Forget(sensor string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.last {
		if k.sensor == sensor {
			delete(b.last, k)
		}
	}
	for k := range b.down {
		if k.sensor == sensor {
			delete(b.down, k)
		}
	}
}

// Status describes sensors, which must have been normalized, in their order.
func (b *Board) Status(sensors []sensor.Sensor) []SensorStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]SensorStatus, 0, len(sensors))
	for _, s := range sensors {
		st := SensorStatus{Sensor: s, Health: HealthOK}
		for _, target := range s.Targets() {
			k := boardKey{s.Name, target}
			t := TargetStatus{Target: target, Health: HealthWaiting}
			if r, ok := b.last[k]; ok {
				t.Last = &r
				switch {
				case b.down[k]:
					t.Health = HealthDown
				case !r.OK:
					t.Health = HealthFailing
				default:
					t.Health = HealthOK
				}
			}
			if severity[t.Health] > severity[st.Health] {
				st.Health = t.Health
			}
			st.Targets = append(st.Targets, t)
		}
		out = append(out, st)
	}
	return out
}

// Events returns up to limit recent events, newest first.
func (b *Board) Events(limit int) []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Event{}, b.events[:min(len(b.events), limit)]...)
}
