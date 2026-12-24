package monitor

import (
	"context"
	"reflect"
	"sync"

	"dnstoolkit/internal/sensor"
)

// Manager keeps sensors running while the set changes, for programs where the
// user edits sensors. Sensors that did not change keep their state, so an edit
// never repeats the failures of the others.
type Manager struct {
	onResult func(Result)
	onEvent  func(Event)
	onStop   func(string)
	probe    func(sensor.Sensor, string) Result // replaced in tests

	slots   chan struct{}
	mu      sync.Mutex // guards running and serializes callbacks
	running map[string]*runningSensor
	wg      sync.WaitGroup
}

type runningSensor struct {
	sensor sensor.Sensor
	cancel context.CancelFunc
}

// NewManager returns a manager with no sensors. onStop receives the name of a
// sensor that was removed or is about to restart with a new definition. The
// callbacks are never called concurrently and must not call the Manager.
func NewManager(onResult func(Result), onEvent func(Event), onStop func(name string)) *Manager {
	return &Manager{onResult: onResult, onEvent: onEvent, onStop: onStop,
		slots: make(chan struct{}, maxParallel), running: map[string]*runningSensor{}}
}

// Apply makes the running set equal to sensors, which must have been
// normalized. Once it returns, removed and changed sensors no longer produce
// callbacks with their old definition.
func (m *Manager) Apply(sensors []sensor.Sensor) {
	m.mu.Lock()
	defer m.mu.Unlock()
	wanted := map[string]sensor.Sensor{}
	for _, s := range sensors {
		wanted[s.Name] = s
	}
	for name, r := range m.running {
		if s, ok := wanted[name]; !ok || !reflect.DeepEqual(s, r.sensor) {
			r.cancel()
			delete(m.running, name)
			m.onStop(name)
		}
	}
	for name, s := range wanted {
		if m.running[name] == nil {
			m.start(s)
		}
	}
}

func (m *Manager) start(s sensor.Sensor) {
	ctx, cancel := context.WithCancel(context.Background())
	m.running[s.Name] = &runningSensor{sensor: s, cancel: cancel}
	// A probe may finish after its sensor was removed; drop its result.
	guarded := func(call func()) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if ctx.Err() == nil {
			call()
		}
	}
	mon := &Monitor{
		Sensors:  []sensor.Sensor{s},
		OnResult: func(r Result) { guarded(func() { m.onResult(r) }) },
		OnEvent:  func(ev Event) { guarded(func() { m.onEvent(ev) }) },
		probe:    m.probe,
		slots:    m.slots,
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		mon.Run(ctx)
	}()
}

// Stop ends every sensor and waits for the probes in progress.
func (m *Manager) Stop() {
	m.Apply(nil)
	m.wg.Wait()
}
