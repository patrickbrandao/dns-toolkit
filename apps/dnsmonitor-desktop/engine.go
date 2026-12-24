package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorconf"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
)

const (
	maxEvents  = 500 // kept in memory, newest first
	closeGrace = 3 * time.Second
)

// state summarizes a target or a whole sensor. Higher values are worse.
type state int

const (
	stateOK      state = iota
	stateWaiting       // no result yet
	stateFailing       // failing, still below the sensor's threshold
	stateDown          // failure reported
)

func (s state) String() string {
	return [...]string{"OK", "Aguardando", "Instável", "Falha"}[s]
}

type targetView struct {
	Target string
	State  state
	Last   monitor.Result // zero while waiting
}

type sensorView struct {
	Sensor  sensor.Sensor // with defaults applied
	State   state         // the worst of its targets
	Targets []targetView
}

type targetKey struct{ sensor, target string }

type targetStatus struct {
	last monitor.Result
	down bool
}

// engine owns the configuration file and the monitoring behind the window. It
// knows nothing about the interface. Edits must come from a single goroutine;
// everything else may be called from any.
type engine struct {
	path string
	mgr  *monitor.Manager

	// Set before start. They run on background goroutines.
	onChange func()
	onEvent  func(monitor.Event)

	mu      sync.Mutex
	cfg     monitorconf.Config // as written in the file
	active  []sensor.Sensor    // cfg.Sensors with defaults applied
	status  map[targetKey]targetStatus
	events  []monitor.Event
	problem string // last delivery error

	outMu sync.Mutex // guards out; never held together with mu
	out   *notify.Fanout
}

// newEngine loads path; a missing file is an empty configuration. On any other
// error there is no engine, so an unreadable file is never overwritten.
func newEngine(path string) (*engine, error) {
	cfg, err := monitorconf.Load(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	active, err := normalized(cfg)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	e := &engine{path: path, cfg: cfg, active: active, status: map[targetKey]targetStatus{},
		onChange: func() {}, onEvent: func(monitor.Event) {}}
	e.mgr = monitor.NewManager(e.result, e.event, e.stopped)
	return e, nil
}

// normalized applies the defaults. Unlike the command line, no sensors is fine.
func normalized(cfg monitorconf.Config) ([]sensor.Sensor, error) {
	if len(cfg.Sensors) == 0 {
		return nil, nil
	}
	n, err := cfg.Normalized()
	return n.Sensors, err
}

// start begins monitoring. A destination that cannot be used is reported as a
// problem and does not prevent monitoring.
func (e *engine) start() {
	notifiers, err := e.cfg.Notify.Build()
	if err != nil {
		e.deliveryError("", err)
	}
	e.setOutput(notifiers)
	e.mgr.Apply(e.active)
}

// close stops monitoring and delivers the pending notifications.
func (e *engine) close() {
	e.mgr.Apply(nil)
	e.outMu.Lock()
	out := e.out
	e.out = nil
	e.outMu.Unlock()
	if out != nil {
		out.Close(closeGrace)
	}
}

func (e *engine) setOutput(notifiers []notify.Notifier) {
	out := notify.NewFanout(notifiers, e.deliveryError)
	e.outMu.Lock()
	old := e.out
	e.out = out
	e.outMu.Unlock()
	if old != nil {
		go old.Close(closeGrace)
	}
}

func (e *engine) result(r monitor.Result) {
	e.mu.Lock()
	k := targetKey{r.Sensor, r.Target}
	st := e.status[k]
	st.last = r
	e.status[k] = st
	e.mu.Unlock()
	e.onChange()
}

func (e *engine) event(ev monitor.Event) {
	e.mu.Lock()
	k := targetKey{ev.Sensor, ev.Target}
	st := e.status[k]
	st.down = ev.Event == monitor.Failure
	e.status[k] = st
	e.events = append([]monitor.Event{ev}, e.events[:min(len(e.events), maxEvents-1)]...)
	e.mu.Unlock()

	e.outMu.Lock()
	if e.out != nil {
		e.out.Send(ev)
	}
	e.outMu.Unlock()
	e.onEvent(ev)
	e.onChange()
}

// stopped forgets the results of a sensor that was removed or changed.
func (e *engine) stopped(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for k := range e.status {
		if k.sensor == name {
			delete(e.status, k)
		}
	}
}

func (e *engine) deliveryError(destination string, err error) {
	msg := err.Error()
	if destination != "" {
		msg = destination + ": " + msg
	}
	e.mu.Lock()
	e.problem = msg
	e.mu.Unlock()
	e.onChange()
}

// snapshot is a consistent copy of what the window shows.
type snapshot struct {
	Sensors []sensorView
	Events  []monitor.Event
	Problem string
}

func (e *engine) snapshot() snapshot {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := snapshot{Events: append([]monitor.Event(nil), e.events...), Problem: e.problem}
	for _, s := range e.active {
		v := sensorView{Sensor: s}
		for _, t := range s.Targets() {
			st, seen := e.status[targetKey{s.Name, t}]
			tv := targetView{Target: t, Last: st.last}
			switch {
			case !seen:
				tv.State = stateWaiting
			case st.down:
				tv.State = stateDown
			case !st.last.OK:
				tv.State = stateFailing
			}
			v.State = max(v.State, tv.State)
			v.Targets = append(v.Targets, tv)
		}
		out.Sensors = append(out.Sensors, v)
	}
	return out
}

// sensor returns the definition of a sensor as written in the file.
func (e *engine) sensor(name string) (sensor.Sensor, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, s := range e.cfg.Sensors {
		if s.Name == name {
			return s, true
		}
	}
	return sensor.Sensor{}, false
}

// saveSensor adds s, or replaces the sensor called oldName if it is not empty.
func (e *engine) saveSensor(oldName string, s sensor.Sensor) error {
	list := append([]sensor.Sensor(nil), e.config().Sensors...)
	if oldName == "" {
		return e.setSensors(append(list, s))
	}
	for i := range list {
		if list[i].Name == oldName {
			list[i] = s
			return e.setSensors(list)
		}
	}
	return fmt.Errorf("o sensor %q não existe mais", oldName)
}

func (e *engine) removeSensor(name string) error {
	var list []sensor.Sensor
	for _, s := range e.config().Sensors {
		if s.Name != name {
			list = append(list, s)
		}
	}
	return e.setSensors(list)
}

// setSensors validates, saves and only then applies, so that an error leaves
// both the file and the monitoring as they were.
func (e *engine) setSensors(list []sensor.Sensor) error {
	cfg := e.config()
	cfg.Sensors = list
	active, err := normalized(cfg)
	if err != nil {
		return err
	}
	if err := cfg.Save(e.path); err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg, e.active = cfg, active
	e.mu.Unlock()
	e.mgr.Apply(active) // calls back into e: mu must be free
	return nil
}

func (e *engine) setNotify(n notify.Config) error {
	// A graphical program has no meaningful working directory.
	if n.JSONL != "" && !filepath.IsAbs(n.JSONL) {
		return errors.New("informe o caminho completo do arquivo JSON Lines")
	}
	notifiers, err := n.Build()
	if err != nil {
		return err
	}
	cfg := e.config()
	cfg.Notify = n
	if err := cfg.Save(e.path); err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg, e.problem = cfg, ""
	e.mu.Unlock()
	e.setOutput(notifiers)
	return nil
}

func (e *engine) config() monitorconf.Config {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg
}

// try probes s once with the file's defaults, without saving it.
func (e *engine) try(ctx context.Context, s sensor.Sensor) ([]monitor.Result, error) {
	cfg := e.config()
	cfg.Sensors = []sensor.Sensor{s}
	active, err := normalized(cfg)
	if err != nil {
		return nil, err
	}
	return (&monitor.Monitor{Sensors: active}).RunOnce(ctx), nil
}
