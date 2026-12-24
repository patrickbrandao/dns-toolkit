package monitor

import (
	"strconv"
	"testing"

	"dnstoolkit/internal/sensor"
)

func TestBoardHealth(t *testing.T) {
	b := NewBoard()
	sensors := []sensor.Sensor{{Name: "s", Kind: sensor.Recursive, Names: []string{"a", "b"}}}
	check := func(sensorHealth, a, bHealth Health) {
		t.Helper()
		st := b.Status(sensors)[0]
		if st.Health != sensorHealth || st.Targets[0].Health != a || st.Targets[1].Health != bHealth {
			t.Errorf("got %s (%s, %s), want %s (%s, %s)", st.Health, st.Targets[0].Health, st.Targets[1].Health, sensorHealth, a, bHealth)
		}
	}
	check(HealthWaiting, HealthWaiting, HealthWaiting)
	if b.Status(sensors)[0].Targets[0].Last != nil {
		t.Error("a waiting target has a result")
	}
	ok, bad := Result{Sensor: "s", Target: "a", OK: true}, Result{Sensor: "s", Target: "b"}
	b.Result(ok)
	check(HealthWaiting, HealthOK, HealthWaiting)
	b.Result(bad)
	check(HealthFailing, HealthOK, HealthFailing)
	b.Event(Event{Event: Failure, Result: bad})
	check(HealthDown, HealthOK, HealthDown)
	bad.OK = true
	b.Result(bad)
	b.Event(Event{Event: Recovery, Result: bad})
	check(HealthOK, HealthOK, HealthOK)
	b.Forget("s")
	check(HealthWaiting, HealthWaiting, HealthWaiting)
	if len(b.Events(10)) != 2 {
		t.Error("Forget dropped the history")
	}
}

func TestBoardLimitsEvents(t *testing.T) {
	b := NewBoard()
	for i := 0; i < maxEvents+5; i++ {
		b.Event(Event{Event: Failure, Result: Result{Target: strconv.Itoa(i)}})
	}
	if ev := b.Events(maxEvents * 2); len(ev) != maxEvents || ev[0].Target != strconv.Itoa(maxEvents+4) {
		t.Errorf("%d events, newest %s", len(ev), ev[0].Target)
	}
	if ev := b.Events(3); len(ev) != 3 {
		t.Errorf("%d events, want 3", len(ev))
	}
}
