package monitor

import (
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/sensor"
)

func TestManagerKeepsStateOfUnchangedSensors(t *testing.T) {
	mk := func(name, server string) sensor.Sensor {
		return sensor.Sensor{Name: name, Kind: sensor.Recursive, Server: server, Names: []string{"x"},
			Interval: sensor.Duration(2 * time.Millisecond), Failures: 1}
	}
	var mu sync.Mutex
	failures := map[string]int{} // by server
	results := map[string]int{}
	var stopped []string
	m := NewManager(
		func(r Result) { mu.Lock(); results[r.Server]++; mu.Unlock() },
		func(ev Event) { mu.Lock(); failures[ev.Server]++; mu.Unlock() },
		func(name string) { mu.Lock(); stopped = append(stopped, name); mu.Unlock() })
	m.probe = func(s sensor.Sensor, target string) Result {
		return Result{Time: time.Now(), Sensor: s.Name, Server: s.Server, Target: target, Reason: "down"}
	}
	count := func(from map[string]int, key string) int {
		mu.Lock()
		defer mu.Unlock()
		return from[key]
	}
	waitFor := func(server string, n int) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if count(results, server) >= n {
				return
			}
		}
		t.Fatalf("no results from %s", server)
	}

	m.Apply([]sensor.Sensor{mk("a", "a1"), mk("b", "b1")})
	waitFor("a1", 2)
	waitFor("b1", 2)

	m.Apply([]sensor.Sensor{mk("a", "a1"), mk("b", "b2")}) // only b changed
	old := count(results, "b1")
	waitFor("b2", 2)
	waitFor("a1", count(results, "a1")+2)
	if got := count(results, "b1"); got != old {
		t.Errorf("%d results from the old definition of b after Apply", got-old)
	}
	if a, b := count(failures, "a1"), count(failures, "b2"); a != 1 || b != 1 {
		t.Errorf("failure events: a=%d b2=%d, want 1 and 1", a, b)
	}

	mu.Lock()
	if len(stopped) != 1 || stopped[0] != "b" {
		t.Errorf("stopped = %v, want [b]", stopped)
	}
	mu.Unlock()

	m.Stop()
	total := count(results, "a1") + count(results, "b2")
	time.Sleep(20 * time.Millisecond)
	if got := count(results, "a1") + count(results, "b2"); got != total {
		t.Error("results after Stop")
	}
}
