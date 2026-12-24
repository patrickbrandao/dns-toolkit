package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/monitor"
	"dnstoolkit/internal/monitorconf"
	"dnstoolkit/internal/notify"
	"dnstoolkit/internal/sensor"
)

func testEngine(t *testing.T) *engine {
	t.Helper()
	e, err := newEngine(filepath.Join(t.TempDir(), "conf", "monitor.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.close)
	return e
}

func startMock(t *testing.T, port int) (srv *mockdns.Server, host string, mockPort int) {
	t.Helper()
	srv, err := mockdns.Start(mockdns.Options{UDP: true, UDPPort: port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	h, p, _ := net.SplitHostPort(srv.UDPAddr)
	mockPort, _ = strconv.Atoi(p)
	return srv, h, mockPort
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestEngineDetectsFailureAndRecovery(t *testing.T) {
	srv, host, port := startMock(t, 0)
	e := testEngine(t)
	log := filepath.Join(t.TempDir(), "events.jsonl")
	if err := e.setNotify(notify.Config{JSONL: log}); err != nil {
		t.Fatal(err)
	}
	e.start()
	s := sensor.Sensor{Name: "ns1", Kind: sensor.Authoritative, Server: host, Port: port,
		Domains: []string{"example.test"}, Interval: sensor.Duration(time.Second),
		Timeout: sensor.Duration(200 * time.Millisecond), Failures: 1}
	if err := e.saveSensor("", s); err != nil {
		t.Fatal(err)
	}
	stateIs := func(want monitor.Health) func() bool {
		return func() bool { return e.snapshot().Sensors[0].Health == want }
	}
	waitFor(t, "the first answer", stateIs(monitor.HealthOK))
	srv.Stop()
	waitFor(t, "the failure", stateIs(monitor.HealthDown))
	startMock(t, port)
	waitFor(t, "the recovery", stateIs(monitor.HealthOK))

	ev := e.snapshot().Events
	if len(ev) != 2 || ev[0].Event != monitor.Recovery || ev[1].Event != monitor.Failure {
		t.Errorf("events = %+v, want a recovery and then the failure", ev)
	}
	waitFor(t, "both events in the file", func() bool {
		b, _ := os.ReadFile(log)
		return strings.Count(string(b), "\n") == 2
	})
}

func TestEngineSavesOnlyValidChanges(t *testing.T) {
	e := testEngine(t)
	a := sensor.Sensor{Name: "a", Kind: sensor.Recursive, Server: "192.0.2.1", Names: []string{"x.test"}}
	b := a
	b.Name = "b"
	for _, s := range []sensor.Sensor{a, b} {
		if err := e.saveSensor("", s); err != nil {
			t.Fatal(err)
		}
	}
	names := func() string {
		t.Helper()
		cfg, err := monitorconf.Load(e.path)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, s := range cfg.Sensors {
			if s.Interval != 0 {
				t.Errorf("default written to the file: %+v", s)
			}
			out = append(out, s.Name)
		}
		return strings.Join(out, " ")
	}
	if err := e.saveSensor("b", a); err == nil { // rename to an existing name
		t.Error("duplicate name accepted")
	}
	if got := names(); got != "a b" || len(e.snapshot().Sensors) != 2 {
		t.Errorf("rejected edit changed the sensors: %q", got)
	}
	b.Name = "c"
	if err := e.saveSensor("b", b); err != nil {
		t.Fatal(err)
	}
	if err := e.removeSensor("a"); err != nil {
		t.Fatal(err)
	}
	if got := names(); got != "c" {
		t.Errorf("file has %q, want c", got)
	}
	if err := e.removeSensor("c"); err != nil { // the last one
		t.Fatal(err)
	}
	if _, err := newEngine(e.path); err != nil {
		t.Errorf("file without sensors rejected: %v", err)
	}
	if err := e.setNotify(notify.Config{JSONL: "relative.jsonl"}); err == nil {
		t.Error("relative path accepted")
	}
}

func TestEngineKeepsUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.json")
	for _, body := range []string{"{broken", `{"sensors":[{"name":"x"}]}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newEngine(path); err == nil {
			t.Errorf("accepted %s", body)
		}
		if b, _ := os.ReadFile(path); string(b) != body {
			t.Errorf("file changed to %s", b)
		}
	}
}

func TestEngineReportsUnusableDestination(t *testing.T) {
	path := filepath.Join(t.TempDir(), "monitor.json")
	cfg := monitorconf.Config{Notify: notify.Config{Webhook: &notify.WebhookConfig{URL: "ftp://x"}}}
	if err := cfg.Save(path); err != nil {
		t.Fatal(err)
	}
	e, err := newEngine(path)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	e.start()
	if p := e.snapshot().Problem; !strings.Contains(p, "webhook") {
		t.Errorf("problem = %q", p)
	}
}

func TestEngineTry(t *testing.T) {
	_, host, port := startMock(t, 0)
	e := testEngine(t)
	s := sensor.Sensor{Name: "x", Kind: sensor.Recursive, Server: host, Port: port, Names: []string{"example.test", "nope.example.test"}}
	res, err := e.try(context.Background(), s)
	if err != nil || len(res) != 2 || !res[0].OK || res[1].OK {
		t.Errorf("results %+v, error %v", res, err)
	}
	if len(e.snapshot().Sensors) != 0 {
		t.Error("the tested sensor was registered")
	}
}
