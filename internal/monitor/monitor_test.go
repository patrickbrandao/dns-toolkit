package monitor

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/sensor"
)

func TestStateThresholdAndRecovery(t *testing.T) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	st := &state{}
	step := func(ok bool) (Event, bool) {
		at = at.Add(10 * time.Second)
		r := Result{Time: at, OK: ok}
		if !ok {
			r.Reason = "timeout"
		}
		return st.update(r, 2)
	}
	// ok, one blip, ok: nothing to report.
	for _, ok := range []bool{true, false, true, false} {
		if ev, fired := step(ok); fired {
			t.Fatalf("unexpected event %+v", ev)
		}
	}
	ev, fired := step(false)
	if !fired || ev.Event != Failure || ev.Failures != 2 || ev.DownSeconds != 10 {
		t.Fatalf("want a failure event, got %v %+v", fired, ev)
	}
	if _, fired := step(false); fired {
		t.Fatal("failure reported twice")
	}
	ev, fired = step(true)
	if !fired || ev.Event != Recovery || ev.DownSeconds != 30 || ev.Reason != "timeout" || !ev.OK {
		t.Fatalf("want a recovery event, got %v %+v", fired, ev)
	}
	if _, fired := step(true); fired {
		t.Fatal("recovery reported twice")
	}
}

func TestRunReportsFailureAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n atomic.Int32
	var events []Event
	m := &Monitor{
		Sensors: []sensor.Sensor{{Name: "s", Kind: sensor.Recursive, Names: []string{"a"},
			Interval: sensor.Duration(time.Millisecond), Failures: 2}},
		OnEvent: func(ev Event) {
			if events = append(events, ev); len(events) == 2 {
				cancel()
			}
		},
		probe: func(s sensor.Sensor, target string) Result {
			i := n.Add(1)
			return Result{Time: time.Now(), Sensor: s.Name, Target: target, OK: i < 3 || i > 6, Reason: "x"}
		},
	}
	m.Run(ctx)
	if len(events) != 2 || events[0].Event != Failure || events[1].Event != Recovery {
		t.Fatalf("unexpected events %+v", events)
	}
}

func startMock(t *testing.T) (*mockdns.Server, func(kind sensor.Kind, transport, target string) sensor.Sensor) {
	t.Helper()
	srv, err := mockdns.Start(mockdns.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	addr := map[string]string{"udp": srv.UDPAddr, "tcp": srv.TCPAddr, "dot": srv.DoTAddr, "doh": srv.DoHAddr}
	return srv, func(kind sensor.Kind, transport, target string) sensor.Sensor {
		host, portStr, _ := net.SplitHostPort(addr[transport])
		port, _ := strconv.Atoi(portStr)
		s := sensor.Sensor{Name: "mock", Kind: kind, Server: host, Port: port, Transport: transport, Insecure: true}
		if kind == sensor.Recursive {
			s.Names = []string{target}
		} else {
			s.Domains = []string{target}
		}
		c := sensor.Config{Sensors: []sensor.Sensor{s}}
		if err := c.Normalize(); err != nil {
			t.Fatal(err)
		}
		return c.Sensors[0]
	}
}

func TestProbeAgainstMock(t *testing.T) {
	_, mk := startMock(t)
	for _, tr := range client.Transports {
		for _, kind := range []sensor.Kind{sensor.Recursive, sensor.Authoritative} {
			r := Probe(mk(kind, tr, "example.test"), "example.test")
			if !r.OK || r.LatencyMS <= 0 {
				t.Errorf("%s over %s: %+v", kind, tr, r)
			}
			if kind == sensor.Authoritative && r.Serial != 2024010101 {
				t.Errorf("serial = %d", r.Serial)
			}
		}
	}

	fail := func(s sensor.Sensor, target, want string) {
		t.Helper()
		if r := Probe(s, target); r.OK || !strings.Contains(r.Reason, want) {
			t.Errorf("want failure containing %q, got %+v", want, r)
		}
	}
	fail(mk(sensor.Recursive, "udp", "nope.example.test"), "nope.example.test", "NXDOMAIN")
	fail(mk(sensor.Authoritative, "udp", "other.test"), "other.test", "REFUSED")
	fail(mk(sensor.Authoritative, "udp", "www.example.test"), "www.example.test", "no SOA")

	s := mk(sensor.Recursive, "udp", "example.test")
	s.Expect = []string{"192.0.2.10"}
	if r := Probe(s, "example.test"); !r.OK {
		t.Errorf("expected value rejected: %+v", r)
	}
	six := mk(sensor.Recursive, "udp", "example.test")
	six.Record, six.Expect = "AAAA", []string{"2001:0db8:0::10"}
	if r := Probe(six, "example.test"); !r.OK {
		t.Errorf("another way to write the address: %+v", r)
	}
	s.ExpectExact = true
	if r := Probe(s, "example.test"); !r.OK {
		t.Errorf("the only value, as expected: %+v", r)
	}
	txt := mk(sensor.Recursive, "udp", "example.test")
	txt.Record, txt.Expect = "TXT", []string{"v=spf1 -all"}
	if r := Probe(txt, "example.test"); !r.OK {
		t.Errorf("one more value is no failure by default: %+v", r)
	}
	txt.ExpectExact = true
	fail(txt, "example.test", "is in the answer and was not expected")
	s.Expect, s.ExpectExact = []string{"192.0.2.99"}, false
	fail(s, "example.test", "192.0.2.99")
	s.Expect, s.MaxLatency = nil, 1
	fail(s, "example.test", "exceeds")
	s.MaxLatency, s.Record = 0, "SRV"
	fail(s, "example.test", "no SRV record")
	s.Record, s.Port = "TXT", mk(sensor.Recursive, "udp", "example.test").Port
	if r := Probe(s, "example.test"); !r.OK { // 1469 bytes: needs the TCP retry
		t.Errorf("large answer: %+v", r)
	}
}

// The sensor watches its server, wherever the name in the URL points to.
func TestDoHURLKeepsToTheServer(t *testing.T) {
	_, mk := startMock(t)
	s := mk(sensor.Recursive, "doh", "example.test")
	s.DoHURL = "https://doh.invalid:" + strconv.Itoa(s.Port) + "/dns-query"
	if r := Probe(s, "example.test"); !r.OK {
		t.Errorf("a name that does not resolve: %+v", r)
	}
	s.DoHURL = client.DoHURL(s.Server, s.Port)
	s.Server, s.Timeout = "127.0.0.2", sensor.Duration(300*time.Millisecond) // nobody listens there
	if r := Probe(s, "example.test"); r.OK {
		t.Errorf("another server answered for %s", s.Server)
	}
}

// A continuous monitor must not accumulate idle DoH connections.
func TestDoHProbesDoNotLeak(t *testing.T) {
	_, mk := startMock(t)
	s := mk(sensor.Recursive, "doh", "example.test")
	Probe(s, "example.test")
	before := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		if r := Probe(s, "example.test"); !r.OK {
			t.Fatal(r.Reason)
		}
	}
	var after int
	for i := 0; i < 50; i++ {
		if after = runtime.NumGoroutine(); after < before+10 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("goroutines grew from %d to %d after 30 probes", before, after)
}

func TestEvaluateRequiresFlags(t *testing.T) {
	answer := func(flags uint16) *dnsmsg.Message {
		return &dnsmsg.Message{Flags: dnsmsg.FlagQR | flags,
			Questions: []dnsmsg.Question{{Name: "a.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN}}}
	}
	rec := sensor.Sensor{Kind: sensor.Recursive, Record: "A"}
	if got := evaluate(rec, "a.test", answer(0), 0); !strings.Contains(got, "RA=0") {
		t.Errorf("RA=0 accepted: %q", got)
	}
	m := answer(dnsmsg.FlagRA)
	m.Questions[0].Type = dnsmsg.TypeSOA
	if got := evaluate(sensor.Sensor{Kind: sensor.Authoritative}, "a.test", m, 0); !strings.Contains(got, "AA=0") {
		t.Errorf("AA=0 accepted: %q", got)
	}
}

func TestRunOnceKeepsOrder(t *testing.T) {
	var sensors []sensor.Sensor
	for i := 0; i < 5; i++ {
		s := sensor.Sensor{Name: strconv.Itoa(i), Kind: sensor.Recursive}
		for j := 0; j < 20; j++ {
			s.Names = append(s.Names, strconv.Itoa(j))
		}
		sensors = append(sensors, s)
	}
	m := &Monitor{Sensors: sensors, probe: func(s sensor.Sensor, target string) Result {
		return Result{Sensor: s.Name, Target: target, OK: true}
	}}
	got := m.RunOnce(context.Background())
	if len(got) != 100 {
		t.Fatalf("%d results, want 100", len(got))
	}
	for i, r := range got {
		if r.Sensor != strconv.Itoa(i/20) || r.Target != strconv.Itoa(i%20) {
			t.Fatalf("result %d out of order: %+v", i, r)
		}
	}
}

// A server without EDNS refuses it (RFC 6891 section 7), and is not down.
func TestServerWithoutEDNS(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Faults: mockdns.Faults{RejectEDNS: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	probe := func(addr string, kind sensor.Kind, timeout time.Duration) Result {
		host, portStr, _ := net.SplitHostPort(addr)
		port, _ := strconv.Atoi(portStr)
		return Probe(sensor.Sensor{Name: "x", Kind: kind, Server: host, Port: port, Transport: "udp", Record: "A", Timeout: sensor.Duration(timeout)}, "example.test")
	}
	for _, kind := range []sensor.Kind{sensor.Recursive, sensor.Authoritative} {
		if r := probe(srv.UDPAddr, kind, 3*time.Second); !r.OK || !r.NoEDNS || r.LatencyMS <= 0 {
			t.Errorf("%s: %+v", kind, r)
		}
	}
	// Silence does not prove that EDNS is the reason: it fails, after one wait.
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	r := probe(silent.LocalAddr().String(), sensor.Recursive, 100*time.Millisecond)
	if r.OK || r.NoEDNS || !strings.Contains(r.Reason, "timeout") {
		t.Errorf("silent: %+v", r)
	}
	buf, queries := make([]byte, 512), 0
	for ; ; queries++ {
		_ = silent.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if _, _, err := silent.ReadFrom(buf); err != nil {
			break
		}
	}
	if queries != 1 {
		t.Errorf("%d queries to a silent server", queries)
	}
}
