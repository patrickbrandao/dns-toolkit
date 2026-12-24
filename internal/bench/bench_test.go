package bench

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

func TestIsLocal(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "192.168.0.1": true, "172.31.0.1": true, "169.254.1.1": true,
		"::1": true, "fd00::1": true, "fe80::1": true, "::ffff:10.0.0.1": true,
		"8.8.8.8": false, "::ffff:8.8.8.8": false, "172.32.0.1": false, "100.64.0.1": false,
		"2001:4860:4860::8888": false, "64:ff9b::a00:1": false,
	} {
		if got := IsLocal(netip.MustParseAddr(addr)); got != want {
			t.Errorf("IsLocal(%s) = %v", addr, got)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := Config{Questions: []answer.Question{{Name: "a.test", Type: "A"}}, QPS: 1, Duration: time.Second, InFlight: 1}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no rate": func(c *Config) { c.QPS = 0 }, "too fast": func(c *Config) { c.QPS = MaxQPS + 1 },
		"no duration": func(c *Config) { c.Duration = 0 }, "too long": func(c *Config) { c.Duration = MaxDuration + 1 },
		"no slots": func(c *Config) { c.InFlight = 0 }, "too many": func(c *Config) { c.InFlight = MaxInFlight + 1 },
		"no names": func(c *Config) { c.Questions = nil },
	} {
		c := ok
		change(&c)
		if _, err := Run(context.Background(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHistogram(t *testing.T) {
	last := -1
	for _, us := range []uint64{0, 1, 63, 64, 65, 127, 128, 1000, 123456, 1 << 40} {
		i := bucket(us)
		if i < last || upper(i) < us || float64(upper(i)-us) > 0.02*float64(us)+1 {
			t.Errorf("%d us falls in bucket %d, up to %d", us, i, upper(i))
		}
		last = i
	}
	var h histogram
	for ms := 1; ms <= 100; ms++ {
		h.add(time.Duration(ms) * time.Millisecond)
	}
	s := h.summary()
	for name, v := range map[string][2]float64{"p50": {s.P50, 50}, "p95": {s.P95, 95}, "p99": {s.P99, 99}, "avg": {s.Avg, 50.5}} {
		if math.Abs(v[0]-v[1]) > 0.02*v[1] {
			t.Errorf("%s = %.2f, want about %.2f", name, v[0], v[1])
		}
	}
	if s.Min != 1 || s.Max != 100 {
		t.Errorf("min %v, max %v", s.Min, s.Max)
	}
}

func runMock(t *testing.T, opts mockdns.Options, address func(*mockdns.Server) string, change func(*Config)) Result {
	t.Helper()
	srv, err := mockdns.Start(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	server, err := answer.ParseServer(address(srv), 500*time.Millisecond, true)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Server: server, QPS: 100, Duration: 500 * time.Millisecond, InFlight: 50,
		Questions: []answer.Question{{Name: "example.test", Type: "A"}, {Name: "missing.example.test", Type: "A"}}}
	if change != nil {
		change(&cfg)
	}
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestEveryTransport(t *testing.T) {
	for name, address := range map[string]func(*mockdns.Server) string{
		"udp": func(s *mockdns.Server) string { return s.UDPAddr },
		"tcp": func(s *mockdns.Server) string { return "tcp://" + s.TCPAddr },
		"dot": func(s *mockdns.Server) string { return "dot://" + s.DoTAddr },
		"doh": func(s *mockdns.Server) string { return "https://" + s.DoHAddr + "/dns-query" },
	} {
		t.Run(name, func(t *testing.T) {
			r := runMock(t, mockdns.Options{}, address, nil)
			if r.Sent+r.NotSent != 50 || r.Answered != r.Sent || r.Rcodes["NOERROR"] == 0 || r.Rcodes["NXDOMAIN"] == 0 || r.Latency.P50 <= 0 {
				t.Errorf("%+v", r)
			}
			// Half a second at 100/s; generous, for slow machines.
			if r.Seconds < 0.45 || r.Seconds > 5 {
				t.Errorf("sending took %.2f s", r.Seconds)
			}
		})
	}
}

func TestSilentAndBrokenServers(t *testing.T) {
	udp := func(s *mockdns.Server) string { return s.UDPAddr }
	var seen int64
	r := runMock(t, mockdns.Options{UDP: true, Handler: func(q *dnsmsg.Message) *dnsmsg.Message {
		atomic.AddInt64(&seen, 1)
		time.Sleep(700 * time.Millisecond) // the mock answers UDP one at a time
		return q
	}}, udp, func(c *Config) { c.InFlight = 5; c.Duration = 200 * time.Millisecond })
	if r.Answered != 0 || r.Timeouts != 5 || r.NotSent != 15 || r.LossPercent != 100 {
		t.Errorf("silent server: %+v", r)
	}
	// Echoing the query is not a valid response: QR is not set.
	r = runMock(t, mockdns.Options{UDP: true, Handler: func(q *dnsmsg.Message) *dnsmsg.Message { return q }}, udp, nil)
	if r.Answered != 0 || r.Invalid != r.Sent || r.LastError == "" {
		t.Errorf("echoing server: %+v", r)
	}
	r = runMock(t, mockdns.Options{UDP: true}, func(*mockdns.Server) string { return "tcp://127.0.0.1:1" }, nil)
	if r.NetErrors != r.Sent || r.Sent == 0 {
		t.Errorf("closed port: %+v", r)
	}
}

// A redirect must not send the load to a server that was not checked.
func TestDoHRedirectIsNotFollowed(t *testing.T) {
	var hits int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { atomic.AddInt64(&hits, 1) }))
	defer other.Close()
	first := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer first.Close()
	r := runMock(t, mockdns.Options{UDP: true}, func(*mockdns.Server) string { return first.URL + "/dns-query" }, nil)
	if r.Answered != 0 || r.NetErrors != r.Sent || atomic.LoadInt64(&hits) != 0 {
		t.Errorf("%d queries reached the other server: %+v", hits, r)
	}
}

func TestInterrupt(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	server, _ := answer.ParseServer(srv.UDPAddr, 500*time.Millisecond, false)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	r, err := Run(ctx, Config{Server: server, QPS: 50, Duration: time.Minute, InFlight: 10,
		Questions: []answer.Question{{Name: "example.test", Type: "A"}}})
	if err != nil || !r.Interrupted || r.Answered == 0 || time.Since(start) > 10*time.Second {
		t.Errorf("%+v, %v after %s", r, err, time.Since(start))
	}
}
