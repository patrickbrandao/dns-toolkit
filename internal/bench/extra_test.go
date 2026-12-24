package bench

import (
	"context"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/tsig"
)

func labZone(t *testing.T) *mockdns.Authority {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test",
		Records: "@ SOA ns.a.test h.a.test 1 2 1 9 1\n@ NS ns.a.test\nwww.a.test A 192.0.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	a.Update = true
	return a
}

func udpAddr(s *mockdns.Server) string { return s.UDPAddr }

func TestUpdates(t *testing.T) {
	key, err := tsig.ParseKey("k.test:c2VjcmV0c2VjcmV0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	names := map[string]bool{}
	a := labZone(t)
	handler := func(q *dnsmsg.Message) *dnsmsg.Message {
		mu.Lock()
		for _, rr := range q.Authorities {
			names[rr.Name] = true
		}
		mu.Unlock()
		return a.Handle(q)
	}
	r := runMock(t, mockdns.Options{UDP: true, TCP: true, TSIG: key, Handler: handler}, udpAddr, func(c *Config) {
		c.UpdateZone, c.Key, c.Questions = "a.test", key, nil
	})
	if r.Answered != r.Sent || r.Sent == 0 || r.Rcodes["NOERROR"] != r.Sent || r.Leftover != "" {
		t.Errorf("%+v", r)
	}
	if len(names) != updateNames {
		t.Errorf("wrote to %d names", len(names))
	}
	for n := range names {
		m, err := dnsmsg.NewQuery(1, n, dnsmsg.TypeTXT)
		if err != nil {
			t.Fatal(err)
		}
		if resp := a.Handle(m); !strings.Contains(n, "._dns-bench-") || len(resp.Answers) != 0 || resp.Rcode() != dnsmsg.RcodeNXDomain {
			t.Errorf("%s was left behind", n)
		}
	}
	// A server that refuses does answer, and says so about the removal too.
	r = runMock(t, mockdns.Options{UDP: true, TCP: true}, udpAddr, func(c *Config) { c.UpdateZone = "a.test" })
	if r.Rcodes["NOERROR"] != 0 || r.Leftover == "" {
		t.Errorf("refused: %+v", r)
	}
}

func TestQueryOptions(t *testing.T) {
	var mu sync.Mutex
	var edns, do int
	a := labZone(t)
	handler := func(q *dnsmsg.Message) *dnsmsg.Message {
		if opt, ok := q.OPT(); ok {
			info, _ := dnsmsg.ParseOPT(opt)
			mu.Lock()
			edns++
			if info.DO {
				do++
			}
			mu.Unlock()
		}
		return a.Handle(q)
	}
	ask := func(change func(*Config)) {
		edns, do = 0, 0
		if r := runMock(t, mockdns.Options{UDP: true, Handler: handler}, udpAddr, func(c *Config) {
			c.Duration = 100 * time.Millisecond
			c.Questions = []answer.Question{{Name: "www.a.test", Type: "A"}}
			change(c)
		}); r.Answered != 10 {
			t.Errorf("%+v", r)
		}
	}
	if ask(func(c *Config) { c.NoEDNS = true }); edns != 0 {
		t.Errorf("%d with EDNS", edns)
	}
	if ask(func(c *Config) { c.DO = true }); edns != 10 || do != 10 {
		t.Errorf("%d with EDNS, %d with DO", edns, do)
	}
}

func TestRamp(t *testing.T) {
	ramp := func(handler func(*dnsmsg.Message) *dnsmsg.Message) RampResult {
		t.Helper()
		srv, err := mockdns.Start(mockdns.Options{UDP: true, Handler: handler})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Stop()
		server, _ := answer.ParseServer(srv.UDPAddr, 500*time.Millisecond, false)
		res, err := Ramp(context.Background(), Config{Server: server, QPS: 80, Duration: time.Second, InFlight: 100,
			Questions: []answer.Question{{Name: "www.a.test", Type: "A"}}}, 4, 10, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	a := labZone(t)
	if r := ramp(a.Handle); r.HeldQPS != 80 || len(r.Steps) != 4 || r.Stopped != "" || r.Steps[0].TargetQPS != 20 || r.MaxAnsweredQPS < 20 {
		t.Errorf("fast server: %+v", r)
	}
	// Stops answering after the first step, which has 5 queries.
	var mu sync.Mutex
	n := 0
	r := ramp(func(q *dnsmsg.Message) *dnsmsg.Message {
		mu.Lock()
		defer mu.Unlock()
		if n++; n > 5 {
			return q // not an answer
		}
		return a.Handle(q)
	})
	if r.HeldQPS != 20 || len(r.Steps) != 2 || r.Stopped == "" || r.OwnLimit {
		t.Errorf("server that stops: %+v", r)
	}
	if _, err := Ramp(context.Background(), Config{QPS: MaxQPS + 1}, 4, 1, nil); err == nil {
		t.Error("the limits do not hold in a ramp")
	}
}

func TestStdDev(t *testing.T) {
	var h histogram
	for _, ms := range []int{2, 4, 4, 4, 5, 5, 7, 9} {
		h.add(time.Duration(ms) * time.Millisecond)
	}
	if s := h.summary().StdDev; math.Abs(s-2) > 0.001 {
		t.Errorf("%v, want 2", s)
	}
}
