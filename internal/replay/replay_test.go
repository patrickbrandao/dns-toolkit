package replay

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/capture"
	"dnstoolkit/internal/capture/capturetest"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/pool"
)

const zone = "@ SOA ns.a.test h.a.test 1 2 1 9 1\n@ NS ns.a.test\nwww.a.test A 192.0.2.1\nsub.a.test NS ns.sub.a.test\nns.sub.a.test A 192.0.2.5"

func authority(t *testing.T, records string) *mockdns.Authority {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "a.test", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// pair builds a query, and the answer of the authority to it.
func pair(t *testing.T, a *mockdns.Authority, spec client.QuerySpec, change func(q, r *dnsmsg.Message)) (query, resp []byte) {
	t.Helper()
	raw, _, err := client.BuildQuery(spec)
	if err != nil {
		t.Fatal(err)
	}
	q, err := dnsmsg.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	r := a.Handle(q)
	if change != nil {
		change(q, r)
	}
	if raw, err = q.Pack(); err != nil {
		t.Fatal(err)
	}
	if resp, err = r.Pack(); err != nil {
		t.Fatal(err)
	}
	return raw, resp
}

func read(t *testing.T, packets []capturetest.Packet, server string) *Reader {
	t.Helper()
	r := &Reader{}
	if server != "" {
		r.Server = netip.MustParsePrefix(server)
	}
	if _, err := capture.Read(bytes.NewReader(capturetest.Pcap(time.Unix(1700000000, 0), packets...)), []uint16{53}, r.See); err != nil {
		t.Fatal(err)
	}
	return r
}

func opcode(code uint16) func(q, r *dnsmsg.Message) {
	return func(q, r *dnsmsg.Message) { q.Flags |= code << 11; r.Flags |= code << 11 }
}

// Only plain queries may leave the capture.
func TestWhatIsNeverSent(t *testing.T) {
	a := authority(t, zone)
	var packets []capturetest.Packet
	add := func(spec client.QuerySpec, change func(q, r *dnsmsg.Message)) {
		q, r := pair(t, a, spec, change)
		packets = capturetest.Ask(packets, q, r)
	}
	www := client.QuerySpec{Name: "www.a.test", Type: dnsmsg.TypeA}
	add(www, opcode(5))                                               // UPDATE
	add(www, opcode(4))                                               // NOTIFY
	add(www, opcode(1))                                               // IQUERY
	add(client.QuerySpec{Name: "a.test", Type: dnsmsg.TypeAXFR}, nil) // transfers
	add(client.QuerySpec{Name: "a.test", Type: dnsmsg.TypeIXFR}, nil)
	add(client.QuerySpec{Name: "a.test", Type: 249}, nil) // TKEY
	add(client.QuerySpec{Name: "version.bind", Type: dnsmsg.TypeTXT, Class: 3}, nil)
	add(www, func(q, _ *dnsmsg.Message) { q.Questions = append(q.Questions, q.Questions[0]) })
	add(www, func(q, _ *dnsmsg.Message) {
		q.Additionals = append(q.Additionals, dnsmsg.RR{Name: "key.", Type: dnsmsg.TypeTSIG, Class: 255, Data: []byte{0}})
	})
	add(client.QuerySpec{Name: "www.a.test", Type: dnsmsg.TypeA, EDNS: true, Version: 1}, nil)
	packets = append(packets, capturetest.Packet{Src: capturetest.Client, Dst: capturetest.Server, Payload: []byte("not DNS")})
	r := read(t, packets, "")
	if queries, _, _ := r.Plan(MaxQueries, false); len(queries) != 0 || r.Queries != 0 || r.Responses != 0 {
		t.Errorf("%d queries to send, %+v", len(queries), r.Counters)
	}
	want := Counters{NotQueries: 3, Transfers: 3, Signed: 1, Unusual: 3, Unreadable: 1, Unpaired: 10}
	if r.Counters != want {
		t.Errorf("counters %+v, want %+v", r.Counters, want)
	}
}

func TestReader(t *testing.T) {
	a, other := authority(t, zone), authority(t, strings.Replace(zone, "192.0.2.1", "192.0.2.9", 1))
	var packets []capturetest.Packet
	ask := func(a *mockdns.Authority, spec client.QuerySpec, change func(q, r *dnsmsg.Message)) {
		q, r := pair(t, a, spec, change)
		packets = capturetest.Ask(packets, q, r)
	}
	www := client.QuerySpec{Name: "WWW.a.test", Type: dnsmsg.TypeA, RD: true, EDNS: true, UDPSize: 4096,
		Options: []dnsmsg.EDNSOption{{Code: 10, Data: []byte("12345678")}}}
	ask(a, www, nil)
	ask(other, www, nil) // the answer changed in the capture
	ask(a, client.QuerySpec{Name: "www.a.test", Type: dnsmsg.TypeA, CD: true, AD: true}, nil)
	ask(a, client.QuerySpec{Name: "x.sub.a.test", Type: dnsmsg.TypeA}, nil)                                                // referral
	ask(a, client.QuerySpec{Name: "a.test", Type: dnsmsg.TypeNS}, func(_, r *dnsmsg.Message) { r.Flags |= dnsmsg.FlagTC }) // cut
	q, _ := pair(t, a, client.QuerySpec{Name: "a.test", Type: dnsmsg.TypeSOA}, nil)
	packets = capturetest.Ask(packets, q, nil)

	r := read(t, packets, "")
	queries, over, unanswered := r.Plan(10, true)
	if len(queries) != 3 || over != 0 || unanswered != 2 || r.Queries != 6 || r.Truncated != 1 || r.NoOptions != 2 {
		t.Fatalf("%d queries, over %d, unanswered %d, %+v", len(queries), over, unanswered, r.Counters)
	}
	first := queries[0]
	if first.Name != "www.a.test" || first.Form != "RD EDNS=4096" || first.Count != 2 || !first.Varied ||
		first.Recorded.Records[0].Data != "192.0.2.9" || len(first.spec.Options) != 0 {
		t.Errorf("first query: %+v, %+v", first, first.Recorded)
	}
	if queries[1].Form != "AD CD no EDNS" || queries[1].Varied {
		t.Errorf("second query: %+v", queries[1])
	}
	if ref := queries[2].Recorded.Records; len(ref) != 1 || ref[0].Type != "NS" || ref[0].Data != "ns.sub.a.test" {
		t.Errorf("referral: %+v", ref)
	}
	if queries, over, _ := r.Plan(1, false); len(queries) != 1 || over != 4 {
		t.Errorf("limit: %d queries, %d over", len(queries), over)
	}
	if r := read(t, packets, "198.51.100.0/24"); r.Queries != 6 {
		t.Errorf("server of the capture: %+v", r.Counters)
	}
	if r := read(t, packets, "192.0.2.1/32"); r.Queries != 0 { // it is the client
		t.Errorf("another server: %+v", r.Counters)
	}
}

func TestLimits(t *testing.T) {
	good := Limits{Queries: 10, QPS: 100, Duration: time.Minute, Parallel: 2}
	if err := good.Validate(); err != nil {
		t.Error(err)
	}
	for _, change := range []func(*Limits){
		func(l *Limits) { l.Queries = 0 }, func(l *Limits) { l.Queries = MaxQueries + 1 }, func(l *Limits) { l.QPS = 0 },
		func(l *Limits) { l.QPS = MaxQPS + 1 }, func(l *Limits) { l.Duration = 0 }, func(l *Limits) { l.Duration = MaxDuration + 1 },
		func(l *Limits) { l.Parallel = 0 }, func(l *Limits) { l.Parallel = MaxParallel + 1 },
	} {
		l := good
		change(&l)
		if _, _, err := Run(context.Background(), []answer.Server{{}}, []*Query{{}}, l); err == nil {
			t.Errorf("%+v was accepted", l)
		}
	}
}

func TestRunRateAndDuration(t *testing.T) {
	a := authority(t, zone)
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	srv, err := answer.ParseServer(s.UDPAddr, time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	queries := make([]*Query, 21)
	for i := range queries {
		queries[i] = &Query{spec: client.QuerySpec{Name: "www.a.test", Type: dnsmsg.TypeA}}
	}
	start := time.Now()
	answers, sent, err := Run(context.Background(), []answer.Server{srv, srv}, queries, Limits{Queries: 21, QPS: 100, Duration: time.Minute, Parallel: 4})
	if took := time.Since(start); err != nil || sent != 21 || took < 190*time.Millisecond {
		t.Errorf("%d sent in %s, %v", sent, took, err)
	}
	for _, byServer := range answers {
		for i, a := range byServer {
			if a.Error != "" || a.Rcode != "NOERROR" || len(a.Records) != 1 {
				t.Errorf("answer %d: %+v", i, a)
			}
		}
	}
	if _, sent, _ = Run(context.Background(), []answer.Server{srv}, queries, Limits{Queries: 21, QPS: 10, Duration: 250 * time.Millisecond, Parallel: 4}); sent < 1 || sent > 4 {
		t.Errorf("%d sent in 250 ms at 10 per second", sent)
	}
}

// The end of the time may come just as a query was about to be sent.
func TestRunAlwaysEnds(t *testing.T) {
	queries := make([]*Query, 50)
	for i := range queries {
		queries[i] = &Query{spec: client.QuerySpec{Name: strings.Repeat("a", 64), Type: dnsmsg.TypeA}} // too long to be sent
	}
	srv, err := answer.ParseServer("127.0.0.1:9", time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool)
	go func() {
		pool.Run(20000, 64, func(int) {
			_, _, _ = Run(context.Background(), []answer.Server{srv}, queries, Limits{Queries: 50, QPS: 1000, Duration: 3 * time.Millisecond, Parallel: 4})
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("a run did not end")
	}
}
