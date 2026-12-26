package burn

import (
	"context"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/tsig"
)

func TestHistogram(t *testing.T) {
	var h1, h2 Histogram
	for i := 1; i <= 50; i++ {
		h1.Add(time.Duration(i) * time.Millisecond)
	}
	for i := 51; i <= 100; i++ {
		h2.Add(time.Duration(i) * time.Millisecond)
	}
	h1.Merge(&h2)
	if h1.Count() != 100 {
		t.Fatalf("count = %d, want 100", h1.Count())
	}
	s := h1.Summary()
	if s.Min != 1 || s.Max != 100 {
		t.Errorf("min/max = %.2f/%.2f, want 1/100", s.Min, s.Max)
	}
	if s.P50 < 48 || s.P50 > 53 {
		t.Errorf("p50 = %.2f, want ~50", s.P50)
	}
	if s.P95 < 92 || s.P95 > 98 {
		t.Errorf("p95 = %.2f, want ~95", s.P95)
	}
	if s.P99 < 96 || s.P99 > 100 {
		t.Errorf("p99 = %.2f, want ~99", s.P99)
	}
	h1.Reset()
	if h1.Count() != 0 {
		t.Errorf("after reset count = %d", h1.Count())
	}
}

func TestParseTypes(t *testing.T) {
	codes, names, err := ParseTypes("a, aaaa, A, mx")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []string{"A", "AAAA", "MX"}) || len(codes) != 3 {
		t.Fatalf("got %v / %v", codes, names)
	}

	allCodes, allNames, err := ParseTypes("ALL")
	if err != nil {
		t.Fatal(err)
	}
	if len(allCodes) != 16 || !slices.Equal(allNames, AllTypes) {
		t.Fatalf("ALL = %v", allNames)
	}

	legCodes, legNames, err := ParseTypes("LEGACY")
	if err != nil {
		t.Fatal(err)
	}
	if len(legCodes) != 16 || !slices.Equal(legNames, LegacyAllTypes) {
		t.Fatalf("LEGACY = %v", legNames)
	}

	if _, _, err := ParseTypes("NO_SUCH_TYPE"); err == nil {
		t.Error("expected error for unknown type")
	}
}

func TestParseEntriesPrefixesAndShard(t *testing.T) {
	defTypes, _, _ := ParseTypes("A")
	entries, err := ParseEntries([]string{
		"# comment",
		"  ",
		"example.test\r",
		"sub.example.test A,MX # inline comment",
		"EXAMPLE.TEST", // duplicate
		"third.test",
		"fourth.test",
	}, defTypes)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(entries))
	}
	if entries[1].Name != "sub.example.test" || len(entries[1].Types) != 2 {
		t.Fatalf("entry[1] = %+v", entries[1])
	}

	// Verify sharding partitions cleanly with zero overlap.
	var got []string
	for shardIdx := 1; shardIdx <= 2; shardIdx++ {
		p := &Plan{
			Entries:      slices.Clone(entries),
			DefaultTypes: defTypes,
			Types:        []string{"A"},
			ShardIndex:   shardIdx,
			ShardTotal:   2,
		}
		if err := p.Compile(); err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Entries {
			got = append(got, e.Name)
		}
	}
	if len(got) != 4 {
		t.Fatalf("sharded total = %d, want 4 (%v)", len(got), got)
	}

	// Prefixes parsing and validation
	prefs, err := ParsePrefixes([]string{"# header", "www\r", "mail", "www", "a.b"})
	if err != nil {
		t.Fatal(err)
	}
	if len(prefs) != 3 || prefs[0].Name != "www" || prefs[1].Name != "mail" || prefs[2].Name != "a.b" {
		t.Fatalf("prefs = %+v", prefs)
	}

	// Wire length overflow rejected during Compile
	longLabel := strings.Repeat("a", 60)
	longDomain := longLabel + "." + longLabel + "." + longLabel + ".example.test"
	longEntries, err := ParseEntries([]string{longDomain}, defTypes)
	if err != nil {
		t.Fatal(err)
	}
	pOver := &Plan{
		Entries:      longEntries,
		DefaultTypes: defTypes,
		Types:        []string{"A"},
		RandomSubLen: 60,
		RandomDepth:  2,
	}
	if err := pOver.Compile(); err == nil {
		t.Error("expected wire length > 255 error")
	}
}

func TestPacketBuilderZeroAllocAndFeatures(t *testing.T) {
	defTypes, defNames, _ := ParseTypes("A,MX")
	entries, err := ParseEntries([]string{"example.test"}, defTypes)
	if err != nil {
		t.Fatal(err)
	}
	prefs, err := ParsePrefixes([]string{"mail"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Classic expansion with prefix + www + multiple types
	p := &Plan{
		Entries:      entries,
		Prefixes:     prefs,
		WWW:          true,
		DefaultTypes: defTypes,
		Types:        defNames,
		Recursive:    true,
		EDNSSize:     1232,
	}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	gen := newWorkerGen(p, 42, 0, 1)
	buf := make([]byte, 0, 1024)
	var seen []string
	for i := 0; i < 4; i++ {
		pkt, qt, _ := gen.nextPacket(buf[:0], uint16(100+i))
		m, err := dnsmsg.Unpack(pkt)
		if err != nil {
			t.Fatalf("unpack %d: %v", i, err)
		}
		if m.ID != uint16(100+i) || !m.RD() {
			t.Fatalf("bad header: id=%d rd=%v", m.ID, m.RD())
		}
		q, _ := m.FirstQuestion()
		if q.Type != qt {
			t.Fatalf("qtype mismatch %d vs %d", q.Type, qt)
		}
		seen = append(seen, q.Name+" "+dnsmsg.TypeName(q.Type))
	}
	want := []string{"mail.example.test A", "mail.example.test MX", "www.example.test A", "www.example.test MX"}
	if !slices.Equal(seen, want) {
		t.Fatalf("expansion = %v, want %v", seen, want)
	}

	// 2. Verify zero heap allocations per packet in hot path!
	allocs := testing.AllocsPerRun(200, func() {
		_, _, _ = gen.nextPacket(buf[:0], 1234)
	})
	if allocs != 0 {
		t.Errorf("nextPacket allocated %.1f times/op, want 0", allocs)
	}

	// 3. Test every built-in profile + cookie + padding + 0x20 case randomization
	for _, prof := range Profiles {
		t.Run(prof, func(t *testing.T) {
			pl := &Plan{
				Entries:      slices.Clone(entries),
				DefaultTypes: defTypes,
				Types:        defNames,
				Profile:      prof,
				Recursive:    true,
			}
			if err := pl.ApplyProfile(map[string]bool{}); err != nil {
				t.Fatal(err)
			}
			if prof == ProfileWaterTorture {
				pl.CaseRand = true
				pl.Cookie = true
				pl.PayloadPad = 32
			}
			if err := pl.Compile(); err != nil {
				t.Fatal(err)
			}
			g := newWorkerGen(pl, 99, 0, 1)
			b := make([]byte, 0, 1024)
			uniq := map[string]bool{}
			for i := 0; i < 20; i++ {
				pkt, _, _ := g.nextPacket(b[:0], uint16(i+1))
				m, err := dnsmsg.Unpack(pkt)
				if err != nil {
					t.Fatalf("profile %s iter %d unpack: %v", prof, i, err)
				}
				q, ok := m.FirstQuestion()
				if !ok {
					t.Fatalf("profile %s missing question", prof)
				}
				uniq[q.Name] = true
				if !strings.HasSuffix(strings.ToLower(q.Name), "example.test") {
					t.Errorf("profile %s unexpected qname %q", prof, q.Name)
				}
				if prof == ProfileWaterTorture {
					optRR, hasOPT := m.OPT()
					if !hasOPT {
						t.Fatal("expected OPT RR")
					}
					info, err := dnsmsg.ParseOPT(optRR)
					if err != nil {
						t.Fatal(err)
					}
					if !info.HasOption(dnsmsg.EDNSOptionCookie) || !info.HasOption(dnsmsg.EDNSOptionPadding) {
						t.Errorf("expected cookie and padding options: %+v", info.Options)
					}
				}
			}
			if prof == ProfileWaterTorture || prof == ProfileCacheMiss || prof == ProfileNXDomainStorm {
				if len(uniq) < 15 {
					t.Errorf("profile %s expected unique random names, got only %d", prof, len(uniq))
				}
			}
		})
	}
}

func TestZipfDistribution(t *testing.T) {
	defTypes, defNames, _ := ParseTypes("A")
	var lines []string
	for i := 0; i < 20; i++ {
		lines = append(lines, string(rune('a'+i))+".example.test")
	}
	entries, err := ParseEntries(lines, defTypes)
	if err != nil {
		t.Fatal(err)
	}
	p := &Plan{Entries: entries, DefaultTypes: defTypes, Types: defNames, Zipf: 1.5, Recursive: true}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	g := newWorkerGen(p, 7, 0, 1)
	buf := make([]byte, 0, 512)
	hits := map[string]int{}
	for i := 0; i < 1000; i++ {
		pkt, _, _ := g.nextPacket(buf[:0], uint16(i))
		m, _ := dnsmsg.Unpack(pkt)
		q, _ := m.FirstQuestion()
		hits[q.Name]++
	}
	if hits["a.example.test"] <= hits["t.example.test"]*3 {
		t.Errorf("Zipf did not favor head over tail: head=%d tail=%d", hits["a.example.test"], hits["t.example.test"])
	}
}

func TestRunUDPMeasuredAndFireAndForget(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{
		UDP: true, TCP: true, DoT: true, DoH: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// 1. Measured UDP with exact count, water-torture profile, 2 workers x 2 sockets, interval telemetry
	t.Run("udp-measured-water-torture", func(t *testing.T) {
		defTypes, defNames, _ := ParseTypes("A")
		entries, _ := ParseEntries([]string{"example.test"}, defTypes)
		plan := &Plan{
			Entries:      entries,
			DefaultTypes: defTypes,
			Types:        defNames,
			Profile:      ProfileWaterTorture,
			Recursive:    true,
		}
		_ = plan.ApplyProfile(map[string]bool{})
		if err := plan.Compile(); err != nil {
			t.Fatal(err)
		}
		target, err := answer.ParseServer(srv.UDPAddr, time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		var snaps int32
		res, err := Run(context.Background(), Config{
			Server:   target,
			Plan:     plan,
			QPS:      500,
			Count:    60,
			Workers:  2,
			Sockets:  2,
			Interval: 50 * time.Millisecond,
			OnInterval: func(s Snapshot) {
				atomic.AddInt32(&snaps, 1)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.Sent != 60 {
			t.Errorf("sent = %d, want 60", res.Sent)
		}
		if res.Answered == 0 || res.LossPercent > 5 {
			t.Errorf("answered = %d, loss = %.2f%%", res.Answered, res.LossPercent)
		}
		if res.TXBytes == 0 || res.RXBytes == 0 {
			t.Errorf("bytes tx=%d rx=%d", res.TXBytes, res.RXBytes)
		}
		if res.Rcodes["NXDOMAIN"] == 0 {
			t.Errorf("water-torture expected NXDOMAINs, got %v", res.Rcodes)
		}
		if atomic.LoadInt32(&snaps) == 0 {
			t.Error("expected at least one interval snapshot")
		}
	})

	// 2. Fire-and-forget (-no-recv) with -canary
	t.Run("udp-fire-and-forget-canary", func(t *testing.T) {
		defTypes, defNames, _ := ParseTypes("A")
		entries, _ := ParseEntries([]string{"example.test"}, defTypes)
		plan := &Plan{Entries: entries, DefaultTypes: defTypes, Types: defNames, Recursive: true, NoEDNS: true}
		if err := plan.Compile(); err != nil {
			t.Fatal(err)
		}
		target, _ := answer.ParseServer(srv.UDPAddr, time.Second, false)
		res, err := Run(context.Background(), Config{
			Server:         target,
			Plan:           plan,
			QPS:            0, // unlimited!
			Count:          200,
			Workers:        2,
			Sockets:        2,
			NoRecv:         true,
			CanaryInterval: 50 * time.Millisecond,
			CanaryName:     "example.test",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !res.NoRecv || res.Sent != 200 || res.TXBytes == 0 {
			t.Fatalf("unexpected fire-and-forget result: %+v", res)
		}
		if res.Canary == nil || res.Canary.Probes == 0 || res.Canary.Answered == 0 {
			t.Fatalf("expected canary probes to succeed: %+v", res.Canary)
		}
	})

	// 3. TCP, DoT, DoH transports
	for _, tc := range []struct {
		name string
		addr string
	}{
		{"tcp", "tcp://" + srv.TCPAddr},
		{"dot", "dot://" + srv.DoTAddr},
		{"doh", "https://" + srv.DoHAddr + "/dns-query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defTypes, defNames, _ := ParseTypes("A")
			entries, _ := ParseEntries([]string{"example.test"}, defTypes)
			target, err := answer.ParseServer(tc.addr, 2*time.Second, true)
			if err != nil {
				t.Fatal(err)
			}
			plan := &Plan{Entries: entries, DefaultTypes: defTypes, Types: defNames, Recursive: true, DoH: target.Transport == "doh"}
			if err := plan.Compile(); err != nil {
				t.Fatal(err)
			}
			res, err := Run(context.Background(), Config{
				Server:  target,
				Plan:    plan,
				QPS:     200,
				Count:   12,
				Workers: 2,
			})
			if err != nil {
				t.Fatal(err)
			}
			if res.Sent != 12 || res.Answered != 12 || res.Rcodes["NOERROR"] != 12 {
				t.Errorf("%s: sent=%d answered=%d rcodes=%v err=%q", tc.name, res.Sent, res.Answered, res.Rcodes, res.LastError)
			}
		})
	}

	// 4. TSIG signed UDP
	t.Run("udp-tsig", func(t *testing.T) {
		key, err := tsig.ParseKey("burn.key:c2VjcmV0")
		if err != nil {
			t.Fatal(err)
		}
		tsigSrv, err := mockdns.Start(mockdns.Options{UDP: true, TSIG: key})
		if err != nil {
			t.Fatal(err)
		}
		defer tsigSrv.Stop()

		defTypes, defNames, _ := ParseTypes("A")
		entries, _ := ParseEntries([]string{"example.test"}, defTypes)
		target, _ := answer.ParseServer(tsigSrv.UDPAddr, time.Second, false)
		plan := &Plan{Entries: entries, DefaultTypes: defTypes, Types: defNames, Recursive: true, Key: key}
		if err := plan.Compile(); err != nil {
			t.Fatal(err)
		}
		res, err := Run(context.Background(), Config{Server: target, Plan: plan, QPS: 100, Count: 5, Workers: 1})
		if err != nil {
			t.Fatal(err)
		}
		if res.Answered != 5 || res.Invalid != 0 {
			t.Errorf("tsig: answered=%d invalid=%d err=%q", res.Answered, res.Invalid, res.LastError)
		}
	})
}

func TestAutoStopOnLoss(t *testing.T) {
	// Start a UDP listener on 127.0.0.1 that drops every packet to trigger -stop-on-loss.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	defTypes, defNames, _ := ParseTypes("A")
	entries, _ := ParseEntries([]string{"example.test"}, defTypes)
	plan := &Plan{Entries: entries, DefaultTypes: defTypes, Types: defNames, Recursive: true}
	_ = plan.Compile()
	target, _ := answer.ParseServer(pc.LocalAddr().String(), 80*time.Millisecond, false)

	res, err := Run(context.Background(), Config{
		Server:     target,
		Plan:       plan,
		QPS:        300,
		Duration:   5 * time.Second,
		Workers:    1,
		Interval:   100 * time.Millisecond,
		StopOnLoss: 50,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.StopReason == "" {
		t.Errorf("expected StopReason for -stop-on-loss, got empty (sent=%d timeouts=%d loss=%.2f)", res.Sent, res.Timeouts, res.LossPercent)
	}
	if res.Seconds > 3 {
		t.Errorf("expected early stop well before 5s, ran %.2fs", res.Seconds)
	}
}

func TestWavesAndPin(t *testing.T) {
	for _, w := range Waves {
		cfg := Config{QPS: 1000, StartQPS: 100, Duration: 10 * time.Second, Wave: w, WavePeriod: 4 * time.Second}
		for _, sec := range []float64{0, 1, 2, 3, 5, 10} {
			r := cfg.rateAt(time.Duration(sec * float64(time.Second)))
			if r < 1 || r > 1000.1 {
				t.Errorf("wave %s at %.0fs = %.2f out of bounds", w, sec, r)
			}
		}
	}

	// Pin local vs non-local (documentation IPs, zero packets sent)
	localSrv, _ := answer.ParseServer("127.0.0.1:53", time.Second, false)
	out, err := Pin(context.Background(), &localSrv, time.Second)
	if err != nil || out.IsValid() {
		t.Errorf("local pin = (%v, %v)", out, err)
	}

	extSrv, _ := answer.ParseServer("192.0.2.1:53", time.Second, false)
	out, err = Pin(context.Background(), &extSrv, time.Second)
	if err != nil || !out.IsValid() || out.String() != "192.0.2.1" {
		t.Errorf("external pin = (%v, %v)", out, err)
	}

	v6Srv, _ := answer.ParseServer("[2001:db8::1]:53", time.Second, false)
	v6Srv.Client.Family = "4"
	if _, err := Pin(context.Background(), &v6Srv, time.Second); err == nil {
		t.Error("expected -4 error for IPv6 literal")
	}
}

func compiled(t *testing.T, p *Plan, lines ...string) *Plan {
	t.Helper()
	types, names, err := ParseTypes("A")
	if err != nil {
		t.Fatal(err)
	}
	if p.Entries, err = ParseEntries(lines, types); err != nil {
		t.Fatal(err)
	}
	p.DefaultTypes, p.Types, p.Recursive = types, names, true
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	return p
}

// Each name of a list may have its own types, and as many as it wants.
func TestZipfWithDifferentTypes(t *testing.T) {
	prefixes, err := ParsePrefixes([]string{"www", "mail"})
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string][]uint16{"a.test": {1, 28, 15, 16, 2}, "b.test": {1}, "c.test": {1, 16}}
	for _, p := range []*Plan{{Zipf: 1.1}, {Zipf: 1.1, Prefixes: prefixes}} {
		g := newWorkerGen(compiled(t, p, "a.test A,AAAA,MX,TXT,NS", "b.test", "c.test A,TXT"), 7, 0, 1)
		buf := make([]byte, 0, 512)
		seen := map[string]bool{}
		for i := 0; i < 10000; i++ {
			pkt, qtype, _ := g.nextPacket(buf[:0], uint16(i))
			m, err := dnsmsg.Unpack(pkt)
			if err != nil {
				t.Fatal(err)
			}
			q, _ := m.FirstQuestion()
			base := strings.TrimPrefix(strings.TrimPrefix(q.Name, "www."), "mail.")
			if !slices.Contains(allowed[base], qtype) || q.Type != qtype {
				t.Fatalf("%s %d", q.Name, qtype)
			}
			seen[q.Name+" "+dnsmsg.TypeName(qtype)] = true
		}
		if want := 8 * max(1, len(p.Prefixes)); len(seen) != want {
			t.Errorf("%d prefixes: %d questions, want %d: %v", len(p.Prefixes), len(seen), want, seen)
		}
		if n := testing.AllocsPerRun(200, func() { g.nextPacket(buf[:0], 1) }); n != 0 {
			t.Errorf("%.1f allocations per packet", n)
		}
	}
}

// Nothing is received for a while and each query brings back an ICMP error.
// When the server returns, its answers must count.
func TestServerThatComesBack(t *testing.T) {
	// A socket connected to another port keeps this one for the test: to the others it
	// is a closed port, and no other program can be given it.
	local := net.IPv4(127, 0, 0, 1)
	hold, err := net.DialUDP("udp", &net.UDPAddr{IP: local}, &net.UDPAddr{IP: local, Port: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	addr := hold.LocalAddr().String()
	target, err := answer.ParseServer(addr, 200*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(addr).Port()
	cfg := Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 200, Workers: 1, Duration: 1500 * time.Millisecond}

	back := make(chan *mockdns.Server, 1)
	time.AfterFunc(400*time.Millisecond, func() {
		hold.Close()
		s, err := mockdns.Start(mockdns.Options{UDP: true, UDPPort: int(port)})
		if err != nil {
			t.Error(err)
		}
		back <- s
	})
	res, err := Run(context.Background(), cfg)
	if s := <-back; s != nil {
		s.Stop()
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Answered < 50 || !strings.Contains(res.LastError, "refused") {
		t.Errorf("answered %d of %d after the server came back (%s)", res.Answered, res.Sent, res.LastError)
	}

	// Port 1 is closed, and is never given to a program that asks for any port.
	if cfg.Server, err = answer.ParseServer("127.0.0.1:1", 200*time.Millisecond, false); err != nil {
		t.Fatal(err)
	}
	cfg.Duration = 300 * time.Millisecond
	start := time.Now()
	if res, err = Run(context.Background(), cfg); err != nil || res.Answered != 0 || time.Since(start) > 3*time.Second {
		t.Errorf("closed port: %+v, %v, in %s", res, err, time.Since(start))
	}
	if !strings.Contains(res.LastError, "refused") {
		t.Errorf("last error %q", res.LastError)
	}
}

// slowServer answers every query after delay.
func slowServer(t *testing.T, delay time.Duration) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	_ = pc.SetReadBuffer(4 << 20)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			out := append([]byte(nil), buf[:n]...)
			out[2] |= 0x80 // QR
			time.AfterFunc(delay, func() { _, _ = pc.WriteToUDPAddrPort(out, from) })
		}
	}()
	return pc.LocalAddr().String()
}

// The table of pending queries must hold what is sent within -timeout.
func TestSlowAnswersAreNotLost(t *testing.T) {
	target, err := answer.ParseServer(slowServer(t, 600*time.Millisecond), 2*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 4000, Workers: 1, InFlight: 1, Duration: time.Second}
	res, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if res.Evicted != 0 || res.LossPercent > 20 { // some loss is the system's, on a busy computer
		t.Errorf("sent %d, answered %d, evicted %d, loss %.1f%%", res.Sent, res.Answered, res.Evicted, res.LossPercent)
	}
	if res.Sent != res.Answered+res.Timeouts+res.NetErrors+res.Invalid {
		t.Errorf("the counters do not add up: %+v", res)
	}

	// Without a rate the size cannot be known, so the report must say it.
	cfg.QPS, cfg.Duration, cfg.Count = 0, 0, 5000
	if res, err = Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if res.Evicted == 0 || !strings.Contains(strings.Join(res.Notes, "\n"), "pending table was full") {
		t.Errorf("evicted %d of %d, notes %q", res.Evicted, res.Sent, res.Notes)
	}
}

func TestBreakersWithoutAnswers(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, err := answer.ParseServer(pc.LocalAddr().String(), 80*time.Millisecond, false)
	if err != nil {
		t.Fatal(err)
	}
	base := Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 100, Duration: 3 * time.Second, Workers: 1, Interval: 100 * time.Millisecond}
	for name, change := range map[string]func(*Config){
		"loss":                   func(c *Config) { c.NoRecv, c.StopOnLoss = true, 5 },
		"servfail":               func(c *Config) { c.NoRecv, c.StopOnServfail = true, 5 },
		"latency without canary": func(c *Config) { c.NoRecv, c.StopOnLatency = true, time.Millisecond },
		"loss NaN":               func(c *Config) { c.StopOnLoss = math.NaN() },
		"servfail NaN":           func(c *Config) { c.StopOnServfail = math.NaN() },
	} {
		cfg := base
		change(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	base.NoRecv, base.StopOnLatency, base.CanaryInterval, base.CanaryName = true, 10*time.Millisecond, 50*time.Millisecond, "example.test"
	res, err := Run(context.Background(), base)
	if err != nil || res.StopReason == "" {
		t.Errorf("a canary without answer did not stop the run: %+v, %v", res, err)
	}
	// A server that is down may refuse at once, which looks fast.
	base.Server, _ = answer.ParseServer("127.0.0.1:1", 2*time.Second, false)
	base.StopOnLatency = time.Second
	if res, err = Run(context.Background(), base); err != nil || !strings.Contains(res.StopReason, "canary probes in a row") {
		t.Errorf("a canary that was refused did not stop the run: %+v, %v", res, err)
	}
}

// Lost queries have no latency, so the p99 alone does not see a silent server.
func TestLatencyBreakerSeesSilence(t *testing.T) {
	// answers says whether the nth query is answered.
	server := func(answers func(n int) bool) string {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 2048)
			for i := 0; ; i++ {
				n, from, err := pc.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				if answers(i) {
					buf[2] |= 0x80 // QR
					_, _ = pc.WriteToUDPAddrPort(buf[:n], from)
				}
			}
		}()
		return pc.LocalAddr().String()
	}
	for name, tc := range map[string]struct {
		server string
		change func(*Config)
		stops  bool
	}{
		"later than -timeout": {slowServer(t, 3*time.Second), nil, true},
		"closed port":         {"127.0.0.1:1", nil, true},
		"closed TCP port":     {"tcp://127.0.0.1:1", nil, true},
		"stops answering":     {server(func(n int) bool { return n < 200 }), nil, true},
		"one in five lost":    {server(func(n int) bool { return n%5 != 0 }), func(c *Config) { c.Duration = 2 * time.Second }, false},
		// The queries lost in the burst count as such after its last answer.
		"loss in a burst": {server(func(n int) bool { return n%5 != 0 }), func(c *Config) { c.Count, c.QPS, c.Duration = 900, 1000, 0 }, false},
	} {
		target, err := answer.ParseServer(tc.server, 400*time.Millisecond, false)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 200, Duration: 10 * time.Second, Workers: 1, StopOnLatency: 100 * time.Millisecond}
		if tc.change != nil {
			tc.change(&cfg)
		}
		res, err := Run(context.Background(), cfg)
		if err != nil || strings.Contains(res.StopReason, "had no valid answer") != tc.stops || !tc.stops && res.StopReason != "" {
			t.Errorf("%s: stopped by %q after %.1f s, %v", name, res.StopReason, res.Seconds, err)
		}
	}
}

func TestSilence(t *testing.T) {
	start := time.Now()
	s := silence{at: start, wait: 2 * time.Second}
	for i, c := range []struct {
		at             float64
		answered, done uint64
		lost           uint64
		quiet          float64
	}{
		{0.5, 0, 0, 0, 0.5},
		{1, 0, 30, 30, 1}, // nothing was ever answered
		{2, 100, 130, 0, 0},
		{3, 100, 170, 0, 1}, // sent before the last answer
		{4, 100, 180, 0, 2},
		{4.5, 100, 200, 20, 2.5},
		{5, 101, 230, 0, 0},
	} {
		lost, quiet := s.add(totals{at: start.Add(time.Duration(c.at * float64(time.Second))), answered: c.answered, done: c.done})
		if lost != c.lost || quiet != time.Duration(c.quiet*float64(time.Second)) {
			t.Errorf("look %d: %d lost in %s", i, lost, quiet)
		}
	}
}

// One lost probe is not enough to stop the run.
func TestOneLostCanary(t *testing.T) {
	var probes atomic.Int64
	srv, err := mockdns.Start(mockdns.Options{UDP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		m := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR, Questions: req.Questions}
		if req.Questions[0].Name == "canary.test" && probes.Add(1)%2 == 0 {
			m.Flags |= dnsmsg.FlagTC // there is no TCP, so the probe fails at once
		}
		return m
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	target, _ := answer.ParseServer(srv.UDPAddr, 2*time.Second, false)
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 100, Duration: time.Second, Workers: 1,
		NoRecv: true, CanaryInterval: 40 * time.Millisecond, CanaryName: "canary.test", StopOnLatency: 2 * time.Second})
	if err != nil || res.StopReason != "" || res.Canary.Failed == 0 {
		t.Errorf("stopped by %q, canary %+v, %v", res.StopReason, res.Canary, err)
	}
}

// Together, the workers ask for every name once before repeating any.
func TestWorkersShareTheList(t *testing.T) {
	names := []string{"a.test", "b.test", "c.test", "d.test", "e.test", "f.test", "g.test", "h.test"}
	for _, workers := range []int{1, 2, 3, 4, 8} {
		seen := map[string]int{}
		var gens []*workerGen
		for w := range workers {
			gens = append(gens, newWorkerGen(compiled(t, &Plan{}, names...), 1, w, workers))
		}
		for i := range names {
			pkt, _, _ := gens[i%workers].nextPacket(make([]byte, 0, 700), 1)
			m, err := dnsmsg.Unpack(pkt)
			if err != nil {
				t.Fatal(err)
			}
			seen[m.Questions[0].Name]++
		}
		if len(seen) != len(names) {
			t.Errorf("%d workers: %v", workers, seen)
		}
	}
}

// What the user asks for wins over the profile.
func TestProfilesKeepExplicitFlags(t *testing.T) {
	yes := func(flags ...string) map[string]bool {
		out := map[string]bool{}
		for _, f := range flags {
			out[f] = true
		}
		return out
	}
	for name, tc := range map[string]struct {
		plan     Plan
		explicit map[string]bool
		check    func(m *dnsmsg.Message, opt dnsmsg.OPTInfo, hasOPT bool) bool
	}{
		"chaos without EDNS": {Plan{Profile: ProfileMixedChaos, NoEDNS: true}, yes("noedns"),
			func(_ *dnsmsg.Message, _ dnsmsg.OPTInfo, has bool) bool { return !has }},
		"chaos with one type, size, case and no DO": {Plan{Profile: ProfileMixedChaos, EDNSSize: 700}, yes("types", "edns-size", "dnssec", "case-rand", "random-sub"),
			func(m *dnsmsg.Message, opt dnsmsg.OPTInfo, _ bool) bool {
				return m.Questions[0].Type == dnsmsg.TypeA && opt.UDPSize == 700 && !opt.DO && m.Questions[0].Name == "a.test"
			}},
		"amplification without EDNS": {Plan{Profile: ProfileAmpHeavy, NoEDNS: true}, yes("noedns"),
			func(_ *dnsmsg.Message, _ dnsmsg.OPTInfo, has bool) bool { return !has }},
		"small packets with DO": {Plan{Profile: ProfileCacheHit, DO: true}, yes("dnssec"),
			func(_ *dnsmsg.Message, opt dnsmsg.OPTInfo, _ bool) bool { return opt.DO }},
		"small packets": {Plan{Profile: ProfileCacheHit}, nil,
			func(_ *dnsmsg.Message, _ dnsmsg.OPTInfo, has bool) bool { return !has }},
	} {
		p := &tc.plan
		if err := p.ApplyProfile(tc.explicit); err != nil {
			t.Fatal(err)
		}
		g := newWorkerGen(compiled(t, p, "a.test"), 5, 0, 1)
		for range 300 {
			pkt, _, _ := g.nextPacket(make([]byte, 0, 700), 1)
			m, err := dnsmsg.Unpack(pkt)
			if err != nil {
				t.Fatal(err)
			}
			rr, has := m.OPT()
			var opt dnsmsg.OPTInfo
			if has {
				if opt, err = dnsmsg.ParseOPT(rr); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.check(m, opt, has) {
				t.Errorf("%s: %+v, %+v", name, m.Questions, opt)
				break
			}
		}
	}
}

// A long interval between reports does not delay the breakers.
func TestBreakersWithLongInterval(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, _ := answer.ParseServer(pc.LocalAddr().String(), 80*time.Millisecond, false)
	reports := 0
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 300, Duration: 5 * time.Second,
		Workers: 1, Interval: 4 * time.Second, StopOnLoss: 50, OnInterval: func(Snapshot) { reports++ }})
	if err != nil || res.StopReason == "" || res.Seconds > 2 || reports != 0 {
		t.Errorf("stopped by %q after %.1f s, %d reports, %v", res.StopReason, res.Seconds, reports, err)
	}
}

// Reports count what happened since the previous one, also when the breakers are
// looked at in between.
func TestReportsWithBreakers(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	target, _ := answer.ParseServer(srv.UDPAddr, time.Second, false)
	var got []Snapshot
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 200, Duration: 1400 * time.Millisecond,
		Workers: 1, Interval: 600 * time.Millisecond, StopOnLoss: 90, OnInterval: func(s Snapshot) { got = append(got, s) }})
	if err != nil || res.StopReason != "" || len(got) != 2 {
		t.Fatalf("%d reports, stopped by %q, %v", len(got), res.StopReason, err)
	}
	for _, s := range got {
		if s.SentQPS < 120 || s.SentQPS > 280 {
			t.Errorf("%.1f/s reported, want about 200", s.SentQPS)
		}
	}
}

// Without reading, a signed query does not wait for its answer either.
func TestSignedWithoutReading(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	key, _ := tsig.ParseKey("burn.key:c2VjcmV0")
	target, _ := answer.ParseServer(pc.LocalAddr().String(), time.Second, false)
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{Key: key}, "example.test"), NoRecv: true, Count: 20, Workers: 1})
	if err != nil || res.Sent != 20 || res.Seconds > 0.5 {
		t.Errorf("sent %d in %.2f s, %v", res.Sent, res.Seconds, err)
	}
	buf := make([]byte, 1500)
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if m, err := dnsmsg.Unpack(buf[:n]); err != nil || len(m.Additionals) != 2 {
		t.Errorf("not signed: %+v, %v", m, err)
	}
}

// An address that dns-mcp closed gets nothing, even when it was looked up before.
func TestClosedAddress(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	target, err := answer.ParseServer(pc.LocalAddr().String(), time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	client.Refuse = func(netip.Addr) error { return errors.New("closed") }
	defer func() { client.Refuse = nil }()
	if _, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 50, Count: 5, Workers: 1}); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Errorf("error %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if n, _, err := pc.ReadFrom(make([]byte, 512)); err == nil {
		t.Errorf("%d bytes arrived", n)
	}
}

// After Pin, the name of a DoH server is not looked up again, and nobody goes
// where a redirect points to.
func TestDoHKeepsToTheCheckedAddress(t *testing.T) {
	var other atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { other.Add(1) }))
	defer elsewhere.Close()
	srv := httptest.NewTLSServer(http.RedirectHandler(elsewhere.URL, http.StatusTemporaryRedirect))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	target, err := answer.ParseServer("https://127.0.0.1:"+port+"/dns-query", time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Pin(context.Background(), &target, time.Second); err != nil || target.Client.DoHAddr != "127.0.0.1" {
		t.Fatalf("%q, %v", target.Client.DoHAddr, err)
	}
	// The name does not exist: only the address that was checked can work.
	target.Client.DoHURL = "https://nowhere.invalid:" + port + "/dns-query"
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{DoH: true}, "example.test"), QPS: 50, Count: 5, Workers: 1, CanaryInterval: 50 * time.Millisecond})
	if err != nil || res.Canary == nil || res.Canary.Failed == 0 || other.Load() != 0 {
		t.Errorf("%+v, %v; %d requests elsewhere", res.Canary, err, other.Load())
	}
	if !strings.Contains(res.LastError, "307") || !strings.Contains(res.Canary.LastError, "307") {
		t.Errorf("errors %q and %q, want the redirect", res.LastError, res.Canary.LastError)
	}
}

func TestLossIsNotRounded(t *testing.T) {
	r := Result{Sent: 100000, Answered: 99997}
	if r.Loss() <= 0 || round2(r.Loss()) != 0 {
		t.Errorf("%v", r.Loss())
	}
}

// After a long time without a fault, the whole run hardly shows one, but its last
// seconds do.
func TestRecentTotals(t *testing.T) {
	start := time.Unix(0, 0)
	past := recent{{at: start}}
	at, now := start, totals{}
	step := func(done, answered, bad uint64) totals {
		at = at.Add(breakerPeriod)
		now = totals{at: at, done: now.done + done, answered: now.answered + answered, bad: now.bad + bad}
		return past.add(now)
	}
	for at.Sub(start) < time.Hour {
		if last := step(25, 25, 0); percent(last.done-last.answered, last.done) != 0 || percent(last.bad, last.answered) != 0 {
			t.Fatalf("a fault in a healthy run: %+v", last)
		}
	}
	if len(past) > int(breakerWindow/breakerPeriod)+2 {
		t.Errorf("%d totals kept", len(past))
	}
	down, loss := at, 0.0
	for loss <= 50 && at.Sub(down) < time.Minute {
		last := step(25, 0, 0)
		loss = percent(last.done-last.answered, last.done)
	}
	if d := at.Sub(down); d > breakerWindow {
		t.Errorf("loss of 50%% seen only after %s", d)
	}
	refusing, bad := at, 0.0
	for bad <= 50 && at.Sub(refusing) < time.Minute {
		last := step(25, 25, 25)
		bad = percent(last.bad, last.answered)
	}
	if d := at.Sub(refusing); d > breakerWindow {
		t.Errorf("SERVFAIL seen only after %s", d)
	}

	// With few queries, the window grows until there are enough to judge.
	past, at, now = recent{{at: start}}, start, totals{}
	var last totals
	for i := 0; i < 240; i++ { // one minute
		var done uint64
		if i%8 == 7 { // one query every 2 s
			done = 1
		}
		last = step(done, 0, 0)
	}
	if last.done < breakerSample || last.done > breakerSample+1 {
		t.Errorf("%d queries in the window, want %d", last.done, breakerSample)
	}
	if percent(breakerSample-1, breakerSample-1) != 0 {
		t.Error("too few queries were judged")
	}
}

// A server that fails after a healthy time stops the run, although most of the
// answers of the whole run are good.
func TestBreakersSeeTheLastSeconds(t *testing.T) {
	defer func(d time.Duration) { breakerWindow = d }(breakerWindow)
	breakerWindow = 500 * time.Millisecond
	var asked atomic.Int64
	srv, err := mockdns.Start(mockdns.Options{UDP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		m := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR, Questions: req.Questions}
		if asked.Add(1) > 1600 {
			m.SetRcode(dnsmsg.RcodeServFail)
		}
		return m
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	target, _ := answer.ParseServer(srv.UDPAddr, time.Second, false)
	res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{}, "example.test"), QPS: 800,
		Duration: 10 * time.Second, Workers: 1, StopOnServfail: 30})
	if err != nil || !strings.HasPrefix(res.StopReason, "recent SERVFAIL") {
		t.Errorf("stopped by %q after %.1f s, %v", res.StopReason, res.Seconds, err)
	}
}

// Without the persistent UDP sockets, the report must not count them nor stay
// silent about the flags that configure them.
func TestFlagsOnlyForUDP(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	key, err := tsig.ParseKey("burn.key:c2VjcmV0")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		server  string
		key     *tsig.Key
		noRecv  bool
		sockets int
		note    string
	}{
		{srv.UDPAddr, nil, false, 6, ""},
		{srv.UDPAddr, key, true, 6, ""},
		{srv.UDPAddr, key, false, 2, "-sockets, -socket-buf, -in-flight had no effect"},
		{"tcp://" + srv.TCPAddr, nil, false, 2, "-sockets, -socket-buf, -in-flight had no effect"},
	} {
		target, err := answer.ParseServer(tc.server, time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{Server: target, Plan: compiled(t, &Plan{Key: tc.key}, "example.test"), NoRecv: tc.noRecv, Count: 10, Workers: 2,
			Sockets: 3, SocketBuf: 65536, InFlight: 100}
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		notes := strings.Join(res.Notes, "\n")
		if res.Client.Sockets != tc.sockets || tc.note == "" && strings.Contains(notes, "no effect") || !strings.Contains(notes, tc.note) {
			t.Errorf("%s, key %v: %d sockets, notes %q", tc.server, tc.key != nil, res.Client.Sockets, notes)
		}
		cfg.Sockets, cfg.SocketBuf, cfg.InFlight = 1, 0, 0
		if res, err = Run(context.Background(), cfg); err != nil || strings.Contains(strings.Join(res.Notes, "\n"), "no effect") {
			t.Errorf("%s with the defaults: %q, %v", tc.server, res.Notes, err)
		}
	}
}

// The probe asks as the load does.
func TestCanaryWithoutEDNS(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Faults: mockdns.Faults{RejectEDNS: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	target, _ := answer.ParseServer(srv.UDPAddr, 2*time.Second, false)
	for _, noEDNS := range []bool{false, true} {
		want := map[bool]string{false: "FORMERR", true: "NOERROR"}[noEDNS]
		res, err := Run(context.Background(), Config{Server: target, Plan: compiled(t, &Plan{NoEDNS: noEDNS}, "example.test"), QPS: 50, Count: 10, Workers: 1, CanaryInterval: 50 * time.Millisecond})
		if err != nil || res.Canary == nil || res.Canary.Rcodes[want] == 0 || len(res.Canary.Rcodes) != 1 {
			t.Errorf("-noedns=%v: canary %+v, %v", noEDNS, res.Canary, err)
		}
	}
}

// A connection takes one wait to open and another for the answer.
func TestLossDelay(t *testing.T) {
	for address, waits := range map[string]time.Duration{"127.0.0.1": 1, "tcp://127.0.0.1": 2, "dot://127.0.0.1": 2} {
		s, err := answer.ParseServer(address, 3*time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := (&Config{Server: s, Plan: &Plan{}}).lossDelay(), waits*3*time.Second+breakerPeriod; got != want {
			t.Errorf("%s: %s, want %s", address, got, want)
		}
	}
}
