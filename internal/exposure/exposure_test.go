package exposure

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mdns"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

func serve(t *testing.T, opts mockdns.Options) int {
	t.Helper()
	opts.UDP = true
	srv, err := mockdns.Start(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Stop)
	return int(netip.MustParseAddrPort(srv.UDPAddr).Port())
}

// reply is a server that answers everything with flags and n address records.
func reply(flags uint16, n int) mockdns.Options {
	return mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		resp := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | flags, Questions: req.Questions}
		for i := 0; i < n; i++ {
			resp.Answers = append(resp.Answers, dnsmsg.RR{Name: req.Questions[0].Name, Type: dnsmsg.TypeA, Class: 1, TTL: 1, Data: []byte{192, 0, 2, byte(i)}})
		}
		return resp
	}}
}

// losing refuses everything, and does not answer questions of these types about
// example.test, as when a large answer is lost on the way.
func losing(types ...uint16) mockdns.Options {
	return mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		if q := &req.Questions[0]; dnsmsg.EqualName(q.Name, "example.test") && slices.Contains(types, q.Type) {
			q.Name = strings.Repeat("a", 64) // cannot be packed, so nothing is sent
		}
		return reply(dnsmsg.RcodeRefused, 0).Handler(req)
	}}
}

func faults(t *testing.T, s string) mockdns.Options {
	t.Helper()
	f, err := mockdns.ParseFaults(s)
	if err != nil {
		t.Fatal(err)
	}
	return mockdns.Options{Faults: f}
}

func config(port int) Config {
	return Config{Targets: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, Port: port, Name: DefaultName, MinFactor: DefaultFactor,
		Timeout: 300 * time.Millisecond, Rate: MaxRate, Parallel: 8}
}

func scanOne(t *testing.T, cfg Config) Finding {
	t.Helper()
	res, err := Scan(context.Background(), cfg)
	if err != nil || len(res.Findings) != 1 {
		t.Fatalf("%+v, %v", res, err)
	}
	return res.Findings[0]
}

func TestScanDNS(t *testing.T) {
	const ra, aa, tc = dnsmsg.FlagRA, dnsmsg.FlagAA, dnsmsg.FlagTC
	for _, c := range []struct {
		name   string
		server mockdns.Options
		zone   string
		want   State
		status report.Status
		detail string
	}{
		{"open resolver", faults(t, "open-resolver"), "", StateOpenResolver, report.StatusFail, "resolved example.com. A"},
		{"cache without RA", reply(0, 1), "", StateOpenResolver, report.StatusFail, "RA=0"},
		{"refuses", mockdns.Options{}, "", StateProtected, report.StatusPass, "REFUSED"},
		{"large zone", mockdns.Options{}, "example.test", StateAmplifier, report.StatusFail, "larger"},
		{"large zone, but TC=1", faults(t, "truncate"), "example.test", StateProtected, report.StatusPass, "TC=1"},
		{"no recursion", reply(aa, 0), "", StateProtected, report.StatusPass, "RA=0"},
		{"many records", reply(ra|aa, 16), "", StateAmplifier, report.StatusFail, "AA=1"},
		{"serves the name", reply(ra|aa, 1), "", StateInconclusive, report.StatusWarn, "another name"},
		{"only TC", reply(ra|tc, 0), "", StateProtected, report.StatusPass, "TC=1"},
		{"NODATA", reply(ra, 0), "", StateInconclusive, report.StatusWarn, "without answers"},
		{"NXDOMAIN", reply(ra|dnsmsg.RcodeNXDomain, 0), "", StateInconclusive, report.StatusWarn, "NXDOMAIN"},
		{"SERVFAIL", reply(ra|dnsmsg.RcodeServFail, 0), "", StateInconclusive, report.StatusWarn, "SERVFAIL"},
		{"wrong ID", faults(t, "wrong-id"), "", StateInconclusive, report.StatusWarn, "invalid answer"},
		{"silent", faults(t, "drop"), "", StateSilent, report.StatusSkip, "no answer"},
		{"zone without answer", losing(dnsmsg.TypeANY, dnsmsg.TypeDNSKEY, dnsmsg.TypeTXT), "example.test", StateInconclusive, report.StatusWarn, "not measured: 3 question"},
		{"large answers lost", losing(dnsmsg.TypeANY, dnsmsg.TypeDNSKEY), "example.test", StateInconclusive, report.StatusWarn, "example.test. ANY"},
		{"one lost, another large", func() mockdns.Options {
			o := losing(dnsmsg.TypeDNSKEY)
			lost := o.Handler
			o.Handler = func(req *dnsmsg.Message) *dnsmsg.Message {
				if req.Questions[0].Type == dnsmsg.TypeTXT {
					return reply(0, 40).Handler(req)
				}
				return lost(req)
			}
			return o
		}(), "example.test", StateAmplifier, report.StatusFail, "larger"},
	} {
		cfg := config(serve(t, c.server))
		if c.zone != "" {
			cfg.Zones = []string{c.zone, strings.ToUpper(c.zone)}
		}
		f := scanOne(t, cfg)
		if f.State != c.want || f.Status != c.status || !strings.Contains(f.Detail, c.detail) {
			t.Errorf("%s: %s %s %q", c.name, f.Status, f.State, f.Detail)
		}
		if f.Vulnerable() != (len(f.Check) > 0 && f.Status == report.StatusFail) {
			t.Errorf("%s: no command to repeat it", c.name)
		}
		if c.want == StateInconclusive && c.zone != "" && (len(f.Check) != 1 || !strings.Contains(f.Check[0], "example.test. ANY") && !strings.Contains(f.Check[0], "-t ANY")) {
			t.Errorf("%s: %q does not repeat the lost question", c.name, f.Check)
		}
		if c.zone != "" && len(f.Probes) != 5 { // A, root NS and three about the zone
			t.Errorf("%s: %d questions", c.name, len(f.Probes))
		}
	}
	// NXDOMAIN for the name, and other answers that prove the recursion.
	cfg := config(serve(t, mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
		if req.Questions[0].Type == dnsmsg.TypeA {
			return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagRA | dnsmsg.RcodeNXDomain, Questions: req.Questions}
		}
		return reply(dnsmsg.FlagRA, 1).Handler(req)
	}}))
	if f := scanOne(t, cfg); f.State != StateOpenResolver || !strings.Contains(f.Detail, "DNSKEY") {
		t.Errorf("proof by the root keys: %+v", f)
	}
	// Closed port, and retries that recover a lost packet.
	if f := scanOne(t, config(1)); f.State != StateClosed {
		t.Errorf("closed port: %+v", f)
	}
	cfg = config(serve(t, faults(t, "drop=50,open-resolver")))
	cfg.Retries = 1
	if f := scanOne(t, cfg); f.State != StateOpenResolver {
		t.Errorf("with retries: %+v", f)
	}
}

func TestFactorIsMeasured(t *testing.T) {
	p := Prober{Client: client.Client{Server: "127.0.0.1", Port: serve(t, mockdns.Options{}), Timeout: time.Second}}
	x := p.Ask(context.Background(), "example.test", dnsmsg.TypeA, false)
	// Header, name, type and class; the answer repeats them and adds a record.
	if x.RequestBytes != 12+14+4 || x.ResponseBytes <= x.RequestBytes || x.Factor != 1.9 {
		t.Errorf("%+v", x)
	}
	if got, want := x.Dig("192.0.2.1", 53), "dig +noedns +noall +comments +answer @192.0.2.1 -t A example.test."; got != want {
		t.Errorf("%q", got)
	}
	if got := (Probe{name: "a b;.test", typ: 255, EDNS: true}).Dig("::1", 5); !strings.Contains(got, "+notcp +ignore") || !strings.HasSuffix(got, "-p 5 @::1 -t ANY 'a b;.test.'") {
		t.Errorf("%q", got)
	}
}

func TestMDNS(t *testing.T) {
	ptr, err := dnsmsg.PackName("_ipp._tcp.local")
	if err != nil {
		t.Fatal(err)
	}
	answer := func(flags uint16, n int) mockdns.Options {
		return mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			if q := req.Questions[0]; req.RD() || req.ID != 0 || q.Name != mdns.ServicesName || q.Type != dnsmsg.TypePTR {
				t.Errorf("question: %+v", req)
			}
			resp := &dnsmsg.Message{ID: 0x0208, Flags: flags} // any ID, and no question, are fine
			for i := 0; i < n; i++ {
				resp.Answers = append(resp.Answers, dnsmsg.RR{Name: mdns.ServicesName, Type: dnsmsg.TypePTR, Class: 1, TTL: 10, Data: ptr})
			}
			return resp
		}}
	}
	const qr = dnsmsg.FlagQR
	for _, c := range []struct {
		name   string
		server mockdns.Options
		want   State
		detail string
	}{
		{"valid", answer(qr|dnsmsg.FlagAA, 5), StateMDNS, "_ipp._tcp.local, _ipp._tcp.local, _ipp._tcp.local, and 2 more"},
		{"refused", answer(qr|dnsmsg.RcodeRefused, 1), StateInconclusive, "REFUSED"},
		{"empty", answer(qr, 0), StateInconclusive, "no records"},
		{"opcode", answer(qr|1<<11, 1), StateInconclusive, "opcode 1"},
		{"query", answer(0, 1), StateInconclusive, "QR=0"},
	} {
		cfg := config(1)
		cfg.MDNS, cfg.MDNSPort = true, serve(t, c.server)
		res, err := Scan(context.Background(), cfg)
		if err != nil || len(res.Findings) != 2 {
			t.Fatalf("%s: %+v, %v", c.name, res, err)
		}
		// On a private network it is a warning, not a fault.
		if f := res.Findings[1]; f.Service != "mdns" || f.State != c.want || f.Status != report.StatusWarn || !strings.Contains(f.Detail, c.detail) {
			t.Errorf("%s: %+v", c.name, f)
		}
		if res.Warnings != 1 || res.Silent != 1 {
			t.Errorf("%s: %+v", c.name, res)
		}
	}
	for _, raw := range [][]byte{nil, {0, 0}, append([]byte{0x45, 0}, make([]byte, 40)...), append([]byte{0x60, 0}, make([]byte, 40)...)} {
		if m, err := parseMDNS(raw); err == nil {
			t.Errorf("%x was accepted: %v", raw, m)
		}
	}
}

func TestParseTargets(t *testing.T) {
	got, err := ParseTargets(CleanLines([]string{"192.0.2.9/30 # lab", "", "# x", "192.0.2.10 ::ffff:192.0.2.1", "2001:db8::/127"}))
	var list []string
	for _, a := range got {
		list = append(list, a.String())
	}
	if want := "192.0.2.1 192.0.2.8 192.0.2.9 192.0.2.10 192.0.2.11 2001:db8:: 2001:db8::1"; err != nil || strings.Join(list, " ") != want {
		t.Errorf("%q, %v", list, err)
	}
	if got, err := ParseTargets([]string{"10.0.0.0/22"}); err != nil || len(got) != MaxTargets {
		t.Errorf("/22: %d, %v", len(got), err)
	}
	if got, err := ParseTargets([]string{"255.255.255.254/31"}); err != nil || len(got) != 2 {
		t.Errorf("the end of the address space: %v, %v", got, err)
	}
	for _, bad := range []string{"example.com", "192.0.2.1:53", "10.0.0.0/21", "0.0.0.0/0", "2001:db8::/64", "::/0", "0.0.0.0", "::", "224.0.0.251", "255.255.255.255", ""} {
		if got, err := ParseTargets([]string{bad}); err == nil {
			t.Errorf("%q was accepted: %v", bad, got)
		}
	}
}

func TestValidate(t *testing.T) {
	if err := config(53).Validate(); err != nil {
		t.Error(err)
	}
	for name, change := range map[string]func(*Config){
		"no targets":   func(c *Config) { c.Targets = nil },
		"many targets": func(c *Config) { c.Targets = make([]netip.Addr, MaxTargets+1) },
		"port":         func(c *Config) { c.Port = 0 },
		"mdns port":    func(c *Config) { c.MDNS = true },
		"timeout":      func(c *Config) { c.Timeout = 0 },
		"retries":      func(c *Config) { c.Retries = MaxRetries + 1 },
		"rate":         func(c *Config) { c.Rate = MaxRate + 1 },
		"parallel":     func(c *Config) { c.Parallel = MaxParallel + 1 },
		"factor":       func(c *Config) { c.MinFactor = 1 },
		"zones":        func(c *Config) { c.Zones = make([]string, MaxZones+1) },
	} {
		c := config(53)
		change(&c)
		if _, err := Scan(context.Background(), c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRateAndInterruption(t *testing.T) {
	cfg := config(serve(t, mockdns.Options{}))
	cfg.Rate = 20 // 50 ms apart
	for i := 0; i < 3; i++ {
		cfg.Targets = append(cfg.Targets, cfg.Targets[0])
	}
	start := time.Now()
	res, err := Scan(context.Background(), cfg)
	if took := time.Since(start); err != nil || res.Queries != 8 || took < 350*time.Millisecond {
		t.Errorf("%d queries in %s, %v", res.Queries, took, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if res, err := Scan(ctx, cfg); err != nil || !res.Interrupted || len(res.Findings) == 4 {
		t.Errorf("interrupted: %+v, %v", res, err)
	}
}

// A server that refuses EDNS says nothing about the size of its answers with that, so
// they are measured without EDNS.
func TestScanWithoutEDNS(t *testing.T) {
	server := func(large uint16) mockdns.Options {
		return mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			q := req.Questions[0]
			if _, edns := req.OPT(); edns {
				return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.RcodeFormErr}
			}
			if q.Type == large && dnsmsg.EqualName(q.Name, "example.test") {
				return reply(dnsmsg.FlagAA, 16).Handler(req)
			}
			return reply(dnsmsg.RcodeRefused, 0).Handler(req)
		}}
	}
	cfg := config(serve(t, server(dnsmsg.TypeTXT)))
	cfg.Zones = []string{"example.test"}
	f := scanOne(t, cfg)
	if f.State != StateAmplifier || f.Largest != "example.test. TXT" || len(f.Check) != 1 || !strings.Contains(f.Check[0], "+notcp +ignore +noedns") {
		t.Errorf("large without EDNS: %+v", f)
	}
	if len(f.Probes) != 9 { // A, and twice the root NS and three about the zone
		t.Errorf("%d questions", len(f.Probes))
	}
	cfg = config(serve(t, server(0)))
	cfg.Zones = []string{"example.test"}
	if f := scanOne(t, cfg); f.State != StateProtected {
		t.Errorf("small without EDNS: %+v", f)
	}
}
