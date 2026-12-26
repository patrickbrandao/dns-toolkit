package trace

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
)

func lab(name string, typ uint16) Config {
	return Config{Name: name, Type: typ, Exchange: mockdns.LabExchange(),
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}}}
}

func TestLab(t *testing.T) {
	for _, tc := range []struct {
		name     string
		typ      uint16
		outcome  string
		zones    string
		record   string
		problems []string
	}{
		{"www.good.test", dnsmsg.TypeA, Answer, ". test good.test", "192.0.2.80", nil},
		{"www.outside.test", dnsmsg.TypeA, Answer, ". test outside.test", "192.0.2.80", nil},
		{"none.good.test", dnsmsg.TypeA, NoName, ". test good.test", "", nil},
		{"www.good.test", dnsmsg.TypeMX, NoData, ". test good.test", "", nil},
		{"none.test", dnsmsg.TypeA, NoName, ". test", "", nil},
		{"www.lame.test", dnsmsg.TypeA, Answer, ". test lame.test", "192.0.2.80", []string{"ns2.lame.test (127.0.2.1): answered REFUSED"}},
		{"www.dead.test", dnsmsg.TypeA, Answer, ". test dead.test", "192.0.2.80", []string{"no server at 127.0.9.1"}},
		{"www.stale.test", dnsmsg.TypeA, Answer, ". test stale.test", "192.0.2.", []string{"disagrees with the others"}},
		{"www.loop.test", dnsmsg.TypeA, Failed, ". test loop.test", "", []string{"circular dependency", "no server of zone loop.test"}},
	} {
		res := Run(lab(tc.name, tc.typ))
		var zones []string
		for _, s := range res.Steps {
			zones = append(zones, s.Zone)
		}
		if res.Outcome != tc.outcome || strings.Join(zones, " ") != tc.zones || !strings.Contains(strings.Join(res.Records, "\n"), tc.record) {
			t.Errorf("%s: %s via %v, %v", tc.name, res.Outcome, zones, res.Records)
		}
		if len(res.Problems) != len(tc.problems) {
			t.Errorf("%s: problems %q", tc.name, res.Problems)
			continue
		}
		for i, want := range tc.problems {
			if !strings.Contains(res.Problems[i], want) {
				t.Errorf("%s: problem %q, want %q", tc.name, res.Problems[i], want)
			}
		}
	}
	cfg := lab("www.good.test", dnsmsg.TypeA)
	cfg.First = true
	if res := Run(cfg); res.Outcome != Answer || len(res.Steps[2].Responses) != 1 {
		t.Errorf("First: %+v", res)
	}
}

// steps answers from the root, which delegates test, and from the servers of
// test, by address.
func steps(t *testing.T, delegation string, servers map[string]string) iterate.Exchanger {
	t.Helper()
	const soa = "@ SOA ns.test h.test 1 7200 3600 1209600 60\n"
	zones := map[string]*mockdns.Authority{}
	for addr, z := range servers {
		a, err := mockdns.NewAuthority(mockdns.Zone{Name: "test", Records: soa + "@ NS ns1.test\n@ NS ns2.test\n" + z})
		if err != nil {
			t.Fatal(err)
		}
		zones[addr] = a
	}
	root, err := mockdns.NewAuthority(mockdns.Zone{Name: ".", Records: soa + "@ NS a.root\na.root A 127.0.0.1\n" + delegation})
	if err != nil {
		t.Fatal(err)
	}
	zones[mockdns.LabRoot] = root
	return func(addr netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if a := zones[addr.String()]; a != nil {
			return a.Exchange(spec)
		}
		return nil, 0, errors.New("no server at " + addr.String())
	}
}

func TestAliasToMissingNameIsAnAnswer(t *testing.T) {
	cfg := lab("www.test", dnsmsg.TypeA)
	cfg.Exchange = steps(t, "test NS ns1.test\nns1.test A 127.0.1.1", map[string]string{"127.0.1.1": "www.test CNAME gone.test\nns1.test A 127.0.1.1"})
	if res := Run(cfg); res.Outcome != Answer || len(res.Records) != 1 || len(res.Problems) != 0 {
		t.Errorf("%+v", res)
	}
}

// A server that cannot be asked is part of the report.
func TestServersWithOnlyIPv6(t *testing.T) {
	cfg := lab("www.test", dnsmsg.TypeA)
	cfg.Exchange = steps(t, "test NS ns1.test\ntest NS ns2.test\nns1.test A 127.0.1.1\nns2.test AAAA 2001:db8::1",
		map[string]string{"127.0.1.1": "www.test A 192.0.2.1\nns1.test A 127.0.1.1\nns2.test AAAA 2001:db8::1", "2001:db8::1": "www.test A 192.0.2.1"})
	res := Run(cfg)
	if res.Outcome != Answer || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "ns2.test") || !strings.Contains(res.Problems[0], "IPv6") {
		t.Errorf("without IPv6: %+v", res)
	}
	cfg.IPv6 = true
	if res := Run(cfg); res.Outcome != Answer || len(res.Problems) != 0 || len(res.Steps[1].Responses) != 2 {
		t.Errorf("with IPv6: %+v", res)
	}
}

func TestSmallDifferencesAreSeen(t *testing.T) {
	for name, tc := range map[string]struct {
		typ  uint16
		a, b string
		same bool
	}{
		"case of text":     {dnsmsg.TypeTXT, `TXT "Key"`, `TXT "key"`, false},
		"case of a name":   {dnsmsg.TypeMX, "MX 1 Mail.test", "MX 1 mail.test", true},
		"end of long data": {65280, `TYPE65280 \# 40 ` + strings.Repeat("00", 40), `TYPE65280 \# 40 ` + strings.Repeat("00", 39) + "01", false},
	} {
		cfg := lab("www.test", tc.typ)
		cfg.Exchange = steps(t, "test NS ns1.test\ntest NS ns2.test\nns1.test A 127.0.1.1\nns2.test A 127.0.1.2",
			map[string]string{"127.0.1.1": "www.test " + tc.a, "127.0.1.2": "www.test " + tc.b})
		if res := Run(cfg); res.Outcome != Answer || (len(res.Problems) == 0) != tc.same {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// withoutEDNS is ex with servers that refuse EDNS.
func withoutEDNS(ex iterate.Exchanger) iterate.Exchanger {
	return func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if spec.EDNS {
			return &dnsmsg.Message{Flags: dnsmsg.FlagQR | dnsmsg.RcodeFormErr}, 0, nil
		}
		return ex(addr, transport, spec)
	}
}

func TestServersWithoutEDNS(t *testing.T) {
	cfg := lab("www.good.test", dnsmsg.TypeA)
	cfg.Exchange = withoutEDNS(cfg.Exchange)
	res := Run(cfg)
	if res.Outcome != Answer || len(res.Problems) != 0 || !res.Steps[0].Responses[0].NoEDNS {
		t.Errorf("%+v", res)
	}
	cfg.DO = true // needs EDNS
	if res = Run(cfg); res.Outcome != Failed {
		t.Errorf("with DO=1: %+v", res)
	}
}

// Wherever the time ends, nothing else is asked, and what is missing is not a fault.
func TestLimit(t *testing.T) {
	for _, first := range []bool{false, true} {
		for _, name := range []string{"www.good.test", "www.outside.test"} {
			for late := 0; ; late++ {
				cfg := lab(name, dnsmsg.TypeA)
				cfg.First, cfg.Parallel, cfg.Limit = first, 1, iterate.NewLimit(time.Hour)
				ex, asked := cfg.Exchange, 0
				cfg.Exchange = func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
					if asked++; asked == late {
						defer cfg.Limit.End()
					}
					return ex(addr, transport, spec)
				}
				if late == 0 {
					cfg.Limit.End()
				}
				res := Run(cfg)
				if asked < late { // it ended before
					if res.Outcome != Answer || res.TimedOut || len(res.Problems) != 0 || late < 3 {
						t.Errorf("%s in time: %+v", name, res)
					}
					break
				}
				if asked != late {
					t.Errorf("%s, late=%d: %d questions", name, late, asked)
				}
				for _, s := range res.Steps {
					for _, r := range s.Responses {
						if r.Outcome == Failed || r.Outcome == Lame || r.Outcome == NotAsked && !res.TimedOut {
							t.Errorf("%s, late=%d: %+v", name, late, r)
						}
					}
				}
				// The last answer may come just in time.
				if res.Outcome != Answer && (res.Outcome != Failed || !res.TimedOut) {
					t.Errorf("%s, late=%d: %+v", name, late, res)
				}
				if len(res.Problems) != 0 {
					t.Errorf("%s, late=%d: %q", name, late, res.Problems)
				}
			}
		}
	}
}

// One server refuses and there is no time for the other: nobody knows if it would answer.
func TestLimitAfterRefusal(t *testing.T) {
	cfg := lab("www.good.test", dnsmsg.TypeA)
	cfg.Parallel, cfg.Limit = 1, iterate.NewLimit(time.Hour)
	ex := cfg.Exchange
	cfg.Exchange = func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		m, lat, err := ex(addr, transport, spec)
		if err == nil && strings.HasPrefix(addr.String(), "127.0.1.") {
			m.Flags, m.Answers = m.Flags&^0xf|dnsmsg.RcodeRefused, nil
			cfg.Limit.End()
		}
		return m, lat, err
	}
	res := Run(cfg)
	if res.Outcome != Failed || !res.TimedOut || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], "REFUSED") {
		t.Errorf("%+v", res)
	}
}
