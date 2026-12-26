package delegation

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
)

func labConfig(zone string) Config {
	return Config{
		Zone:     zone,
		Roots:    []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}},
		Exchange: mockdns.LabExchange(),
	}
}

func find(r *report.Report, id, name string) *report.Result {
	for i := range r.Results {
		if r.Results[i].ID == id && strings.HasPrefix(r.Results[i].Name, name) {
			return &r.Results[i]
		}
	}
	return nil
}

// TestLab checks, for every zone of the lab, the findings it was built to
// show, and that nothing else failed or warned.
func TestLab(t *testing.T) {
	const pass, fail, warn, info, skip = report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo, report.StatusSkip
	type want struct {
		id, name string
		status   report.Status
		detail   string
	}
	for _, tc := range []struct {
		zone string
		exit int
		want []want
	}{
		{"good.test", 0, []want{
			{"delegation.parent", "", pass, "zone test lists ns1.good.test, ns2.good.test"},
			{"delegation.glue-match", "", pass, ""}, {"delegation.diversity", "", pass, "2 different /24"},
			{"ns.tcp", "ns2.good.test/127.0.2.1", pass, ""}, {"consistency.serial", "", pass, "2026010101"},
			{"dnssec.ds", "", pass, "1 of 1"}, {"dnssec.signatures", "", pass, "2 servers"},
		}},
		{"plain.test", 0, []want{{"dnssec.ds", "", info, "not signed"}}},
		{"lame.test", 1, []want{
			{"ns.authoritative", "ns1", pass, ""}, {"ns.authoritative", "ns2", fail, "REFUSED"},
			{"consistency.serial", "", skip, "nothing to compare"},
		}},
		{"dead.test", 1, []want{
			{"ns.udp", "ns2", fail, "no server"}, {"ns.tcp", "ns2", fail, "no server"}, {"ns.authoritative", "ns2", skip, ""},
		}},
		{"stale.test", 0, []want{{"consistency.serial", "", warn, "serial 2026010102 on ns2.stale.test"}}},
		{"mismatch.test", 0, []want{
			{"consistency.parent-child", "", warn, "only in the zone: ns3.mismatch.test"},
			{"ns.udp", "ns3.mismatch.test", pass, ""}, {"ns.recursion", "ns3", warn, ""},
		}},
		{"single.test", 0, []want{
			{"delegation.ns-count", "", warn, "1 nameserver"}, {"delegation.diversity", "", warn, "same /24"},
			{"soa.timers", "", warn, "retry should be shorter"}, {"soa.negative-ttl", "", warn, "604800"},
		}},
		{"noglue.test", 1, []want{
			{"delegation.glue", "", fail, "ns1.noglue.test, ns2.noglue.test"}, {"ns.address", "ns1", fail, ""}, {"ns.address", "ns2", fail, ""},
		}},
		{"badds.test", 0, []want{{"dnssec.ds", "", fail, "no DS matches"}, {"dnssec.signatures", "", pass, ""}}},
		{"badnsec.test", 0, []want{{"dnssec.ds", "", pass, ""}, {"dnssec.signatures", "", pass, ""}}},
		{"expired.test", 0, []want{{"dnssec.ds", "", pass, ""}, {"dnssec.signatures", "", fail, "expired on"}}},
		{"open.test", 0, []want{{"ns.recursion", "ns1", pass, ""}, {"ns.recursion", "ns2", warn, "RA=1"}}},
		{"outside.test", 0, []want{{"delegation.glue", "", pass, "not needed"}, {"ns.udp", "ns2.plain.test", pass, ""},
			{"delegation.sibling-glue", "", pass, "ns1.plain.test, ns2.plain.test"}}},
		{"sibling.test", 0, []want{{"delegation.sibling-glue", "", fail, "circular"}, {"ns.udp", "ns.sibling2.test", pass, ""}, {"delegation.ns-count", "", warn, ""}, {"delegation.diversity", "", warn, ""}}},
		{"loop.test", 1, []want{{"ns.address", "ns.loop2.test", fail, "circular"}, {"delegation.ns-count", "", warn, ""}}},
		{"alias.test", 0, []want{{"ns.cname", "www.plain.test", fail, "web.plain.test"}, {"ns.udp", "www.plain.test/127.0.2.1", pass, ""}}},
		{"missing.test", 1, []want{{"delegation.parent", "", fail, "NXDOMAIN"}}},
		{"www.good.test", 1, []want{{"delegation.parent", "", fail, "part of zone good.test"}}},
	} {
		t.Run(tc.zone, func(t *testing.T) {
			r := runChecked(t, labConfig(tc.zone))
			expected := map[*report.Result]bool{}
			for _, w := range tc.want {
				res := find(r, w.id, w.name)
				if res == nil {
					t.Errorf("no result %s %s", w.id, w.name)
					continue
				}
				expected[res] = true
				if res.Status != w.status || !strings.Contains(res.Detail, w.detail) {
					t.Errorf("%s %s = %s %q, want %s %q", w.id, w.name, res.Status, res.Detail, w.status, w.detail)
				}
			}
			for i := range r.Results {
				if res := &r.Results[i]; !expected[res] && (res.Status == fail || res.Status == warn) {
					t.Errorf("unexpected %s %s %s: %s", res.Status, res.ID, res.Name, res.Detail)
				}
			}
			if got := r.ExitCode(false); got != tc.exit {
				t.Errorf("exit code %d, want %d", got, tc.exit)
			}
		})
	}
}

// TestProfiles checks the problems of the lab with the severities of the profiles.
// What is not listed neither fails nor warns.
func TestProfiles(t *testing.T) {
	type problems = map[string]report.Status
	const fail, warn, info = report.StatusFail, report.StatusWarn, report.StatusInfo
	noIPv6 := problems{"ns.ipv6": fail} // the lab has no IPv6
	and := func(p problems) problems { p["ns.ipv6"] = fail; return p }
	unsigned := func(p problems) problems { p["dnssec.ds"] = fail; return and(p) }
	for _, tc := range []struct {
		zone           string
		zonemaster     problems
		zmExit         int
		rst            problems
		wantInfoOfZone string // a check that zonemaster lowers to INFO
	}{
		{"good.test", nil, 0, noIPv6, ""},
		{"plain.test", nil, 0, unsigned(problems{}), "dnssec.ds"},
		{"lame.test", problems{"ns.authoritative": fail}, 1, unsigned(problems{"ns.authoritative": fail}), ""},
		{"dead.test", problems{"ns.udp": warn, "ns.tcp": warn}, 0, unsigned(problems{"ns.udp": fail, "ns.tcp": fail}), ""},
		{"stale.test", problems{"consistency.serial": warn}, 0, unsigned(problems{}), ""},
		{"mismatch.test", problems{"ns.recursion": warn}, 0, unsigned(problems{"ns.recursion": warn}), "consistency.parent-child"},
		{"single.test", problems{"delegation.ns-count": fail, "delegation.diversity": warn, "soa.timers": warn}, 1, unsigned(problems{"delegation.ns-count": fail}), "soa.negative-ttl"},
		{"badds.test", problems{"dnssec.ds": fail}, 1, and(problems{"dnssec.ds": fail}), ""},
		{"expired.test", problems{"dnssec.signatures": fail}, 1, and(problems{"dnssec.signatures": fail}), ""},
		{"alias.test", problems{"ns.cname": fail}, 1, unsigned(problems{"ns.cname": fail}), ""},
	} {
		for name, want := range map[string]problems{"zonemaster": tc.zonemaster, "icann-rst": tc.rst} {
			p, err := profile.Find(name)
			if err != nil {
				t.Fatal(err)
			}
			cfg := labConfig(tc.zone)
			cfg.Profile = p
			r := runChecked(t, cfg)
			got := problems{}
			for _, res := range r.Results {
				if res.Status == fail || res.Status == warn {
					got[res.ID] = res.Status
				}
			}
			if !maps.Equal(got, want) {
				t.Errorf("%s, %s: %v, want %v", tc.zone, name, got, want)
			}
			exit := 1
			if name == "zonemaster" {
				exit = tc.zmExit
				if tc.wantInfoOfZone != "" && find(r, tc.wantInfoOfZone, "").Status != info {
					t.Errorf("%s: %s is not INFO", tc.zone, tc.wantInfoOfZone)
				}
			}
			if r.ExitCode(false) != exit {
				t.Errorf("%s, %s: exit code %d, want %d", tc.zone, name, r.ExitCode(false), exit)
			}
		}
	}
}

// The root server of this lab also serves the TLD, so the parent answers with
// the zone's own data.
func TestParentServesZone(t *testing.T) {
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: ".", Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\na.root A 127.0.0.1\ntest NS ns.test\nns.test A 127.0.0.1"},
		mockdns.Zone{Name: "test", Records: "@ SOA ns.test h.test 1 7200 3600 1209600 60\n@ NS ns.test\nns.test A 127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	cfg := labConfig("test")
	cfg.Exchange = func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return a.Exchange(spec)
	}
	r := runChecked(t, cfg)
	for _, id := range []string{"delegation.glue", "consistency.parent-child"} {
		if res := find(r, id, ""); res == nil || res.Status != report.StatusSkip {
			t.Errorf("%s = %+v, want SKIP", id, res)
		}
	}
	if r.ExitCode(false) != 0 {
		t.Errorf("results: %+v", r.Results)
	}
}

func TestUnreachableParentIsInconclusive(t *testing.T) {
	cfg := labConfig("good.test")
	cfg.Roots[0].Addr = netip.MustParseAddr("127.0.9.9")
	r := runChecked(t, cfg)
	if r.Verdict() != report.VerdictInconclusive || r.Results[0].Status != report.StatusSkip {
		t.Errorf("verdict %s, results %+v", r.Verdict(), r.Results)
	}
}

func TestCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, ck := range checks {
		reporttest.Check(t, ck.ID, ck.Ref)
		if seen[ck.ID] || ck.ID == "" || ck.Group == "" {
			t.Errorf("bad or duplicate check %+v", ck)
		}
		seen[ck.ID] = true
	}
}

// exchange answers from authorities by address. Others do not exist.
func exchange(t *testing.T, servers map[string][]mockdns.Zone) iterate.Exchanger {
	t.Helper()
	byAddr := map[string]*mockdns.Authority{}
	for addr, zones := range servers {
		a, err := mockdns.NewAuthority(zones...)
		if err != nil {
			t.Fatal(err)
		}
		byAddr[addr] = a
	}
	return func(addr netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		a := byAddr[addr.String()]
		if a == nil {
			return nil, 0, errors.New("no server at " + addr.String())
		}
		return a.Exchange(spec)
	}
}

const soa = "@ SOA ns.test h.test 1 7200 3600 1209600 60\n"

// One server of the parent without the delegation, wherever it comes in the
// order, is a disagreement and not the absence of the zone.
func TestStaleParentServer(t *testing.T) {
	root := mockdns.Zone{Name: ".", Records: soa + "@ NS a.root\na.root A 127.0.0.1\n" +
		"test NS ns1.test\ntest NS ns2.test\nns1.test A 127.0.1.1\nns2.test A 127.0.1.2"}
	apex := soa + "@ NS ns1.test\n@ NS ns2.test\nns1.test A 127.0.1.1\nns2.test A 127.0.1.2\n"
	stale := mockdns.Zone{Name: "test", Records: apex}
	current := mockdns.Zone{Name: "test", Records: apex + "new.test NS ns1.new.test\nns1.new.test A 127.0.2.1"}
	child := mockdns.Zone{Name: "new.test", Records: soa + "@ NS ns1.new.test\nns1.new.test A 127.0.2.1"}
	for name, zones := range map[string][2]mockdns.Zone{"stale first": {stale, current}, "stale last": {current, stale}} {
		cfg := labConfig("new.test")
		cfg.Exchange = exchange(t, map[string][]mockdns.Zone{
			mockdns.LabRoot: {root}, "127.0.1.1": {zones[0]}, "127.0.1.2": {zones[1]}, "127.0.2.1": {child}})
		r := runChecked(t, cfg)
		if res := find(r, "delegation.parent", ""); res == nil || res.Status != report.StatusPass {
			t.Errorf("%s: %+v", name, res)
		}
		if res := find(r, "delegation.parent-consistent", ""); res == nil || res.Status != report.StatusWarn {
			t.Errorf("%s: %+v", name, res)
		}
		if r.ExitCode(false) != 0 {
			t.Errorf("%s: exit code %d", name, r.ExitCode(false))
		}
	}
}

// Nothing was tested, so nothing can be said to be right.
func TestOnlyIPv6Servers(t *testing.T) {
	glue := "ns1.six.test AAAA 2001:db8::1\n"
	run := func(extra string, ipv6 bool) *report.Report {
		servers := map[string][]mockdns.Zone{
			mockdns.LabRoot: {{Name: ".", Records: soa + "@ NS a.root\na.root A 127.0.0.1\ntest NS ns.test\nns.test A 127.0.1.1"}},
			"127.0.1.1":     {{Name: "test", Records: soa + "@ NS ns.test\nns.test A 127.0.1.1\nsix.test NS ns1.six.test\n" + glue + extra}},
		}
		zone := []mockdns.Zone{{Name: "six.test", Records: soa + "@ NS ns1.six.test\n" + glue + extra}}
		servers["2001:db8::1"], servers["127.0.2.1"] = zone, zone
		cfg := labConfig("six.test")
		cfg.IPv6, cfg.Exchange = ipv6, exchange(t, servers)
		return runChecked(t, cfg)
	}
	if r := run("", false); r.Verdict() != report.VerdictInconclusive { // the program exits with 1
		t.Errorf("without IPv6: %s", r.Verdict())
	}
	if r := run("", true); r.Inconclusive != "" || r.ExitCode(false) != 0 {
		t.Errorf("with IPv6: %s, exit code %d", r.Verdict(), r.ExitCode(false))
	}
	if r := run("six.test NS ns2.six.test\nns2.six.test A 127.0.2.1", false); r.Inconclusive != "" || r.ExitCode(false) != 0 {
		t.Errorf("one server with IPv4: %s, exit code %d", r.Verdict(), r.ExitCode(false))
	}
}

// runChecked is Run, and checks the level of every result.
func runChecked(t *testing.T, cfg Config) *report.Report {
	t.Helper()
	r := Run(cfg)
	reporttest.Results(t, r.Results)
	return r
}

// A hostile zone may list thousands of nameservers, to keep us busy or to make us
// query someone else. The list of the parent has the same limit in iterate.
func TestTooManyNameserversInTheZone(t *testing.T) {
	root := mockdns.Zone{Name: ".", Records: soa + "@ NS a.root\na.root A 127.0.0.1\ntest NS ns1.test\nns1.test A 127.0.1.1\n" +
		"other NS ns.other\nns.other A 127.0.1.9\n"}
	for _, tc := range []struct {
		total    int
		followed bool
	}{{iterate.MaxNS, true}, {iterate.MaxNS + 1, false}} {
		zone, other := soa+"@ NS ns1.test\nns1.test A 127.0.1.1\n", soa+"@ NS ns.other\nns.other A 127.0.1.9\n"
		for i := 1; i < tc.total; i++ {
			zone += fmt.Sprintf("@ NS n%d.other.\n", i)
			other += fmt.Sprintf("n%d A 127.0.3.%d\n", i, i)
		}
		cfg := labConfig("test")
		ask := exchange(t, map[string][]mockdns.Zone{mockdns.LabRoot: {root},
			"127.0.1.1": {{Name: "test", Records: zone}}, "127.0.1.9": {{Name: "other", Records: other}}})
		var mu sync.Mutex
		extra := 0
		cfg.Exchange = func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			if dnsmsg.SubdomainOf(spec.Name, "other") || strings.HasPrefix(addr.String(), "127.0.3.") {
				mu.Lock()
				extra++
				mu.Unlock()
			}
			return ask(addr, transport, spec)
		}
		r := runChecked(t, cfg)
		if (extra > 0) != tc.followed {
			t.Errorf("%d nameservers: %d queries about those only in the zone", tc.total, extra)
		}
		res := find(r, "consistency.parent-child", "")
		if res == nil || res.Status != report.StatusWarn || strings.Contains(res.Detail, "more than 64 are not followed") == tc.followed {
			t.Errorf("%d nameservers: %+v", tc.total, res)
		}
		if res := find(r, "ns.udp", "ns1.test"); res == nil || res.Status != report.StatusPass {
			t.Errorf("%d nameservers: the server of the parent: %+v", tc.total, res)
		}
	}
}

// A server that serves the zone over UDP and only answers with errors over TCP is not
// one that works over TCP, whatever the profile calls it.
func TestTCPWithoutAuthority(t *testing.T) {
	const pass, fail, warn = report.StatusPass, report.StatusFail, report.StatusWarn
	rcode := func(code uint16) func(*dnsmsg.Message) {
		return func(m *dnsmsg.Message) { m.Flags, m.Answers, m.Authorities = m.Flags&^0x40f|code, nil, nil }
	}
	const aa = 0x400
	for name, tc := range map[string]struct {
		transports string
		change     func(*dnsmsg.Message)
		tcp, auth  report.Status
		detail     string
	}{
		"REFUSED":         {"tcp", rcode(dnsmsg.RcodeRefused), warn, pass, "over TCP: server answered REFUSED; over UDP"},
		"SERVFAIL":        {"tcp", rcode(dnsmsg.RcodeServFail), warn, pass, "answered SERVFAIL"},
		"AA=0":            {"tcp", func(m *dnsmsg.Message) { m.Flags &^= aa }, warn, pass, "AA=0"},
		"no SOA":          {"tcp", func(m *dnsmsg.Message) { m.Answers = nil }, warn, pass, "no SOA"},
		"malformed":       {"tcp", func(m *dnsmsg.Message) { m.Questions = nil }, fail, pass, "invalid response"},
		"REFUSED in both": {"udp tcp", rcode(dnsmsg.RcodeRefused), pass, fail, ""},
		"REFUSED in UDP":  {"udp", rcode(dnsmsg.RcodeRefused), pass, fail, ""},
	} {
		for _, prof := range []string{"", "zonemaster", "icann-rst"} {
			cfg := labConfig("good.test")
			want := tc.tcp
			if prof != "" {
				p, err := profile.Find(prof)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Profile = p
				if want != pass {
					want = map[string]report.Status{"zonemaster": warn, "icann-rst": fail}[prof]
				}
			}
			ex := cfg.Exchange
			cfg.Exchange = func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
				m, lat, err := ex(addr, transport, spec)
				if err == nil && addr.String() == "127.0.2.1" && strings.Contains(tc.transports, transport) && spec.Type == dnsmsg.TypeSOA && !spec.EDNS {
					tc.change(m)
				}
				return m, lat, err
			}
			r := runChecked(t, cfg)
			got, auth := find(r, "ns.tcp", "ns2"), find(r, "ns.authoritative", "ns2")
			if got.Status != want || auth.Status != tc.auth || !strings.Contains(got.Detail, tc.detail) || r.Inconclusive != "" {
				t.Errorf("%s, profile %q: %s %q, authoritative %s, %q", name, prof, got.Status, got.Detail, auth.Status, r.Inconclusive)
			}
			if other := find(r, "ns.tcp", "ns1"); other.Status != pass {
				t.Errorf("%s: the other server is %s", name, other.Status)
			}
			if tc.tcp == warn && prof == "" && (r.ExitCode(false) != 0 || r.ExitCode(true) != 1) {
				t.Errorf("%s: exit codes %d and %d", name, r.ExitCode(false), r.ExitCode(true))
			}
		}
	}
}
