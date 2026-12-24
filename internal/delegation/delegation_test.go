package delegation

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
	"dnstoolkit/internal/report"
)

func labConfig(zone string) Config {
	lab := mockdns.Lab()
	return Config{
		Zone:  zone,
		Roots: []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}},
		Exchange: func(addr netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			a, ok := lab[addr.String()]
			if !ok {
				return nil, 0, errors.New("timeout")
			}
			raw, _, err := client.BuildQuery(spec)
			if err != nil {
				return nil, 0, err
			}
			req, err := dnsmsg.Unpack(raw)
			if err != nil {
				return nil, 0, err
			}
			out, err := a.Handle(req).Pack()
			if err != nil {
				return nil, 0, err
			}
			m, err := dnsmsg.Unpack(out)
			return m, time.Millisecond, err
		},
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
			{"ns.udp", "ns2", fail, "timeout"}, {"ns.tcp", "ns2", fail, "timeout"}, {"ns.authoritative", "ns2", skip, ""},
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
		{"expired.test", 0, []want{{"dnssec.ds", "", pass, ""}, {"dnssec.signatures", "", fail, "expired on"}}},
		{"open.test", 0, []want{{"ns.recursion", "ns1", pass, ""}, {"ns.recursion", "ns2", warn, "RA=1"}}},
		{"outside.test", 0, []want{{"delegation.glue", "", pass, "not needed"}, {"ns.udp", "ns2.plain.test", pass, ""}}},
		{"loop.test", 1, []want{{"ns.address", "ns.loop2.test", fail, "circular"}, {"delegation.ns-count", "", warn, ""}}},
		{"alias.test", 0, []want{{"ns.cname", "www.plain.test", fail, "web.plain.test"}, {"ns.udp", "www.plain.test/127.0.2.1", pass, ""}}},
		{"missing.test", 1, []want{{"delegation.parent", "", fail, "NXDOMAIN"}}},
		{"www.good.test", 1, []want{{"delegation.parent", "", fail, "part of zone good.test"}}},
	} {
		t.Run(tc.zone, func(t *testing.T) {
			r := Run(labConfig(tc.zone))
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
		raw, _, _ := client.BuildQuery(spec)
		req, _ := dnsmsg.Unpack(raw)
		out, _ := a.Handle(req).Pack()
		m, err := dnsmsg.Unpack(out)
		return m, time.Millisecond, err
	}
	r := Run(cfg)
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
	r := Run(cfg)
	if r.Verdict() != report.VerdictInconclusive || r.Results[0].Status != report.StatusSkip {
		t.Errorf("verdict %s, results %+v", r.Verdict(), r.Results)
	}
}

func TestCheckIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, ck := range checks {
		if seen[ck.ID] || ck.ID == "" || ck.RFC == "" || ck.Group == "" {
			t.Errorf("bad or duplicate check %+v", ck)
		}
		seen[ck.ID] = true
	}
}
