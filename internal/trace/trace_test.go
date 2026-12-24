package trace

import (
	"net/netip"
	"strings"
	"testing"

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
