package dnscompare

import (
	"strings"
	"testing"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

// geo answers by the first octet of the client subnet.
func geo(q *dnsmsg.Message) *dnsmsg.Message {
	m := &dnsmsg.Message{ID: q.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagAA, Questions: q.Questions}
	addr := []byte{192, 0, 2, 1}
	opt, _ := q.OPT()
	info, _ := dnsmsg.ParseOPT(opt)
	if d, ok := info.Option(dnsmsg.EDNSOptionSubnet); ok && len(d) > 4 {
		addr[3] = d[4]
		scope := append([]byte(nil), d...)
		scope[3] = 16
		if d[4] > 200 {
			scope[3] = 0
			addr[3] = 200
		}
		m.AddOPT(1232, false, 0, 0, []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionSubnet, Data: scope}})
	}
	m.Answers = []dnsmsg.RR{{Name: q.Questions[0].Name, Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN, TTL: 60, Data: addr}}
	return m
}

func TestSubnets(t *testing.T) {
	s, err := mockdns.Start(mockdns.Options{UDP: true, Handler: geo})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	code, out, _ := exec("-all", "-types", "A", "-servers", s.UDPAddr, "-subnets", "10.0.0.0/8,10.9.0.0/16,11.0.0.1", "www.a.test")
	for _, want := range []string{"for 10.0.0.0/8", "10.9.0.0/16, answer good for a /16", "11.0.0.0/24", "extra   www.a.test A 192.0.2.11", "1 of 2 answer(s) differ"} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("exit %d, no %q in\n%s", code, want, out)
		}
	}
	if code, out, _ := exec("-json", "-types", "A", "-servers", s.UDPAddr, "-subnets", "10.0.0.0/8,10.9.0.0/16", "www.a.test"); code != 0 ||
		!strings.Contains(out, `"subnet_scope": 16`) || !strings.Contains(out, `"subnet": "10.9.0.0/16"`) {
		t.Errorf("-json: %d\n%s", code, out)
	}
	if code, out, _ := exec("-types", "A", "-servers", s.UDPAddr, "-subnets", "201.0.0.0/8,202.0.0.0/8", "www.a.test"); code != 0 ||
		!strings.Contains(out, "2 answer(s) with scope /0") {
		t.Errorf("scope 0: %d\n%s", code, out)
	}
	if code, out, _ := exec("-types", "A", "-servers", start(t, "192.0.2.1"), "-subnets", "10.0.0.0/8,11.0.0.0/8", "www.a.test"); code != 0 ||
		!strings.Contains(out, "2 answer(s) without the client subnet option") {
		t.Errorf("server that ignores it: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"-servers", "a,b", "-subnets", "10.0.0.0/8,11.0.0.0/8", "x.test"}, {"-servers", "a", "-subnets", "10.0.0.0/8", "x.test"},
		{"-servers", "a", "-subnets", "x,y", "x.test"}, {"-servers", "a", "-subnets", "10.0.0.0/8,11.0.0.0/8", "-save", "f", "x.test"}} {
		if code, _, errOut := exec(args...); code != 2 || errOut == "" {
			t.Errorf("run(%q) = %d", args, code)
		}
	}
}
