package propagation

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
)

func labWalker() *iterate.Walker {
	return &iterate.Walker{
		Roots:    []iterate.Server{{Name: "root", Addr: netip.MustParseAddr(mockdns.LabRoot)}},
		Exchange: mockdns.LabExchange(),
	}
}

func TestAuthoritative(t *testing.T) {
	for _, tc := range []struct {
		q          answer.Question
		sets       []string
		unanswered int
	}{
		{answer.Question{Name: "www.good.test", Type: "A"}, []string{"A 192.0.2.80"}, 0},
		{answer.Question{Name: "www.stale.test", Type: "A"}, []string{"A 192.0.2.80", "A 192.0.2.81"}, 0},
		{answer.Question{Name: "www.lame.test", Type: "A"}, []string{"A 192.0.2.80"}, 1},
		{answer.Question{Name: "gone.good.test", Type: "A"}, []string{"NXDOMAIN"}, 0},
		{answer.Question{Name: "www.good.test", Type: "MX"}, []string{"no record of this type"}, 0},
		{answer.Question{Name: "www.plain.test", Type: "A"}, []string{"CNAME web.plain.test"}, 0},
	} {
		exp, err := Authoritative(labWalker(), tc.q)
		if err != nil {
			t.Errorf("%s: %v", tc.q, err)
			continue
		}
		var got []string
		for _, s := range exp.Sets {
			got = append(got, s.String())
		}
		if !reflect.DeepEqual(got, tc.sets) || len(exp.Unanswered) != tc.unanswered {
			t.Errorf("%s: sets %q, unanswered %q", tc.q, got, exp.Unanswered)
		}
	}
	// DS is published by the parent, not by the zone itself.
	exp, err := Authoritative(labWalker(), answer.Question{Name: "good.test", Type: "DS"})
	if err != nil || len(exp.Sets) != 1 || !strings.HasPrefix(exp.Sets[0].String(), "DS ") || exp.Sets[0].Servers[0] != "ns.test/127.0.0.2" {
		t.Errorf("DS: %+v, %v", exp, err)
	}
	if _, err := Authoritative(labWalker(), answer.Question{Name: "www.loop.test", Type: "A"}); err == nil {
		t.Error("no error for a zone without reachable servers")
	}
}

func resolver(t *testing.T, records string) Resolver {
	t.Helper()
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "test", Records: "@ SOA ns.test h.test 1 2 1 9 1\n" + records})
	if err != nil {
		t.Fatal(err)
	}
	s, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	srv, err := answer.ParseServer(s.UDPAddr, 2*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	return Resolver{Server: srv}
}

func TestCheck(t *testing.T) {
	q := answer.Question{Name: "www.good.test", Type: "A"}
	exp, err := Authoritative(labWalker(), q)
	if err != nil {
		t.Fatal(err)
	}
	fresh := resolver(t, "www.good.test 120 A 192.0.2.80")
	old := resolver(t, "www.good.test 45 A 192.0.2.1")
	missing := resolver(t, "")
	dead, _ := answer.ParseServer("tcp://127.0.0.1:1", time.Second, false)

	r := Check(q, exp, []Resolver{fresh, old, missing, {Server: dead}})
	var states []State
	for _, s := range r.Statuses {
		states = append(states, s.State)
	}
	if want := []State{Current, Outdated, Outdated, Unavailable}; !reflect.DeepEqual(states, want) || r.Complete {
		t.Errorf("states %v, complete %v; want %v", states, r.Complete, want)
	}
	if r.Statuses[1].TTL != 45 || r.Statuses[2].Rcode != "NXDOMAIN" {
		t.Errorf("statuses %+v", r.Statuses)
	}
	// A resolver that does not answer says nothing about the propagation.
	if r := Check(q, exp, []Resolver{fresh, {Server: dead}}); !r.Complete {
		t.Errorf("incomplete: %+v", r)
	}
	if r := Check(q, exp, []Resolver{{Server: dead}}); r.Complete {
		t.Error("complete without any answer")
	}
	// Servers of the zone that disagree mean the change has not reached them all.
	stale := answer.Question{Name: "www.stale.test", Type: "A"}
	exp, _ = Authoritative(labWalker(), stale)
	if r := Check(stale, exp, []Resolver{resolver(t, "www.stale.test A 192.0.2.81")}); r.Statuses[0].State != Current || r.Complete {
		t.Errorf("disagreeing zone: %+v", r)
	}
}

func TestExpectedValues(t *testing.T) {
	q := answer.Question{Name: "a.test", Type: "TXT"}
	res := []Resolver{resolver(t, "a.test TXT v=spf1 -all")}
	for _, tc := range []struct {
		want  []string
		state State
	}{{[]string{"v=spf1 -all"}, Current}, {[]string{`"v=spf1 -all"`}, Current}, {[]string{"v=spf1 ~all"}, Outdated}} {
		if r := Check(q, Expected{Values: tc.want}, res); r.Statuses[0].State != tc.state {
			t.Errorf("%q: %+v", tc.want, r.Statuses[0])
		}
	}
	// Expected values may be at the end of a CNAME chain.
	q = answer.Question{Name: "b.test", Type: "A"}
	res = []Resolver{resolver(t, "b.test CNAME c.test\nc.test A 192.0.2.7")}
	if r := Check(q, Expected{Values: []string{"192.0.2.7"}}, res); !r.Complete {
		t.Errorf("CNAME: %+v", r.Statuses[0])
	}
}

func TestJudgeRcodes(t *testing.T) {
	q := answer.Question{Name: "a.test", Type: "A"}
	for rcode, want := range map[string]State{"SERVFAIL": Failing, "REFUSED": Unavailable, "": Unavailable} {
		if got := judge(q, Expected{}, answer.Answer{Rcode: rcode, Error: map[bool]string{true: "timeout"}[rcode == ""]}); got.State != want || got.Error == "" {
			t.Errorf("%q: %+v, want %s", rcode, got, want)
		}
	}
}

func TestPublicResolversParse(t *testing.T) {
	list, err := ParseResolvers(PublicResolvers, time.Second, false)
	if err != nil || len(list) != len(PublicResolvers) {
		t.Fatalf("%d parsed, %v", len(list), err)
	}
	seen := map[string]bool{}
	for _, r := range list {
		addr, err := netip.ParseAddr(r.Server.Client.Server)
		if err != nil || r.Name == "" || seen[addr.String()] {
			t.Errorf("bad or repeated entry %+v", r)
		}
		seen[addr.String()] = true
	}
}

// Only the records that are judged tell when the answer may change.
func TestLifetime(t *testing.T) {
	res := []Resolver{resolver(t, "a.test 300 CNAME b.test\nb.test 20 A 192.0.2.7")}
	q := answer.Question{Name: "a.test", Type: "A"}
	if r := Check(q, Expected{Sets: []Set{{Rcode: "NOERROR", Records: []string{"CNAME c.test"}}}}, res); r.Statuses[0].State != Outdated || r.Statuses[0].TTL != 300 {
		t.Errorf("of the alias: %+v", r.Statuses[0])
	}
	if r := Check(q, Expected{Values: []string{"192.0.2.8"}}, res); r.Statuses[0].State != Outdated || r.Statuses[0].TTL != 300 {
		t.Errorf("of the chain: %+v", r.Statuses[0])
	}
	q.Type = "AAAA"
	res = []Resolver{resolver(t, "a.test AAAA 2001:db8::1")}
	if r := Check(q, Expected{Values: []string{"2001:0DB8:0::1"}}, res); !r.Complete {
		t.Errorf("another way to write the address: %+v", r.Statuses[0])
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

func TestAuthoritativeWithoutEDNS(t *testing.T) {
	w := labWalker()
	w.Exchange = withoutEDNS(w.Exchange)
	exp, err := Authoritative(w, answer.Question{Name: "www.good.test", Type: "A"})
	if err != nil || len(exp.Sets) != 1 || exp.Sets[0].String() != "A 192.0.2.80" || len(exp.Unanswered) != 0 {
		t.Errorf("%+v, %v", exp, err)
	}
}
