package iterate

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

// labWalker walks the mock lab in memory.
func labWalker(t *testing.T) *Walker {
	t.Helper()
	return &Walker{
		Roots:    []Server{{"lab-root", netip.MustParseAddr(mockdns.LabRoot)}},
		Exchange: mockdns.LabExchange(),
	}
}

func TestFind(t *testing.T) {
	w := labWalker(t)
	cut, err := w.Find("Good.Test.")
	if err != nil {
		t.Fatal(err)
	}
	if cut.Zone != "good.test" || cut.Parent.Zone != "test" || cut.Authoritative {
		t.Errorf("cut = %+v, parent %+v", cut, cut.Parent)
	}
	if want := []string{"ns1.good.test", "ns2.good.test"}; !reflect.DeepEqual(cut.NS, want) {
		t.Errorf("NS = %v, want %v", cut.NS, want)
	}
	if g := cut.Glue["ns1.good.test"]; len(g) != 1 || g[0].String() != "127.0.1.1" {
		t.Errorf("glue = %v", cut.Glue)
	}

	for name, nx := range map[string]bool{"missing.test": true, "www.good.test": false, "a.b.missing.test": true} {
		_, err := w.Find(name)
		var nd *NotDelegatedError
		if !errors.As(err, &nd) || nd.NXDomain != nx {
			t.Errorf("Find(%s) = %v, want NotDelegated with NXDomain=%v", name, err, nx)
		}
	}
}

func TestServersWithoutGlue(t *testing.T) {
	w := labWalker(t)
	cut, err := w.Find("outside.test")
	if err != nil {
		t.Fatal(err)
	}
	servers, err := w.Servers(cut, 0)
	if err != nil || len(servers) != 2 || servers[1].String() != "ns2.plain.test/127.0.2.1" {
		t.Errorf("servers = %v, %v", servers, err)
	}
}

func TestCircularDependencyEnds(t *testing.T) {
	w := labWalker(t)
	cut, err := w.Find("loop.test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Servers(cut, 0); err == nil || !strings.Contains(err.Error(), "circular") {
		t.Errorf("err = %v, want a circular dependency", err)
	}
}

func TestAddressesFollowsCNAME(t *testing.T) {
	h, err := labWalker(t).Addresses("www.plain.test")
	if err != nil || h.CNAME != "web.plain.test" || len(h.Addrs) != 1 {
		t.Errorf("host = %+v, %v", h, err)
	}
}

func TestUnreachableRoot(t *testing.T) {
	w := labWalker(t)
	w.Roots = []Server{{"gone", netip.MustParseAddr("127.0.9.9")}}
	var nd *NotDelegatedError
	if _, err := w.Find("good.test"); err == nil || errors.As(err, &nd) {
		t.Errorf("err = %v, want a failure to ask", err)
	}
}

func TestParseRoots(t *testing.T) {
	if r, err := ParseRoots(""); err != nil || len(r) != 13 {
		t.Errorf("default roots: %v, %v", r, err)
	}
	if r, err := ParseRoots("127.0.0.1, ::1"); err != nil || len(r) != 2 {
		t.Errorf("custom roots: %v, %v", r, err)
	}
	if _, err := ParseRoots("ns.example"); err == nil {
		t.Error("host name accepted as a root address")
	}
}

func TestAnyAnswers(t *testing.T) {
	ex := mockdns.LabExchange() // only LabRoot answers
	if anyAnswers([]string{"2001:db8::1", "2001:db8::2"}, ex) {
		t.Error("answer from servers that do not exist")
	}
	if !anyAnswers([]string{"2001:db8::1", mockdns.LabRoot}, ex) {
		t.Error("the answer of one server is enough")
	}
}

// maze is a TLD with zones z0, z1... that all have the same nameservers, one in
// each of them and without glue.
func maze(t *testing.T, zones int) (*Walker, *int) {
	t.Helper()
	records := "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test\nns.test A 127.0.0.2\n"
	for i := 0; i < zones; i++ {
		for j := 0; j < zones; j++ {
			records += fmt.Sprintf("z%d.test NS ns.z%d.test\n", i, j)
		}
	}
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: ".", Records: "@ SOA a.root h.root 1 2 1 9 1\n@ NS a.root\na.root A 127.0.0.1\ntest NS ns.test\nns.test A 127.0.0.2"},
		mockdns.Zone{Name: "test", Records: records})
	if err != nil {
		t.Fatal(err)
	}
	queries := new(int)
	return &Walker{
		Roots: []Server{{"root", netip.MustParseAddr("127.0.0.1")}},
		Exchange: func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			*queries++
			return a.Exchange(spec)
		},
	}, queries
}

// Without a limit this takes N^8 steps, all of them without a query.
func TestMazeOfDelegationsEnds(t *testing.T) {
	w, queries := maze(t, 20)
	cut, err := w.Find("z0.test")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := w.Servers(cut, 0); err == nil {
		t.Error("found addresses that do not exist")
	}
	if d := time.Since(start); d > 5*time.Second || *queries > 1000 {
		t.Errorf("took %s and %d queries", d, *queries)
	}
}

func TestSlowServersEnd(t *testing.T) {
	w, _ := maze(t, 5)
	if _, err := w.Find("z0.test"); err != nil {
		t.Fatal(err)
	}
	w.busy["outer.test"], w.started = true, time.Now().Add(-2*maxLookupTime)
	if _, err := w.Addresses("ns.z1.test"); err == nil || !strings.Contains(err.Error(), "gave up") {
		t.Errorf("err = %v", err)
	}
	if _, _, err := w.walk("z4.test"); err == nil || !strings.Contains(err.Error(), "gave up") {
		t.Errorf("err = %v", err)
	}
}

func TestReferralLimits(t *testing.T) {
	w, _ := maze(t, MaxNS+1)
	if _, err := w.Find("z0.test"); err == nil || !strings.Contains(err.Error(), "65 nameservers listed") {
		t.Errorf("err = %v", err)
	}
	m := &dnsmsg.Message{}
	for i := 0; i < 100; i++ {
		m.Additionals = append(m.Additionals, dnsmsg.RR{Name: "ns.x.test", Type: dnsmsg.TypeA, Data: []byte{192, 0, 2, 1}})
	}
	if g := Glue(m, "test", []string{"ns.x.test"}); len(g["ns.x.test"]) != 1 {
		t.Errorf("glue = %v", g)
	}
	for i := range m.Additionals {
		m.Additionals[i].Data = []byte{192, 0, 2, byte(i)}
	}
	if g := Glue(m, "test", []string{"ns.x.test"}); len(g["ns.x.test"]) != maxAddrs {
		t.Errorf("%d addresses", len(g["ns.x.test"]))
	}
}

// A server that is not authoritative cannot say that a name does not exist.
func TestNXDomainWithoutAuthority(t *testing.T) {
	w := labWalker(t)
	ask := w.Exchange
	lame := Server{"lame", netip.MustParseAddr("127.0.9.8")}
	w.Exchange = func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		if addr != lame.Addr {
			return ask(addr, transport, spec)
		}
		m, err := dnsmsg.NewQuery(1, spec.Name, spec.Type)
		if err == nil {
			m.Flags |= dnsmsg.FlagQR
			m.SetRcode(dnsmsg.RcodeNXDomain)
		}
		return m, 0, err
	}
	w.Roots = append([]Server{lame}, w.Roots...)
	if cut, err := w.Find("good.test"); err != nil || cut.Zone != "good.test" {
		t.Errorf("%+v, %v", cut, err)
	}
}

// A dot inside a label does not separate zones.
func TestEscapedDot(t *testing.T) {
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: ".", Records: ". SOA a. h. 1 2 1 9 1\n. NS a.\na. A 192.0.2.1\ntest. NS ns.test.\nns.test. A 192.0.2.1"},
		mockdns.Zone{Name: "test", Records: "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test\nns.test A 192.0.2.1\nb.test NS ns.b.test\nns.b.test A 192.0.2.2\na\\.b.test NS ns.test"})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	w := &Walker{Roots: []Server{{"root", netip.MustParseAddr("192.0.2.1")}}, Exchange: func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		asked = append(asked, spec.Name)
		return a.Exchange(spec)
	}}
	cut, err := w.Find(`a\.b.test`)
	if err != nil || cut.Parent.Zone != "test" || !reflect.DeepEqual(asked, []string{"test", `a\.b.test`}) {
		t.Errorf("%+v, %v, asked %q", cut, err, asked)
	}
}

// The parent may send only part of the glue without TC (RFC 9471 section 3.1
// asks for TC only for what does not fit): the rest is looked up.
func TestPartialGlue(t *testing.T) {
	a, err := mockdns.NewAuthority(
		mockdns.Zone{Name: "test", Records: "@ SOA ns.test h.test 1 2 1 9 1\n@ NS ns.test\nb.test NS ns1.b.test\nb.test NS ns2.b.test\nns1.b.test A 192.0.2.2"},
		mockdns.Zone{Name: "b.test", Records: "@ SOA ns1.b.test h.test 1 2 1 9 1\n@ NS ns1.b.test\n@ NS ns2.b.test\nns1.b.test A 192.0.2.2\nns2.b.test A 192.0.2.3"})
	if err != nil {
		t.Fatal(err)
	}
	w := &Walker{Exchange: func(_ netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		return a.Exchange(spec)
	}}
	cut := &Cut{Zone: "b.test", Parent: &Cut{Zone: "test"}, Referral: Referral{NS: []string{"ns1.b.test", "ns2.b.test"},
		Glue: map[string][]netip.Addr{"ns1.b.test": {netip.MustParseAddr("192.0.2.2")}}}}
	w.init()
	w.cuts["test"], w.cuts["b.test"] = cut.Parent, cut
	servers, err := w.Servers(cut, 0)
	if err != nil || len(servers) != 2 || servers[1].String() != "ns2.b.test/192.0.2.3" {
		t.Errorf("%v, %v", servers, err)
	}
}

// After the deadline nothing is sent, also inside a walk with many servers.
func TestUntil(t *testing.T) {
	asked := 0
	lab := mockdns.LabExchange()
	count := func(addr netip.Addr, transport string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		asked++
		return lab(addr, transport, spec)
	}
	w := labWalker(t)
	w.Exchange = Until(time.Now().Add(time.Hour), count)
	cut, err := w.Find("outside.test")
	if err != nil || asked == 0 {
		t.Fatalf("before the deadline: %v, %d queries", err, asked)
	}
	asked = 0
	w, cut.Glue = labWalker(t), nil // without what was learned
	w.Exchange = Until(time.Now().Add(-time.Second), count)
	if _, err := w.Servers(cut, 0); err == nil || !strings.Contains(err.Error(), ErrDeadline.Error()) {
		t.Errorf("Servers = %v", err)
	}
	if _, err := w.Find("good.test"); err == nil || !strings.Contains(err.Error(), ErrDeadline.Error()) {
		t.Errorf("Find = %v", err)
	}
	if _, _, err := w.Exchange(netip.MustParseAddr(mockdns.LabRoot), "udp", client.QuerySpec{Name: "."}); !errors.Is(err, ErrDeadline) {
		t.Errorf("Exchange = %v", err)
	}
	if asked != 0 {
		t.Errorf("%d queries after the deadline", asked)
	}
}

func TestLimit(t *testing.T) {
	asked := 0
	ex := func(netip.Addr, string, client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
		asked++
		return nil, 0, nil
	}
	ask := func(l *Limit) error {
		_, _, err := l.Exchanger(ex)(netip.Addr{}, "udp", client.QuerySpec{})
		return err
	}
	var none *Limit
	l := NewLimit(time.Hour)
	if none.Over() || l.Over() || ask(none) != nil || ask(l) != nil || asked != 2 {
		t.Errorf("in time: %d questions", asked)
	}
	l.End()
	if !l.Over() || !errors.Is(ask(l), ErrDeadline) || !errors.Is(ask(NewLimit(-time.Second)), ErrDeadline) || asked != 2 {
		t.Errorf("too late: %d questions", asked)
	}
}

// The names of the servers of .com and .net are in a zone whose servers are under .com, as
// on the Internet: only the glue of .net, which is inside it, starts the chain.
func TestStrictGlueIsShared(t *testing.T) {
	zones := map[string][]mockdns.Zone{
		"127.0.0.1": {{Name: ".", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS r\nr A 127.0.0.1\ncom NS a.gtld.net\nnet NS a.gtld.net\na.gtld.net A 127.0.0.2"}},
		"127.0.0.2": {{Name: "com", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS a.gtld.net\nnst.com NS ns.nst.com\nns.nst.com A 127.0.0.3\nhost.com NS ns.host.com\nns.host.com A 127.0.0.4\nx.com NS ns.host.com"},
			{Name: "net", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS a.gtld.net\ngtld.net NS ns.nst.com"}},
		"127.0.0.3": {{Name: "nst.com", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS ns.nst.com\nns.nst.com A 127.0.0.3"},
			{Name: "gtld.net", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS ns.nst.com\na.gtld.net A 127.0.0.2"}},
		"127.0.0.4": {{Name: "host.com", Records: "@ SOA r. r. 1 1 1 1 1\n@ NS ns.host.com\nns.host.com A 127.0.0.4"}},
	}
	lab := map[string]*mockdns.Authority{}
	for addr, z := range zones {
		a, err := mockdns.NewAuthority(z...)
		if err != nil {
			t.Fatal(err)
		}
		lab[addr] = a
	}
	w := &Walker{Exchange: mockdns.Exchange(lab), Roots: []Server{{Name: "r", Addr: netip.MustParseAddr("127.0.0.1")}}, StrictGlue: true}
	if h, err := w.Addresses("ns.host.com"); err != nil || len(h.Addrs) != 1 || h.Addrs[0].String() != "127.0.0.4" {
		t.Errorf("%+v, %v", h, err)
	}
	cut, err := w.Find("x.com")
	if err != nil || len(cut.Glue) != 0 {
		t.Errorf("glue of a sibling was taken: %+v, %v", cut, err)
	}
}
