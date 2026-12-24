package iterate

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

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
