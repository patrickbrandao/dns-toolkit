package iterate

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

// labWalker walks the mock lab in memory; unknown addresses time out.
func labWalker(t *testing.T) *Walker {
	t.Helper()
	lab := mockdns.Lab()
	return &Walker{
		Roots: []Server{{"lab-root", netip.MustParseAddr(mockdns.LabRoot)}},
		Exchange: func(addr netip.Addr, _ string, spec client.QuerySpec) (*dnsmsg.Message, time.Duration, error) {
			a, ok := lab[addr.String()]
			if !ok {
				return nil, 0, errors.New("no server at " + addr.String())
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
