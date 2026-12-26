package validate

import (
	"net"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/answer"
	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/dnssec"
	"dnstoolkit/internal/iterate"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

// A hostile zone chooses how many questions a name takes, so the whole run has a
// deadline. What is left is not known, which is not the same as false.
func TestDeadline(t *testing.T) {
	key := dnssec.NewSigner("k", time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	deep := strings.Repeat("a.", 40) + "x.test"
	a, err := mockdns.NewAuthority(mockdns.Zone{Name: "x.test", Signer: key, Records: "@ SOA ns.x.test h.x.test 1 2 1 9 60\n@ NS ns.x.test\nns.x.test A 192.0.2.1\n" +
		deep + " A 192.0.2.2\nhost.x.test A 127.0.0.1\n_443._tcp.host.x.test TLSA 3 1 1 " + strings.Repeat("ab", 32)})
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := ParseAnchors(dsText(key.Key, 2, true))
	if err != nil {
		t.Fatal(err)
	}
	// late is the number of questions after which the time is over.
	validator := func(late int) (*Validator, *int) {
		asked := 0
		v := &Validator{Anchors: anchors, Deadline: time.Now().Add(time.Hour)}
		if late == 0 {
			v.Deadline = time.Now().Add(-time.Second)
		}
		v.Ask = func(_, name string, typ uint16) (*dnsmsg.Message, error) {
			if asked++; asked == late {
				v.Deadline = time.Now().Add(-time.Second)
			}
			m, _, err := a.Exchange(client.QuerySpec{Name: name, Type: typ, EDNS: true, DO: true})
			return m, err
		}
		return v, &asked
	}

	v, asked := validator(-1)
	if got := v.Validate(deep, dnsmsg.TypeA); got.Status != Secure || *asked < 40 {
		t.Fatalf("in time: %s, %s, %d questions", got.Status, got.Reason, *asked)
	}
	for _, late := range []int{0, 1, 3} {
		v, asked := validator(late)
		r, outcomes := runChecked(t, Config{Validator: v, Questions: []answer.Question{{Name: deep, Type: "A"}, {Name: "host.x.test", Type: "A"}}})
		if *asked != late {
			t.Errorf("late=%d: %d questions", late, *asked)
		}
		for _, o := range outcomes {
			if o.Status != Indeterminate || !strings.Contains(o.Reason, iterate.ErrDeadline.Error()) {
				t.Errorf("late=%d, %s: %s, %s", late, o.Name, o.Status, o.Reason)
			}
		}
		if r.Inconclusive == "" || r.Summary.Fail != 0 {
			t.Errorf("late=%d: inconclusive %q, %+v", late, r.Inconclusive, r.Summary)
		}
	}

	// The resolver is not asked for its verdict, and no service is connected to.
	v, _ = validator(0)
	srv, err := answer.ParseServer("127.0.0.1:1", time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := runChecked(t, Config{Validator: v, Resolver: &srv, Questions: []answer.Question{{Name: "host.x.test", Type: "A"}}})
	if got := find(r, chkResolver.ID); got.Status != report.StatusSkip || got.Detail != iterate.ErrDeadline.Error() {
		t.Errorf("resolver: %+v", got)
	}
	for _, addresses := range []bool{false, true} {
		v, _ := validator(-1)
		ask, last := v.Ask, dnsmsg.TypeTLSA
		if addresses {
			last = dnsmsg.TypeAAAA
		}
		v.Ask = func(zone, name string, typ uint16) (*dnsmsg.Message, error) {
			if typ == last {
				v.Deadline = time.Now().Add(-time.Second)
			}
			return ask(zone, name, typ)
		}
		dial := func(string, string, time.Duration) (net.Conn, error) {
			t.Error("connected after the deadline")
			return nil, net.ErrClosed
		}
		r, _ := runChecked(t, Config{Validator: v, Dane: []Dane{{Host: "host.x.test", Port: 443, Dial: dial}}})
		if got := find(r, chkCert.ID); got.Status != report.StatusSkip || got.Detail != iterate.ErrDeadline.Error() || (got.Name == "127.0.0.1:443") != addresses {
			t.Errorf("addresses=%v: %+v", addresses, got)
		}
		if r.Inconclusive == "" || r.Partial || r.Summary.Fail != 0 {
			t.Errorf("addresses=%v: %q, %+v", addresses, r.Inconclusive, r.Summary)
		}
	}
}

// The proof that www.badnsec.test is not delegated is wrong, and its signature settles
// it. Between one and the other the time may be over, which does not make it false.
func TestDeadlineAfterBrokenProof(t *testing.T) {
	for late := 1; ; late++ {
		v := lab(t)
		ask, asked := v.Ask, 0
		v.Deadline = time.Now().Add(time.Hour)
		v.Ask = func(zone, name string, typ uint16) (*dnsmsg.Message, error) {
			if asked++; asked == late {
				defer func() { v.Deadline = time.Now().Add(-time.Second) }()
			}
			return ask(zone, name, typ)
		}
		got := v.Validate("www.badnsec.test", dnsmsg.TypeA)
		if asked < late { // it ended before
			if got.Status != Secure || late < 6 {
				t.Errorf("in time: %s, %s, %d questions", got.Status, got.Reason, asked)
			}
			return
		}
		if got.Status == Bogus {
			t.Errorf("late=%d: %s", late, got.Reason)
		}
	}
}

func find(r *report.Report, id string) report.Result {
	for _, x := range r.Results {
		if x.ID == id {
			return x
		}
	}
	return report.Result{}
}
