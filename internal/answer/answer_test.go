package answer

import (
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
)

func TestParseServer(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1": "1.1.1.1", "1.1.1.1:5353": "1.1.1.1:5353", "udp://1.1.1.1": "1.1.1.1",
		"tcp://1.1.1.1": "tcp://1.1.1.1:53", "dot://dns.example": "dot://dns.example:853",
		"[2001:db8::1]:54": "[2001:db8::1]:54", "2001:db8::1": "2001:db8::1", "[2001:db8::1]": "2001:db8::1",
		"https://dns.example": "https://dns.example/dns-query", "https://dns.example/q": "https://dns.example/q",
	} {
		s, err := ParseServer(in, time.Second, false)
		if err != nil || s.String() != want {
			t.Errorf("ParseServer(%q) = %q, %v; want %q", in, s, err, want)
		}
	}
	for _, in := range []string{"", "quic://1.1.1.1", "1.1.1.1:99999", "https://"} {
		if _, err := ParseServer(in, time.Second, false); err == nil {
			t.Errorf("ParseServer(%q) accepted", in)
		}
	}
}

func TestParseQuestions(t *testing.T) {
	got, err := ParseQuestions([]string{"Example.com.", "b.test mx,TXT # note", "", "# only a note", "example.com A"}, []string{"A", "NS"})
	want := []Question{{"example.com", "A"}, {"example.com", "NS"}, {"b.test", "MX"}, {"b.test", "TXT"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	// Both names of a type are the same question.
	got, err = ParseQuestions([]string{"a.test TYPE1,A,TYPE999"}, nil)
	if want := []Question{{"a.test", "A"}, {"a.test", "TYPE999"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"a..b", "a.test NOPE"} {
		if _, err := ParseQuestions([]string{bad}, []string{"A"}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFromMessageNormalizes(t *testing.T) {
	name := func(s string) []byte { b, _ := dnsmsg.PackName(s); return b }
	rr := func(owner string, typ uint16, ttl uint32, data []byte) dnsmsg.RR {
		return dnsmsg.RR{Name: owner, Type: typ, Class: dnsmsg.ClassIN, TTL: ttl, Data: data}
	}
	long := make([]byte, 40)
	long[39] = 7
	build := func(rrs ...dnsmsg.RR) Answer {
		q, _ := dnsmsg.NewQuery(1, "a.test", dnsmsg.TypeNS)
		q.Flags |= dnsmsg.FlagQR | dnsmsg.FlagAA
		q.Answers = rrs
		raw, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		m, err := dnsmsg.Unpack(raw)
		if err != nil {
			t.Fatal(err)
		}
		return FromMessage(m)
	}
	a := build(rr("A.test", dnsmsg.TypeNS, 60, name("NS2.a.test")), rr("a.test", dnsmsg.TypeNS, 30, name("ns1.a.test")), rr("a.test", 999, 90, long))
	b := build(rr("a.test", 999, 90, long), rr("a.test", dnsmsg.TypeNS, 30, name("NS1.A.TEST")), rr("a.test", dnsmsg.TypeNS, 60, name("ns2.a.test")))
	if !reflect.DeepEqual(a, b) {
		t.Errorf("equal answers differ:\n%+v\n%+v", a, b)
	}
	if v := a.Values("NS"); !reflect.DeepEqual(v, []string{"ns1.a.test", "ns2.a.test"}) || a.MinTTL() != 30 {
		t.Errorf("values %v, ttl %d", v, a.MinTTL())
	}
	if last := a.Records[len(a.Records)-1].Data; !strings.HasSuffix(last, "07") {
		t.Errorf("long unknown RDATA was shortened: %s", last)
	}
	txt := build(rr("a.test", dnsmsg.TypeTXT, 1, []byte("\x02Ab")))
	if txt.Records[0].Data != `"Ab"` {
		t.Errorf("TXT case changed: %s", txt.Records[0].Data)
	}
}

func TestAskEveryTransport(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	for _, s := range []string{srv.UDPAddr, "tcp://" + srv.TCPAddr, "dot://" + srv.DoTAddr, "https://" + srv.DoHAddr} {
		server, err := ParseServer(s, 3*time.Second, true)
		if err != nil {
			t.Fatal(err)
		}
		a := server.Ask(Question{"example.test", "TXT"}) // larger than a UDP answer
		if a.Error != "" || a.Rcode != "NOERROR" || len(a.Records) != 3 {
			t.Errorf("%s: %+v", s, a)
		}
	}
	host, _, _ := net.SplitHostPort(srv.UDPAddr)
	closed, _ := ParseServer("tcp://"+host+":1", time.Second, false)
	if a := closed.Ask(Question{"example.test", "A"}); a.Error == "" {
		t.Error("no error from a closed port")
	}
}

// Two servers that refuse EDNS must be compared by what they have, not by the refusal.
func TestAskWithoutEDNS(t *testing.T) {
	for name, echo := range map[string]bool{"only the header": false, "with the question": true} {
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			m := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR, Questions: req.Questions}
			if _, edns := req.OPT(); edns {
				m.Flags |= dnsmsg.RcodeFormErr
				if !echo {
					m.Questions = nil
				}
				return m
			}
			m.Answers = []dnsmsg.RR{{Name: "a.test", Type: dnsmsg.TypeA, Class: 1, TTL: 1, Data: []byte{192, 0, 2, 1}}}
			return m
		}})
		if err != nil {
			t.Fatal(err)
		}
		s, err := ParseServer(srv.UDPAddr, 3*time.Second, false)
		if err != nil {
			t.Fatal(err)
		}
		if a := s.Ask(Question{"a.test", "A"}); a.Rcode != "NOERROR" || !a.NoEDNS || len(a.Records) != 1 {
			t.Errorf("%s: %+v", name, a)
		}
		// Send keeps the form of the query, as a replay needs, and options need EDNS.
		if m, _, err := s.Send(client.QuerySpec{Name: "a.test", Type: dnsmsg.TypeA, EDNS: true}); echo && (err != nil || m.Rcode() != dnsmsg.RcodeFormErr) || !echo && err == nil {
			t.Errorf("%s: Send = %v, %v", name, m, err)
		}
		s.Options = []dnsmsg.EDNSOption{{Code: 65001}}
		if a := s.Ask(Question{"a.test", "A"}); a.NoEDNS || len(a.Records) != 0 {
			t.Errorf("%s: with options: %+v", name, a)
		}
		srv.Stop()
	}
}

func TestWithReferral(t *testing.T) {
	name := func(s string) []byte {
		raw, err := dnsmsg.PackName(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	ns := dnsmsg.RR{Name: "Sub.a.test", Type: dnsmsg.TypeNS, Class: 1, TTL: 60, Data: name("NS1.sub.a.test")}
	ds := dnsmsg.RR{Name: "sub.a.test", Type: dnsmsg.TypeDS, Class: 1, TTL: 60, Data: []byte{0, 1, 13, 2, 0xAB}}
	soa := dnsmsg.RR{Name: "a.test", Type: dnsmsg.TypeSOA, Class: 1, Data: append(append(name("."), name(".")...), make([]byte, 20)...)}
	a := dnsmsg.RR{Name: "a.test", Type: dnsmsg.TypeA, Class: 1, Data: []byte{192, 0, 2, 1}}
	for what, tc := range map[string]struct {
		m    dnsmsg.Message
		want int
	}{
		"referral":       {dnsmsg.Message{Authorities: []dnsmsg.RR{ns, ds}}, 2},
		"with AA":        {dnsmsg.Message{Flags: dnsmsg.FlagAA, Authorities: []dnsmsg.RR{ns}}, 0},
		"NODATA":         {dnsmsg.Message{Authorities: []dnsmsg.RR{ns, soa}}, 0},
		"NXDOMAIN":       {dnsmsg.Message{Flags: dnsmsg.RcodeNXDomain, Authorities: []dnsmsg.RR{ns}}, 0},
		"answer":         {dnsmsg.Message{Answers: []dnsmsg.RR{a}, Authorities: []dnsmsg.RR{ns}}, 1},
		"nothing at all": {dnsmsg.Message{}, 0},
	} {
		if got := WithReferral(&tc.m); len(got.Records) != tc.want {
			t.Errorf("%s: %+v", what, got)
		}
		if got := FromMessage(&tc.m); len(got.Records) != len(tc.m.Answers) {
			t.Errorf("%s: FromMessage has %+v", what, got)
		}
	}
	got := WithReferral(&dnsmsg.Message{Authorities: []dnsmsg.RR{ns}}).Records[0]
	if got != (Record{Name: "sub.a.test", Type: "NS", TTL: 60, Data: "ns1.sub.a.test"}) {
		t.Errorf("%+v", got)
	}
}
