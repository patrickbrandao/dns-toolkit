package checker

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
)

// against runs the checks for name on a server of the zones.
func against(t *testing.T, name string, transfer bool, zones ...mockdns.Zone) *report.Report {
	t.Helper()
	return againstOptions(t, name, transfer, 3*time.Second, mockdns.Options{}, zones...)
}

func againstOptions(t *testing.T, name string, transfer bool, timeout time.Duration, opts mockdns.Options, zones ...mockdns.Zone) *report.Report {
	t.Helper()
	a, err := mockdns.NewAuthority(zones...)
	if err != nil {
		t.Fatal(err)
	}
	a.Transfer = transfer
	opts.UDP, opts.TCP = true, true
	if handle := opts.Handler; handle == nil {
		opts.Handler = a.Handle
	} else { // nil leaves the query to the zones
		opts.Handler = func(req *dnsmsg.Message) *dnsmsg.Message {
			if m := handle(req); m != nil {
				return m
			}
			return a.Handle(req)
		}
	}
	srv, err := mockdns.Start(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.UDPAddr)
	return runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
		Timeout: timeout, Names: []string{name}, Types: []uint16{dnsmsg.TypeA, dnsmsg.TypeMX}, Samples: 1})
}

func wantResult(t *testing.T, r *report.Report, id string, status report.Status, detail string) {
	t.Helper()
	if res := r.Find(id); res == nil || res.Status != status || !strings.Contains(res.Detail, detail) {
		t.Errorf("%s = %+v, want %s %q", id, res, status, detail)
	}
}

const soa = "@ SOA ns.x.test h.x.test 1 2 1 9 1\n"

// Servers only transfer whole zones, so asking for a name inside one proves nothing.
func TestAXFROfTheZoneOfTheName(t *testing.T) {
	open := mockdns.Zone{Name: "open.test", Records: soa + "www.open.test A 192.0.2.80\nout.open.test CNAME www.other.example"}
	for _, name := range []string{"open.test", "www.open.test", "out.open.test"} {
		about := ""
		if name != "open.test" {
			about = "(zone open.test)"
		}
		wantResult(t, against(t, name, true, open), "security.axfr", report.StatusFail, about)
		wantResult(t, against(t, name, false, open), "security.axfr", report.StatusPass, about)
	}
}

// The zone of the name is found also without EDNS. Otherwise the refusal to transfer
// what is not a zone would pass for a closed server.
func TestAXFRWithoutEDNS(t *testing.T) {
	open := mockdns.Zone{Name: "open.test", Records: soa + "www.open.test A 192.0.2.80"}
	for name, answer := range map[string]func(req *dnsmsg.Message) *dnsmsg.Message{
		"refuses": func(req *dnsmsg.Message) *dnsmsg.Message {
			return &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.RcodeFormErr}
		},
		"drops": func(req *dnsmsg.Message) *dnsmsg.Message { // it cannot be packed, so nothing is sent
			return &dnsmsg.Message{ID: req.ID, Questions: []dnsmsg.Question{{Name: strings.Repeat("a", 64)}}}
		},
	} {
		timeout := 3 * time.Second
		if name == "drops" {
			timeout = 100 * time.Millisecond // each query with EDNS waits for all of it
		}
		r := againstOptions(t, "www.open.test", true, timeout, mockdns.Options{Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			if _, edns := req.OPT(); edns {
				return answer(req)
			}
			return nil
		}}, open)
		if res := r.Find("security.axfr"); res == nil || res.Status != report.StatusFail || !strings.Contains(res.Detail, "(zone open.test)") {
			t.Errorf("%s: %+v", name, res)
		}
		// What is measured is an answer, not the refusal of EDNS, which has 12 bytes.
		if res := r.Find("security.amplification-response"); res == nil || strings.Contains(res.Detail, ": 12 bytes") || strings.Contains(res.Detail, "not measured") {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// A parent only refers to other servers. That is neither NODATA nor an answer.
func TestReferral(t *testing.T) {
	r := against(t, "child.test", false, mockdns.Zone{Name: "test",
		Records: soa + "child.test NS ns.child.test\nns.child.test A 192.0.2.53"})
	wantResult(t, r, "types.a", report.StatusInfo, "referral")
	wantResult(t, r, "types.mx", report.StatusInfo, "referral")
	wantResult(t, r, "negative.nodata", report.StatusInfo, "referral")
	wantResult(t, r, "transport.rcode", report.StatusWarn, "referral")
	if r.Verdict() != report.VerdictInconclusive {
		t.Errorf("verdict %s", r.Verdict())
	}

	soaRR, ns := dnsmsg.RR{Type: dnsmsg.TypeSOA}, dnsmsg.RR{Type: dnsmsg.TypeNS}
	for name, tc := range map[string]struct {
		m    dnsmsg.Message
		want bool
	}{
		"referral":    {dnsmsg.Message{Authorities: []dnsmsg.RR{ns}}, true},
		"NODATA":      {dnsmsg.Message{Authorities: []dnsmsg.RR{soaRR}}, false},
		"NODATA, NS":  {dnsmsg.Message{Authorities: []dnsmsg.RR{ns, soaRR}}, false},
		"empty":       {dnsmsg.Message{}, false},
		"answer":      {dnsmsg.Message{Answers: []dnsmsg.RR{{Type: dnsmsg.TypeA}}, Authorities: []dnsmsg.RR{ns}}, false},
		"with the AA": {dnsmsg.Message{Flags: dnsmsg.FlagAA, Authorities: []dnsmsg.RR{ns}}, false},
	} {
		if got := isReferral(&tc.m); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// NOERROR is the correct answer below a wildcard.
func TestWildcardIsNotAFailure(t *testing.T) {
	for _, record := range []string{"*.wild.test A 192.0.2.2", "*.wild.test TXT text"} {
		r := against(t, "wild.test", false, mockdns.Zone{Name: "wild.test", Records: soa + "@ A 192.0.2.1\n" + record})
		wantResult(t, r, "negative.nxdomain", report.StatusInfo, "not exercised")
	}
	r := against(t, "wild.test", false, mockdns.Zone{Name: "wild.test", Records: soa + "@ A 192.0.2.1"})
	wantResult(t, r, "negative.nxdomain", report.StatusPass, "NXDOMAIN")
}

// serve runs the checks for name on a server that answers with handle.
func serve(t *testing.T, name string, handle func(*dnsmsg.Message) *dnsmsg.Message) *report.Report {
	t.Helper()
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, DoT: true, Handler: handle})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.UDPAddr)
	_, tlsPort := splitHostPort(t, srv.DoTAddr)
	return runChecked(t, Config{Server: host, Port: port, TLSPort: tlsPort, Insecure: true, DoHURL: "http://127.0.0.1:1/",
		Timeout: 3 * time.Second, Names: []string{name}, Types: []uint16{dnsmsg.TypeA}, Samples: 1})
}

func reply(q *dnsmsg.Message, rcode int) *dnsmsg.Message {
	m := &dnsmsg.Message{ID: q.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagAA | q.Flags&dnsmsg.FlagRD, Questions: q.Questions}
	m.SetRcode(rcode)
	return m
}

// An error is not proof that something was ignored.
func TestErrorsAreNotTolerance(t *testing.T) {
	r := serve(t, "a.test", func(q *dnsmsg.Message) *dnsmsg.Message {
		rcode := dnsmsg.RcodeNoError
		var options []dnsmsg.EDNSOption
		opt, ok := q.OPT()
		if ok {
			info, _ := dnsmsg.ParseOPT(opt)
			if len(info.Options) > 0 || info.Z&unknownFlag != 0 {
				rcode = dnsmsg.RcodeServFail
			}
			if info.HasOption(dnsmsg.EDNSOptionCookie) {
				options = []dnsmsg.EDNSOption{{Code: dnsmsg.EDNSOptionCookie, Data: make([]byte, 24)}}
			}
		} else {
			rcode = dnsmsg.RcodeServFail
		}
		m := reply(q, rcode)
		if ok {
			m.AddOPT(1232, false, 0, 0, options)
		}
		return m
	})
	for id, detail := range map[string]string{"edns.unknown-option": "SERVFAIL", "edns.unknown-flag": "SERVFAIL", "edns.no-opt": "SERVFAIL", "edns.cookies": "not the one"} {
		wantResult(t, r, id, report.StatusWarn, detail)
	}
	wantResult(t, r, "protocol.any", report.StatusInfo, "without records")
	wantResult(t, r, "edns.support", report.StatusPass, "OPT present")
	wantResult(t, r, "transport.doh-post", report.StatusWarn, "not an https URL")

	r = serve(t, "a.test", func(q *dnsmsg.Message) *dnsmsg.Message {
		m := reply(q, dnsmsg.RcodeFormErr)
		m.AddOPT(1232, false, 0, 0, nil)
		return m
	})
	wantResult(t, r, "edns.support", report.StatusWarn, "FORMERR")
}

// Over TLS and in a reused connection the answer must also be about the question.
func TestAnswersToOtherQuestions(t *testing.T) {
	r := serve(t, "a.test", func(q *dnsmsg.Message) *dnsmsg.Message {
		m := reply(q, dnsmsg.RcodeNoError)
		m.Questions = []dnsmsg.Question{{Name: "other.test", Type: dnsmsg.TypeA, Class: dnsmsg.ClassIN}}
		return m
	})
	wantResult(t, r, "transport.dot", report.StatusWarn, "other.test")
	wantResult(t, r, "transport.tcp-reuse", report.StatusWarn, "other.test")
	wantResult(t, r, "transport.tcp", report.StatusFail, "other.test")
	if r.ExitCode(false) != 1 {
		t.Errorf("exit code %d", r.ExitCode(false))
	}
}

// After TC=1, only an answer to the question is "the full response".
func TestTCPAfterTruncation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		change   func(m *dnsmsg.Message)
		tcp      report.Status // transport.tcp
		after    report.Status // protocol.truncation-tcp
		detail   string
		verdict  report.Verdict
		exitCode int
	}{
		{"NODATA", func(m *dnsmsg.Message) {}, report.StatusPass, report.StatusPass, "full response", report.VerdictCompliant, 0},
		{"SERVFAIL", func(m *dnsmsg.Message) { m.Flags |= dnsmsg.RcodeServFail }, report.StatusWarn, report.StatusWarn, "SERVFAIL", report.VerdictInconclusive, 0},
		{"QR=0", func(m *dnsmsg.Message) { m.Flags &^= dnsmsg.FlagQR }, report.StatusFail, report.StatusFail, "QR bit", report.VerdictNonCompliant, 1},
		{"other question", func(m *dnsmsg.Message) { m.Questions[0].Name = "other.test" }, report.StatusFail, report.StatusFail, "other.test", report.VerdictNonCompliant, 1},
	} {
		handler := func(change func(*dnsmsg.Message)) func(*dnsmsg.Message) *dnsmsg.Message {
			return func(q *dnsmsg.Message) *dnsmsg.Message {
				m := reply(q, dnsmsg.RcodeNoError)
				m.Questions = slices.Clone(m.Questions)
				change(m)
				return m
			}
		}
		// The mock does not tell the transports apart, so each has a server, on one port.
		// Another program may have the TCP port of the same number: then try another one.
		var udp, tcp *mockdns.Server
		var host string
		var port int
		for i := 1; tcp == nil; i++ {
			var err error
			if udp, err = mockdns.Start(mockdns.Options{UDP: true, Handler: handler(func(*dnsmsg.Message) {}), Faults: mockdns.Faults{Truncate: true}}); err != nil {
				t.Fatal(err)
			}
			host, port = splitHostPort(t, udp.UDPAddr)
			if tcp, err = mockdns.Start(mockdns.Options{TCP: true, TCPPort: port, Handler: handler(tc.change)}); err != nil {
				defer udp.Stop() // only now, so that the next attempt gets another port
				if tcp = nil; i == 20 {
					t.Fatal(err)
				}
			}
		}
		r := runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/", Timeout: 2 * time.Second, Names: []string{"a.test"}, Types: []uint16{1}, Samples: 1})
		udp.Stop()
		tcp.Stop()
		if res := r.Find("transport.tcp"); res == nil || res.Status != tc.tcp {
			t.Errorf("%s: %+v", tc.name, res)
		}
		if res := r.Find("protocol.truncation-tcp"); res == nil || res.Status != tc.after || !strings.Contains(res.Detail, tc.detail) {
			t.Errorf("%s: %+v", tc.name, res)
		}
		if r.Verdict() != tc.verdict || r.ExitCode(false) != tc.exitCode {
			t.Errorf("%s: %s, exit code %d", tc.name, r.Verdict(), r.ExitCode(false))
		}
	}
}

// The target of an alias may have only IPv6, or no address at all.
func TestAliasWithoutIPv4(t *testing.T) {
	for _, tc := range []struct {
		target string
		soa    bool
		want   report.Status
		detail string
	}{{"2001:db8::1", true, report.StatusPass, "only has IPv6"}, {"", true, report.StatusInfo, "has none"}, {"", false, report.StatusWarn, "no address"}} {
		r := serve(t, "a.test", func(q *dnsmsg.Message) *dnsmsg.Message {
			m := reply(q, dnsmsg.RcodeNoError)
			m.Flags |= dnsmsg.FlagRA
			target, _ := dnsmsg.PackName("b.test")
			m.Answers = []dnsmsg.RR{{Name: q.Questions[0].Name, Type: dnsmsg.TypeCNAME, Class: 1, TTL: 1, Data: target}}
			if tc.target != "" && q.Questions[0].Type == dnsmsg.TypeAAAA {
				m.Answers = append(m.Answers, dnsmsg.RR{Name: "b.test", Type: dnsmsg.TypeAAAA, Class: 1, TTL: 1, Data: netip.MustParseAddr(tc.target).AsSlice()})
			} else if tc.soa {
				m.Authorities = []dnsmsg.RR{{Name: "test", Type: dnsmsg.TypeSOA, Class: 1, TTL: 1, Data: make([]byte, 22)}}
			}
			return m
		})
		wantResult(t, r, "negative.cname", tc.want, tc.detail)
	}
}

func TestFinalDotIsNotAnotherCase(t *testing.T) {
	zone := mockdns.Zone{Name: "x.test", Records: soa + "@ A 192.0.2.1"}
	wantResult(t, against(t, "x.test.", false, zone), "protocol.case-echo", report.StatusInfo, "preserves")
}

func TestPrivateNetwork(t *testing.T) {
	for server, want := range map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, "192.0.2.1": false, "8.8.8.8": false} {
		if got := onPrivateNetwork(context.Background(), &client.Client{Server: server}); got != want {
			t.Errorf("%s: %v", server, got)
		}
	}
}

// A server of DoH must have both methods, but does not have to offer DoH.
func TestDoHMethods(t *testing.T) {
	for _, tc := range []struct {
		allowed   string
		post, get report.Status
		level     report.Level // of the method that does not work
	}{
		{"GET POST", report.StatusPass, report.StatusPass, ""},
		{"GET", report.StatusWarn, report.StatusPass, report.LevelMust},
		{"POST", report.StatusPass, report.StatusWarn, report.LevelMust},
		{"", report.StatusWarn, report.StatusWarn, report.LevelNone},
	} {
		doh := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.Contains(tc.allowed, r.Method) {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			data, _ := io.ReadAll(r.Body)
			if r.Method == http.MethodGet {
				data, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			}
			q, err := dnsmsg.Unpack(data)
			if err != nil {
				t.Error(err)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			data, _ = reply(q, dnsmsg.RcodeNoError).Pack()
			_, _ = w.Write(data)
		}))
		r := &report.Report{}
		checkDoH(r, &client.Client{DoHURL: doh.URL + "/dns-query", Insecure: true, Timeout: 3 * time.Second}, "a.test", true, nil)
		doh.Close()
		reporttest.Results(t, r.Results)
		for id, want := range map[string]report.Status{"transport.doh-post": tc.post, "transport.doh-get": tc.get} {
			wantResult(t, r, id, want, "")
			if res := r.Find(id); res != nil && res.Status == report.StatusWarn && res.Level != tc.level {
				t.Errorf("%q: %s is %s, want %s", tc.allowed, id, res.Level, tc.level)
			}
		}
	}
}

// The encrypted transports are optional, but only an error there is not support.
func TestEncryptedOnlyWithErrors(t *testing.T) {
	for _, tc := range []struct {
		faults mockdns.Faults
		want   report.Status
	}{{mockdns.Faults{RefuseTCP: true}, report.StatusWarn}, {mockdns.Faults{Rcode: dnsmsg.RcodeRefused}, report.StatusPass}} {
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, DoT: true, DoH: true, Faults: tc.faults})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		_, tlsPort := splitHostPort(t, srv.DoTAddr)
		r := runChecked(t, Config{Server: host, Port: port, TLSPort: tlsPort, Insecure: true, DoHURL: "https://" + srv.DoHAddr + "/dns-query",
			Timeout: 3 * time.Second, Names: []string{"example.test"}, Types: []uint16{dnsmsg.TypeA}, Samples: 1})
		srv.Stop()
		if res := r.Find("transport.dot"); res == nil || res.Status != tc.want {
			t.Errorf("%+v: %+v", tc.faults, res)
		}
		for _, id := range []string{"transport.doh-post-response", "transport.doh-get-response"} {
			if res := r.Find(id); (res != nil) != (tc.want == report.StatusWarn) {
				t.Errorf("%+v: %s = %+v", tc.faults, id, res)
			}
		}
		if r.ExitCode(false) != 0 {
			t.Errorf("%+v: exit code %d", tc.faults, r.ExitCode(false))
		}
	}
}

// The refusal of EDNS is seen over UDP. A server that only has TCP refuses it too, and
// with only the header, which is not an invalid response.
func TestTCPWithoutEDNS(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{TCP: true, Faults: mockdns.Faults{RejectEDNS: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.TCPAddr)
	r := runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/", Timeout: 200 * time.Millisecond, Names: []string{"example.test"}, Types: []uint16{1}, Samples: 1})
	wantResult(t, r, "transport.udp", report.StatusFail, "")
	wantResult(t, r, "transport.tcp", report.StatusPass, "asked without EDNS")

	// The same after TC=1, when only TCP refuses it.
	udp, err := mockdns.Start(mockdns.Options{UDP: true, UDPPort: port, Faults: mockdns.Faults{Truncate: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Stop()
	r = runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/", Timeout: 2 * time.Second, Names: []string{"example.test"}, Types: []uint16{1}, Samples: 1})
	wantResult(t, r, "protocol.truncation-tcp", report.StatusPass, "full response")
}
