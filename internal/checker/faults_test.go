package checker

import (
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/client"
	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/profile"
	"dnstoolkit/internal/report"
)

// Each fault of the mock must be seen by the check about it, and only change
// the exit code when it breaks something mandatory.
func TestFaultsAreFound(t *testing.T) {
	const pass, fail, warn, info = report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo
	cases := []struct {
		fault string
		want  map[string]report.Status
		exit  int
	}{
		{"", map[string]report.Status{"dnssec.do-bit": pass, "edns.no-opt": pass, "edns.unknown-flag": pass, "edns.unknown-option": pass}, 0},
		{"always-opt", map[string]report.Status{"edns.no-opt": fail, "edns.unknown-flag": pass}, 0},
		{"unknown-flag", map[string]report.Status{"edns.unknown-flag": fail, "edns.unknown-option": pass}, 0},
		{"echo-flags", map[string]report.Status{"edns.unknown-flag": warn, "edns.no-opt": pass}, 0},
		{"unknown-option", map[string]report.Status{"edns.unknown-option": fail, "edns.unknown-flag": pass}, 0},
		{"clear-do", map[string]report.Status{"dnssec.do-bit": warn, "dnssec.dnskey": info, "edns.support": pass}, 0},
		{"no-edns", map[string]report.Status{"dnssec.do-bit": info, "edns.support": warn, "edns.unknown-flag": info, "edns.no-opt": pass}, 0},
		{"reject-edns", map[string]report.Status{"transport.udp": pass, "transport.header": pass, "transport.rcode": pass, "transport.tcp": pass,
			"transport.tcp-reuse": pass, "types.a": pass, "negative.nxdomain": pass, "protocol.any": pass, "edns.support": warn,
			"edns.badvers": info, "edns.unknown-option": info, "edns.unknown-flag": info, "edns.no-opt": pass}, 0},
		{"oversize", map[string]report.Status{"protocol.truncation": fail}, 0},
		{"truncate", map[string]report.Status{"negative.nxdomain-soa": pass, "negative.nodata": pass}, 0},
		{"badvers", map[string]report.Status{"edns.support": warn, "edns.unknown-flag": info, "edns.unknown-option": info, "edns.no-opt": pass}, 0},
		{"servfail", map[string]report.Status{"transport.rcode": warn, "transport.tcp": pass}, 0},
		{"refused", map[string]report.Status{"transport.rcode": warn, "transport.tcp": pass}, 0},
		{"refuse-tcp", map[string]report.Status{"transport.udp": pass, "transport.rcode": pass, "transport.tcp": warn, "transport.tcp-reuse": pass,
			"protocol.truncation-tcp": warn}, 0},
		{"refused,truncate", map[string]report.Status{"transport.tcp": pass, "protocol.truncation-tcp": pass}, 0}, // the same error in both
		{"open-resolver", map[string]report.Status{"security.open-resolver": info, "security.amplification-response": info}, 0},
		{"wrong-id", map[string]report.Status{"transport.udp": fail, "transport.tcp": fail}, 1},
		{"drop", map[string]report.Status{"transport.udp": fail, "edns.no-opt": warn, "edns.unknown-flag": warn}, 1},
	}
	for _, tc := range cases {
		faults, err := mockdns.ParseFaults(tc.fault)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Faults: faults})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		timeout := 3 * time.Second
		if faults.Drop > 0 {
			timeout = 20 * time.Millisecond
		}
		rep := runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
			Timeout: timeout, Names: []string{"example.test"}, Types: []uint16{1}, Samples: 1})
		srv.Stop()
		for id, want := range tc.want {
			if res := rep.Find(id); res == nil || res.Status != want {
				t.Errorf("%q: %s = %+v, want %s", tc.fault, id, res, want)
			}
		}
		if got := rep.ExitCode(false); got != tc.exit {
			t.Errorf("%q: exit code %d, want %d", tc.fault, got, tc.exit)
		}
	}
}

// EDNS is optional, so a server that drops the queries with it still answers over
// UDP. A server that is silent to all of them fails.
func TestServerThatDropsEDNS(t *testing.T) {
	for _, silent := range []bool{false, true} {
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			resp := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagRA, Questions: req.Questions}
			if _, edns := req.OPT(); edns || silent {
				resp.Questions = []dnsmsg.Question{{Name: strings.Repeat("a", 64)}} // cannot be packed, so nothing is sent
			}
			return resp
		}})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		timeout := 100 * time.Millisecond
		if silent {
			timeout = 10 * time.Millisecond
		}
		rep := runChecked(t, Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
			Timeout: timeout, Names: []string{"example.test"}, Types: []uint16{1}, Samples: 1})
		srv.Stop()
		res, want := rep.Find("transport.udp"), map[bool]report.Status{false: report.StatusPass, true: report.StatusFail}[silent]
		if res == nil || res.Status != want || strings.Contains(res.Detail, "without EDNS") == silent {
			t.Errorf("silent %v: %+v", silent, res)
		}
		if res := rep.Find("edns.support"); res == nil || res.Status != report.StatusWarn {
			t.Errorf("silent %v: %+v", silent, res)
		}
	}
}

// The random name is right under the root when that is the name asked.
func TestNXDomainAtTheRoot(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{UDP: true, Zone: "."})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.UDPAddr)
	rep := &report.Report{}
	checkNXDomain(rep, &client.Client{Server: host, Port: port, Timeout: time.Second}, ".", true)
	if res := rep.Find("negative.nxdomain"); res == nil || res.Status == report.StatusFail {
		t.Errorf("%+v", res)
	}
}

// A truncated answer says nothing about what it lacks: the checks ask again over
// TCP, and without it they do not judge.
func TestNegativeWithTruncatedAnswers(t *testing.T) {
	soa := []byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1}
	for _, tcp := range []bool{true, false} {
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: tcp, Faults: mockdns.Faults{Truncate: true}, Handler: func(req *dnsmsg.Message) *dnsmsg.Message {
			resp := &dnsmsg.Message{ID: req.ID, Flags: dnsmsg.FlagQR | dnsmsg.FlagRA, Questions: req.Questions}
			if q := req.Questions[0]; strings.HasPrefix(q.Name, "nx-") {
				resp.Flags |= dnsmsg.RcodeNXDomain
				resp.Authorities = []dnsmsg.RR{{Name: "example.test", Type: dnsmsg.TypeSOA, Class: 1, TTL: 60, Data: soa}}
			} else if q.Type == dnsmsg.TypeNAPTR {
				resp.Answers = []dnsmsg.RR{{Name: q.Name, Type: q.Type, Class: 1, TTL: 60, Data: []byte{0, 1, 0, 1, 0, 0, 0, 0}}}
			}
			return resp
		}})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		c := &client.Client{Server: host, Port: port, Timeout: time.Second}
		rep := &report.Report{}
		checkNXDomain(rep, c, "example.test", true)
		checkNoData(rep, c, "example.test", true)
		srv.Stop()
		want := map[string]string{"negative.nxdomain": "PASS nx-", "negative.nxdomain-soa": "PASS authority", "negative.nodata": "INFO NAPTR has 1"}
		if !tcp {
			want["negative.nxdomain-soa"], want["negative.nodata"] = "INFO truncated", "INFO truncated"
		}
		for id, w := range want {
			if res := rep.Find(id); res == nil || !strings.HasPrefix(string(res.Status)+" "+res.Detail, w) {
				t.Errorf("TCP %v: %s = %+v, want %s", tcp, id, res, w)
			}
		}
	}
}

// The name asked decides whether the check about open resolvers proves anything.
func TestExposure(t *testing.T) {
	for _, tc := range []struct {
		fault, name string
		want        report.Status
		detail      string
	}{
		{"", "", report.StatusInfo, "-open-resolver-name"}, // the first name is its own
		{"", "example.com", report.StatusPass, "REFUSED"},
		{"open-resolver", "example.com", report.StatusInfo, "resolved example.com."}, // 127.0.0.1 is private
		{"servfail", "example.com", report.StatusPass, "RA=0"},
		{"wrong-id", "example.com", report.StatusWarn, "invalid answer"},
		{"drop", "example.com", report.StatusInfo, "timeout"},
	} {
		faults, err := mockdns.ParseFaults(tc.fault)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := mockdns.Start(mockdns.Options{UDP: true, Faults: faults})
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		r := &report.Report{}
		checkExposure(r, &client.Client{Server: host, Port: port, Timeout: 200 * time.Millisecond},
			Config{Names: []string{"example.test"}, OpenResolverName: tc.name})
		srv.Stop()
		res := r.Find("security.open-resolver")
		if res == nil || res.Status != tc.want || !strings.Contains(res.Detail, tc.detail) || res.Required {
			t.Errorf("%q %q: %+v", tc.fault, tc.name, res)
		}
		size := r.Find("security.amplification-response")
		if tc.fault == "" && (size == nil || !strings.Contains(size.Detail, "example.test. TXT: ")) {
			t.Errorf("amplification: %+v", size)
		}
	}
}

// The profiles change the severity of the same behaviour, and the exit code with it.
func TestProfiles(t *testing.T) {
	const pass, fail, warn, info = report.StatusPass, report.StatusFail, report.StatusWarn, report.StatusInfo
	for _, tc := range []struct {
		profile, fault string
		noTCP          bool
		want           map[string]report.Status
		exit           int
	}{
		{"zonemaster", "", false, map[string]report.Status{"transport.udp": pass, "types.aaaa": pass, "security.axfr": pass}, 0},
		{"icann-rst", "", false, map[string]report.Status{"transport.udp": pass, "types.aaaa": pass}, 0},
		{"zonemaster", "", true, map[string]report.Status{"transport.tcp": warn}, 0},
		{"icann-rst", "", true, map[string]report.Status{"transport.tcp": fail}, 1},
		{"zonemaster", "refuse-tcp", false, map[string]report.Status{"transport.tcp": warn}, 0},
		{"icann-rst", "refuse-tcp", false, map[string]report.Status{"transport.tcp": fail}, 1},
		{"zonemaster", "no-edns", false, map[string]report.Status{"edns.support": warn, "edns.unknown-flag": info}, 0},
		{"icann-rst", "no-edns", false, map[string]report.Status{"edns.support": fail, "edns.unknown-flag": info}, 1},
		{"icann-rst", "reject-edns", false, map[string]report.Status{"transport.udp": pass, "edns.support": fail, "edns.badvers": info,
			"edns.unknown-flag": info, "edns.unknown-option": info}, 1},
		{"zonemaster", "unknown-option", false, map[string]report.Status{"edns.unknown-option": warn}, 0},
		{"zonemaster", "servfail", false, map[string]report.Status{"transport.rcode": fail, "types.aaaa": fail}, 1},
		{"zonemaster", "open-resolver", false, map[string]report.Status{"security.open-resolver": fail}, 1},
		{"zonemaster", "drop", false, map[string]report.Status{"transport.udp": fail, "types.aaaa": warn}, 1},
		{"icann-rst", "drop", false, map[string]report.Status{"transport.udp": fail, "types.aaaa": warn, "edns.support": warn, "edns.badvers": warn,
			"edns.unknown-option": warn, "edns.unknown-flag": warn}, 1},
	} {
		faults, err := mockdns.ParseFaults(tc.fault)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: !tc.noTCP, Faults: faults})
		if err != nil {
			t.Fatal(err)
		}
		p, err := profile.Find(tc.profile)
		if err != nil {
			t.Fatal(err)
		}
		host, port := splitHostPort(t, srv.UDPAddr)
		timeout := 3 * time.Second
		if faults.Drop > 0 {
			timeout = 20 * time.Millisecond
		}
		rep := runChecked(t, Config{Server: host, Port: port, Timeout: timeout, Names: []string{"example.test"}, Samples: 1,
			OpenResolverName: "other.example", Profile: p})
		srv.Stop()
		name := tc.profile + " " + tc.fault
		for id, want := range tc.want {
			if res := rep.Find(id); res == nil || res.Status != want {
				t.Errorf("%s: %s = %+v, want %s", name, id, res, want)
			}
		}
		for _, res := range rep.Results {
			if !p.Has(res.ID) || res.Case == "" {
				t.Errorf("%s: %+v is not of the profile", name, res)
			}
		}
		if got := rep.ExitCode(false); got != tc.exit {
			t.Errorf("%s: exit code %d, want %d", name, got, tc.exit)
		}
	}
}
