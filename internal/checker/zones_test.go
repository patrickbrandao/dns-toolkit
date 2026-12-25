package checker

import (
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
)

// against runs the checks for name on a server of the zones.
func against(t *testing.T, name string, transfer bool, zones ...mockdns.Zone) *report.Report {
	t.Helper()
	a, err := mockdns.NewAuthority(zones...)
	if err != nil {
		t.Fatal(err)
	}
	a.Transfer = transfer
	srv, err := mockdns.Start(mockdns.Options{UDP: true, TCP: true, Handler: a.Handle})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	host, port := splitHostPort(t, srv.UDPAddr)
	return Run(Config{Server: host, Port: port, TLSPort: 1, DoHURL: "https://127.0.0.1:1/",
		Timeout: 3 * time.Second, Names: []string{name}, Types: []uint16{dnsmsg.TypeA, dnsmsg.TypeMX}, Samples: 1})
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
