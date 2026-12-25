package checker

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"dnstoolkit/internal/dnsmsg"
	"dnstoolkit/internal/mockdns"
	"dnstoolkit/internal/report"
	"dnstoolkit/internal/report/reporttest"
)

func newQueryForTest(name string) (*dnsmsg.Message, error) {
	return dnsmsg.NewQuery(1, name, dnsmsg.TypeA)
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split %q: %v", addr, err)
	}
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	return host, port
}

// TestRunAgainstMock runs the full compliance suite against the in-process
// mock server, which implements EDNS, BADVERS, cookies, truncation, DoT and
// DoH. It asserts the mandatory checks pass and the key features are detected.
func TestRunAgainstMock(t *testing.T) {
	srv, err := mockdns.Start(mockdns.Options{})
	if err != nil {
		t.Fatalf("start mock: %v", err)
	}
	defer srv.Stop()

	host, udpPort := splitHostPort(t, srv.UDPAddr)
	_, tlsPort := splitHostPort(t, srv.DoTAddr)
	_, dohPort := splitHostPort(t, srv.DoHAddr)
	dohURL := "https://" + net.JoinHostPort(host, itoa(dohPort)) + "/dns-query"

	cfg := Config{
		Server:   host,
		Port:     udpPort,
		TLSPort:  tlsPort,
		DoHURL:   dohURL,
		Insecure: true,
		Timeout:  3 * time.Second,
		Names:    []string{"example.test"},
		Samples:  2,
	}
	rep := runChecked(t, cfg)
	if rep.Summary.RequiredFailure != 0 {
		for _, r := range rep.Results {
			if r.Required && r.Status == report.StatusFail {
				t.Errorf("required check failed: %s / %s: %s", r.Group, r.Check, r.Detail)
			}
		}
	}
	if got := rep.ExitCode(false); got != 0 {
		t.Errorf("ExitCode = %d, want 0", got)
	}
	if got := rep.ExitCode(true); got != 0 {
		// The mock run uses --insecure, which intentionally raises a warning.
		t.Logf("strict exit code = %d (warnings: %d)", got, rep.Summary.Warn)
	}

	want := []struct {
		group, check string
		status       report.Status
	}{
		{"Transports", "UDP query (A)", report.StatusPass},
		{"Transports", "TCP query (A)", report.StatusPass},
		{"Transports", "Response header (QR/opcode/question/RCODE)", report.StatusPass},
		{"Transports", "TCP connection reuse (2 queries, 1 conn)", report.StatusPass},
		{"Transports", "DNS-over-TLS (853)", report.StatusPass},
		{"Transports", "DoT ALPN \"dot\"", report.StatusPass},
		{"Transports", "DoH POST (RFC 8484)", report.StatusPass},
		{"Transports", "DoH GET (RFC 8484)", report.StatusPass},
		{"Protocol", "UDP truncation (TC at 512B)", report.StatusPass},
		{"Protocol", "ANY query (RFC 8482)", report.StatusPass},
		{"EDNS0", "EDNS0 support (OPT record)", report.StatusPass},
		{"EDNS0", "EDNS version negotiation (BADVERS)", report.StatusPass},
		{"EDNS0", "Unknown EDNS option ignored", report.StatusPass},
		{"EDNS0", "NSID (server identifier)", report.StatusPass},
		{"EDNS0", "DNS Cookies (RFC 7873)", report.StatusPass},
		{"Record Types", "A", report.StatusPass},
		{"Record Types", "TXT", report.StatusPass},
		{"Record Types", "MX", report.StatusPass},
		{"Record Types", "HTTPS", report.StatusPass},
		{"Negative Responses", "NXDOMAIN for nonexistent name", report.StatusPass},
		{"Negative Responses", "NXDOMAIN carries SOA/NSEC", report.StatusPass},
		{"Negative Responses", "NODATA response (NAPTR)", report.StatusPass},
		{"Security", "Zone transfer refused (AXFR/TCP)", report.StatusPass},
		{"DNSSEC", "DO bit in response OPT", report.StatusPass},
	}
	for _, w := range want {
		res := findResult(rep, w.group, w.check)
		if res == nil {
			t.Errorf("missing result %s / %s", w.group, w.check)
			continue
		}
		if res.Status != w.status {
			t.Errorf("%s / %s = %s (%s), want %s", w.group, w.check,
				res.Status, res.Detail, w.status)
		}
	}

	stats := rep.Stats()
	gotTransports := map[string]bool{}
	for _, s := range stats {
		gotTransports[s.Transport] = true
		if s.Count == 0 {
			t.Errorf("no latency samples for %s", s.Transport)
		}
	}
	for _, tr := range []string{"UDP", "TCP", "DoT", "DoH"} {
		if !gotTransports[tr] {
			t.Errorf("missing latency stats for %s", tr)
		}
	}

	data, err := rep.JSON()
	if err != nil {
		t.Fatalf("JSON: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("JSON decode: %v", err)
	}
	if decoded["server"] == "" || decoded["summary"] == nil {
		t.Errorf("incomplete JSON report: %s", string(data[:min(len(data), 200)]))
	}
}

func findResult(rep *report.Report, group, check string) *report.Result {
	for i := range rep.Results {
		if rep.Results[i].Group == group && rep.Results[i].Check == check {
			return &rep.Results[i]
		}
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestValidateResponseRejectsBadHeaders(t *testing.T) {
	// A query has QR=0; validating it as a response must fail.
	m, err := newQueryForTest("example.com")
	if err != nil {
		t.Fatal(err)
	}
	issues := m.ResponseIssues("example.com", 1)
	if len(issues) == 0 {
		t.Fatal("expected issues for a non-response")
	}
	joined := strings.Join(issues, ";")
	if !strings.Contains(joined, "QR") {
		t.Errorf("issues do not mention QR: %s", joined)
	}
}

// runChecked is Run, and checks the level of every result.
func runChecked(t *testing.T, cfg Config) *report.Report {
	t.Helper()
	r := Run(cfg)
	reporttest.Results(t, r.Results)
	return r
}
